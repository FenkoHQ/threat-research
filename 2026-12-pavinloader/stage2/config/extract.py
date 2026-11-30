#!/usr/bin/env python3
"""Extract one of the two known PavinLoader stage-2 profiles without loading it."""

import argparse
import base64
import hashlib
import json
import re
import struct
import sys
from collections import defaultdict
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from uuid import UUID

from Crypto.Cipher import ARC4
from pefile import PEFormatError

from stage1.phonenumbers.inspect_il import Assembly
from stage1.phonenumbers import inner


WRITER_HASH = "6701b55ab0ce465b52e8b45361f42327dddb09b470a36a3c7a8e981a9e65a868"
DEPARTMENT_HASH = "0f6f378089189ed64eeb904f36ff7c0e144b99984a114029e997f8bcbfc8caf9"


class Image:
    def __init__(self, assembly):
        self.asm = assembly
        self.mvid = UUID(str(assembly.tables.Module.rows[0].Mvid))
        self.field_tokens = defaultdict(list)
        for token in assembly.field_rvas:
            field = assembly.fields[token]
            self.field_tokens[field.rsplit("::", 1)[1]].append(token)

    def field(self, name):
        tokens = self.field_tokens[name]
        if len(tokens) != 1:
            raise ValueError(f"expected one RVA field named {name}, got {len(tokens)}")
        _, data = self.asm.field_data(tokens[0])
        return data

    def static_string(self, type_name, field_name):
        """Read the literal assigned with ldstr; stsfld in a type initializer."""
        name = f"{type_name}::{field_name}"
        code = inner.method_code(self.asm, f"{type_name}::.cctor")
        tokens = [load.operand.value for load, store in zip(code, code[1:])
                  if load.mnemonic == "ldstr" and store.mnemonic == "stsfld"
                  and self.asm.token_name(store.operand.value) == name]
        if len(tokens) != 1:
            raise ValueError(f"expected one literal assignment for {name}")
        return self.asm.pe.net.user_strings.get(tokens[0] & 0xffffff).value


def operand(program, offset, opcode):
    """Read the 32-bit operand following its byte-reversed duplicate."""
    if program[offset] != opcode or program[offset + 1:offset + 5] != program[offset + 5:offset + 9][::-1]:
        raise ValueError(f"unexpected instruction at {offset:#x}, expected opcode {opcode:#x}")
    return struct.unpack_from("<i", program, offset + 5)[0]


def literal(program, offset, opcode):
    if program[offset] != opcode:
        raise ValueError(f"expected embedded string at {offset:#x}")
    key = program[offset + 1]
    length = operand(program, offset + 4, 0)
    end = offset + 13 + length
    if length < 2 or length % 2 or end > len(program):
        raise ValueError("invalid embedded string length")
    decoded = bytes(byte ^ key for byte in program[offset + 13:end])
    if not decoded.endswith(b"\x00\x00"):
        raise ValueError("unterminated embedded string")
    return decoded[:-2].decode("utf-16le"), end


def packet_bytes(value):
    """Lift SignatureProxy.TrimHelper's nibble wrapper."""
    if not re.fullmatch(r"[0-?]+", value) or len(value) % 2:
        raise ValueError("invalid PacketError nibble wrapper")
    pairs = zip(value[::2], value[1::2])
    raw = bytes(((ord(high) - 48) << 4) | (ord(low) - 48) for high, low in pairs)
    seed, body = raw[0], raw[1:]
    rotate = (seed >> 4) & 7
    result = bytearray()
    for index, byte in enumerate(body):
        byte = (byte + (index ^ len(body))) & 255
        byte = (byte >> rotate) | ((byte << (8 - rotate)) & 255)
        result.append(byte ^ ((seed + index) & 255))
    return bytes(result)


def packet_stream(mvid, salt, index):
    """Lift PacketError.QueryModel's 24-byte string decoding stream."""
    mask = 0xffffffff
    words = [*struct.unpack("<4I", mvid.bytes_le), index, 68, 565798935, 1219752883]
    for round_index in range(6):
        for slot in range(8):
            value = words[slot] + words[(slot + 3) & 7] + 8 * round_index + slot
            multiplier = 565798935 ^ (1762302884 * (slot & 1))
            value = (value * multiplier) & mask
            words[slot] = (words[(slot + 1) & 7] + (value ^ (value >> 15))) & mask
    stream = struct.pack("<8I", *words)[:24]
    return bytes(byte ^ salt_byte for byte, salt_byte in zip(stream, salt)) + stream[len(salt):]


def read_packet_table(image):
    program = image.field("UrlIdentityPermissionAttributeSafeArrayTypeMismatchException")
    salt_text, cursor = literal(program, 36, 5)
    salt = packet_bytes(salt_text)
    cursor += 10
    provider = operand(program, cursor, 8)
    cursor += 20
    count = operand(program, cursor, 8)
    cursor += 11
    entries = []
    for index in range(count):
        if operand(program, cursor, 14) != 6 or operand(program, cursor + 9, 8) != index:
            raise ValueError("unexpected PacketError table order")
        text, cursor = literal(program, cursor + 18, 5)
        if program[cursor] != 15:
            raise ValueError("missing PacketError table assignment")
        entries.append(text)
        cursor += 1
    return salt, provider, entries


def read_service_table(image):
    program = image.field("ManagedActivationFactoryAvailableWaitHandle")
    collection = operand(program, 9, 2)
    count = operand(program, 49, 2)
    cursor = 71
    entries = {}
    for index in reversed(range(count)):
        if operand(program, cursor, 11) != 2 or operand(program, cursor + 9, 2) != index:
            raise ValueError("unexpected ServiceCollection table order")
        text, cursor = literal(program, cursor + 18, 12)
        if program[cursor] != 13:
            raise ValueError("missing ServiceCollection table assignment")
        entries[index + 367] = text
        cursor += 1
    return collection, entries


def read_list(program, cursor, count, load, store, opcode):
    entries = []
    for _ in range(count):
        operand(program, cursor, load)
        text, cursor = literal(program, cursor + 9, opcode)
        operand(program, cursor, store)
        entries.append(text)
        cursor += 9
    return entries


def unwrap_urls(encoded, key, count):
    raw = base64.b64decode(encoded, validate=True)
    cursor = 0
    values = []
    for _ in range(count):
        length = struct.unpack_from("<H", raw, cursor)[0]
        cursor += 2
        value = raw[cursor:cursor + length]
        if len(value) != length:
            raise ValueError("truncated URL table")
        values.append(bytes(byte ^ key for byte in value).decode("ascii"))
        cursor += length
    if cursor != len(raw):
        raise ValueError("trailing bytes after URL records")
    return values


def writer_host_assignments(program, host_count):
    """Return the dispatch slot assigned to each array index."""
    if len(program) != 11 + 20 * host_count or operand(program, 0, 1) != host_count:
        raise ValueError("invalid WriterProxy host initializer size")
    if program[9] != 2 or program[-1] != 20:
        raise ValueError("invalid WriterProxy host initializer framing")
    assignments = {}
    for pc in range(10, len(program) - 1, 20):
        index = operand(program, pc + 1, 1)
        opcode = program[pc + 10]
        slot = operand(program, pc + 10, opcode)
        if (program[pc] != 3 or program[pc + 19] != 5
                or opcode != (4 if slot == 0 else slot + 5)
                or index not in range(host_count) or index in assignments):
            raise ValueError(f"invalid WriterProxy host assignment at {pc:#x}")
        assignments[index] = slot
    if set(assignments.values()) != set(range(host_count)):
        raise ValueError("missing or repeated WriterProxy host decoder slot")
    return [assignments[index] for index in range(host_count)]


def decode_host_table(image, decode, tables, seeds, host_count):
    packet, collection_strings, lease, service, token = (
        tables[name] for name in ("packet", "collection", "lease", "service", "token")
    )
    provider, collection, lease_key = seeds
    def xor_pair(field, position=18, opcode=3):
        code = image.field(field)
        return operand(code, position, opcode) ^ operand(code, position + 9, opcode)

    def inline(field, start, opcode, key_offset, key_opcode, provider_xor=False):
        code = image.field(field)
        text, end = literal(code, start, opcode)
        key = operand(code, end + key_offset, key_opcode)
        return decode(text, key ^ provider if provider_xor else key)

    def split_literal(field, offset, key_opcode):
        code = image.field(field)
        first, end = literal(code, 18, 3)
        second, end = literal(code, end, 3)
        return decode(first + second, provider ^ operand(code, end + offset, key_opcode))

    reader = image.field("getModuleVersionIdSort")
    page_policy = collection ^ operand(image.field("BgtUnSecureString"), 27, 4)
    body_channel = xor_pair("GetFileLineNumberLongList", 9, 2)
    node_core = provider ^ operand(image.field("getEventHandleApplicationIdentity"), 27, 4)
    recipes = [
        ("CurrentDomainByteCapacity", inline("FlagsAttributeGroupDefaulted", 9, 2, 9, 4, True)),
        ("ProcessArchitecturecbSize", collection_strings[xor_pair("CCMACPASCALMvidValue")]),
        ("MemberEndSponsorStateInfo", lease[xor_pair("getRealErrorObjectgetTotalMilliseconds", 9, 2)]),
        ("getCharUnknownLowSingleUse", split_literal("AnalyticConstructorName", 18, 6)),
        ("setVersionEnumerateDirectories", service[page_policy]),
        ("StringToCoTaskMemAutodesc", inline("KoreanLunisolarCalendarMethodCodeType", 9, 2, 0, 3)),
        ("ReadIntPtrResourceEnumerator", token[xor_pair("FDisplayBindgetControlDomainPolicy")]),
        ("ObjectMapInfoReceiveHandled", split_literal("CompressedCheckedOverloaded", 9, 5)),
        ("IsRemotelyActivatedClientTypeSortVersion", packet[xor_pair("getIsMethodDefEventTags")]),
        ("DSAParametersgetEBCDICCodePage", collection_strings[xor_pair("RemoveOnTokenType")]),
        ("setUrlTable", lease[lease_key ^ operand(reader, 18, 3)]),
        ("DateTimeTokenHashMembershipCondition", service[body_channel]),
        ("SetAllEnumeratorDropIndices", inline("SupportsDynamicPartitionsIsSystemMoniker", 9, 2, 19, 6, True)),
        ("SecurityCriticalAttributeSystemAlarmObject", token[xor_pair("UnixResourceManagerGetSatelliteAssemblyFailed", 9, 2)]),
        ("WaitUnknown", packet[node_core]),
    ]
    program = image.field("IsAssemblyNameSetExplicitAdvise")
    if host_count != len(recipes):
        raise ValueError("unexpected host count")
    hosts = []
    for slot in writer_host_assignments(program, host_count):
        field, encoded = recipes[slot]
        program = image.field(field)
        key, count = (operand(program, offset, 2) for offset in (9, 18))
        values = unwrap_urls(encoded, key, count)
        if len(values) != 1 or not re.fullmatch(r"https://[a-z0-9.-]+", values[0]):
            raise ValueError(f"unexpected host record: {field}")
        hosts.append({"url": values[0], "xor_key": key, "key_field": field, "encoded": encoded})
    return hosts


def select_hosts(servers, epoch, interval, utc, bias, window):
    """The sample divides signed seconds with truncation toward zero."""
    elapsed = (utc - datetime(1970, 1, 1, tzinfo=UTC)) // timedelta(seconds=1) - epoch
    bucket = abs(elapsed) // interval
    if elapsed < 0:
        bucket = -bucket
    first = max(0, min(len(servers) - 1, bucket + bias))
    return [servers[index] for index in range(first, max(-1, first - window), -1)]


def parse_resolver_blob(blob, key):
    plaintext = ARC4.new(key).decrypt(blob)
    entries = defaultdict(bytearray)
    cursor = 0
    while cursor < len(plaintext):
        identifier, length = struct.unpack_from("<HH", plaintext, cursor)
        cursor += 4
        end = cursor + length
        if end > len(plaintext):
            raise ValueError("invalid ResolverSink record length")
        entries[identifier].extend(plaintext[cursor:end])
        cursor = end
    return entries, plaintext


def read_user_agents(image, decode, token, token_key, provider):
    code = image.field("JULIANDXMNN")

    def inline(offset):
        return literal(code, offset, 2)[0]

    def constant(offset):
        return operand(code, offset, 10)

    return [
        decode(inline(0x2a6), constant(0x3d5)),
        token[constant(0x3f2) ^ constant(0x3fb)],
        decode(inline(0x13d), provider ^ constant(0x42a)),
        token[token_key ^ constant(0x45a)],
        decode(inline(9), provider ^ constant(0x493)),
        token[constant(0x4b1) ^ constant(0x4ba)],
        decode(inline(0x4e0) + inline(0x4fb), constant(0x62f)),
        token[constant(0x655) ^ constant(0x65e)],
        decode(inline(0x684), constant(0x7bb)),
        token[constant(0x7e1)],
    ]


def writer_config(image):
    salt, provider, packet_ciphertexts = read_packet_table(image)

    def decode(encoded, index):
        ciphertext = packet_bytes(encoded)
        stream = packet_stream(image.mvid, salt, index)
        return bytes(byte ^ stream[i % len(stream)] for i, byte in enumerate(ciphertext)).decode("utf-8")

    packet = {i: decode(value, i) for i, value in enumerate(packet_ciphertexts)}
    collection, service_ciphertexts = read_service_table(image)
    service = {i: decode(value, i) for i, value in service_ciphertexts.items()}
    collection_init = image.field("AppDomainInitializerInfoPurgeAudit")
    collection_literals = read_list(collection_init, 0xf0, operand(collection_init, 0xdd, 2),
                                    load=19, store=21, opcode=20)
    collection_strings = {i: decode(value, i) for i, value in enumerate(collection_literals, 123)}
    lease_init = image.field("CaseInsensitiveStartOfUserTypes")
    lease_key = operand(lease_init, 0, 1)
    lease_literals = read_list(lease_init, 0x115, operand(lease_init, 0x102, 1),
                               load=15, store=17, opcode=16)
    lease = {i: decode(value, i) for i, value in enumerate(lease_literals, 245)}
    token_init = image.field("CreatorsSecurityInfoConvOvfI")
    token_literals = read_list(token_init, 0xcb, operand(token_init, 0x1e, 1),
                               load=16, store=18, opcode=17)
    token = {i: decode(value, i) for i, value in enumerate(token_literals, 489)}
    tables = {"packet": packet, "collection": collection_strings, "lease": lease,
              "service": service, "token": token}
    selector = image.field("RuntimeArgumentHandlegetRawDefaultValue")
    epoch, interval, host_count = (operand(selector, offset, 5) for offset in (36, 47, 58))
    selector_body = image.field("HexBinaryAccessToken")
    bias = operand(selector_body, 0x42, 9)
    window = operand(selector_body, 0x130, 9) + 1
    hosts = decode_host_table(image, decode, tables, (provider, collection, lease_key), host_count)
    doh_init = image.field("getZonesetFullTypeName")
    first, cursor = literal(doh_init, 18, 3)
    second, cursor = literal(doh_init, cursor, 3)
    doh_container = decode(first + second, provider ^ operand(doh_init, cursor + 18, 6))
    doh_reader = image.field("LdargSsetProviderName")
    doh_key, doh_count = (operand(doh_reader, offset, 2) for offset in (9, 18))
    resolvers = []
    for server in unwrap_urls(doh_container, doh_key, doh_count):
        ip, resolver_path = server.split("|", 1)
        resolvers.append({"ip": ip, "path": "/" + resolver_path})
    doh_request = image.field("MkrefanyGetRuntimeFieldHandleFromMetadataToken")
    type_suffix = decode(literal(doh_request, 0xb0, 1)[0], 671)
    type_suffix += decode(literal(doh_request, 0x8c, 1)[0], 672)
    target = decode(image.static_string("System.Net.Sockets.RepositoryFactory", "m_awaiter"), 772)
    mutex_encoded, _ = literal(image.field("getManifestHashDeleteOnClose"), 27, 4)
    mutex = decode(mutex_encoded, operand(image.field("DNNdAsyncCausalityStatus"), 18, 3))
    authorize = image.field("RSAPKCSSHASignatureDescriptionParallelLoopResult")
    nonce_length = operand(image.field("RsaFullremoveEventSourceCreated"), 0, 1)
    signature = decode(literal(authorize, 0xd1, 18)[0], operand(authorize, 0x118, 9))
    context_prefix, cursor = literal(authorize, 0x1a7, 18)
    context_suffix, _ = literal(authorize, cursor, 18)
    context_header = decode(context_prefix + context_suffix, operand(authorize, 0x21e, 9))
    user_agents = read_user_agents(image, decode, token, operand(token_init, 0, 1), provider)
    blob_id = collection ^ operand(image.field("OnIUnrestricted"), 27, 4)
    blob = base64.b64decode(service[blob_id], validate=True)
    blob_key = image.field("B4C46E260310038AB5FA1D5058553800FE84B790CB1CB6A4DF970E7CC0553F71")
    blob_entries, blob_plaintext = parse_resolver_blob(blob, blob_key)
    startup = image.field("GetAuditRulesTrimEnd")
    roll_forward = decode(literal(startup, 0, 1)[0], provider ^ operand(startup, 0x68, 3))
    _, time_reader = inner.field_program(image.asm, "TraceHandler+HashObserver::CommitSignature")
    time_key, time_count = (operand(time_reader, offset, 2) for offset in (9, 18))
    _, time_init = inner.field_program(image.asm, "TraceHandler::.cctor")
    time_index = provider ^ operand(time_init, 0x12, 3)
    time_sources = unwrap_urls(packet[time_index], time_key, time_count)
    return {
        "rotation": {"epoch_unix": epoch, "interval_seconds": interval, "window": window,
                     "index_bias": bias,
                     "host_count": host_count, "host_table": hosts},
        "domains": [entry["url"].removeprefix("https://") for entry in hosts],
        "https_time_sources": {"hosts": time_sources, "timeout_ms": 8000},
        "doh": {"resolvers": resolvers, "xor_key": doh_key,
                "query_template": service[435] + service[436] + "{fqdn}" + type_suffix,
                "headers": ["Accept: " + "".join(lease[i] for i in range(286, 290)), lease[290]]},
        "paths": {
            "stage_request": target,
            "cache": service[469],
            "alternate_caches": [token[564], token[565]],
            "startup_shortcut_name": token[561],
            "run_key": lease[245],
        },
        "route_path_segment": target.split("/")[1],
        "loader_marker": service[468],
        "mutex": mutex,
        "first_attempt_persistence": {
            "run_key": False, "startup_shortcut": False, "app_restart": True, "scheduled_task": True,
        },
        "startup_environment_gate": roll_forward,
        "user_agents": user_agents,
        "auth_header_names": [value.rstrip(": ") for value in (packet[80], packet[81], signature, context_header)],
        "request_auth": {
            "mac": "HMAC-SHA256",
            "nonce_bytes": nonce_length,
            "context_header_optional": True,
        },
        "string_decoding": {"packet_salt_hex": salt.hex(), "packet_provider": provider,
                            "collection_mask": collection, "lease_mask": lease_key},
        "resolver_blob": {
            "string_id": blob_id,
            "ciphertext_size": len(blob),
            "plaintext_sha256": hashlib.sha256(blob_plaintext).hexdigest(),
            "key_hex": blob_key.hex(),
            "ascii_entries": {i: value.decode("ascii") for i, value in blob_entries.items()
                              if all(32 <= byte < 127 for byte in value)},
            "distinct_ids": len(blob_entries),
        },
        "string_tables": tables,
    }


def department_host_assignments(program, host_count):
    """Read the array indices and field-handle slots from CategoryProcessor."""
    if (len(program) != 11 + 50 * host_count or operand(program, 0, 1) != host_count
            or program[9] != 2 or program[-1] != 23):
        raise ValueError("invalid DepartmentStore host initializer")
    assignments = {}
    for pc in range(10, len(program) - 1, 50):
        index = operand(program, pc + 1, 1)
        count = operand(program, pc + 10, 1)
        words = operand(program, pc + 19, 1)
        handle = program[pc + 30]
        slot = 0 if handle == 5 else handle - 8
        if (program[pc] != 3 or program[pc + 28:pc + 30] != b"\x04\x03"
                or handle not in (5, *range(9, 23)) or index not in range(host_count)
                or index in assignments or count <= 0 or words != (count + 3) // 4
                or operand(program, pc + 31, 6) != 0 or operand(program, pc + 40, 7) != 1
                or program[pc + 49] != 8):
            raise ValueError(f"invalid DepartmentStore host assignment at {pc:#x}")
        assignments[index] = slot
    if set(assignments.values()) != set(range(host_count)):
        raise ValueError("missing or repeated DepartmentStore host decoder slot")
    return [assignments[index] for index in range(host_count)]


def department_config(image):
    asm = image.asm
    _, init = inner.field_program(asm, "ChunkTransformer::.cctor")
    _, selector = inner.field_program(asm, "ChunkTransformer::EscalateProvider")
    _, predicate = inner.field_program(asm, "ChunkTransformer::LogReport")
    _, table = inner.field_program(asm, "CategoryProcessor::StopCommandAsync")
    epoch, interval, host_count = (operand(init, offset, 4) for offset in (0x1b, 0x26, 0x31))
    bias = operand(selector, 0x81, 13)
    if predicate[0x12] != 3 or predicate[0x13] != 2 or predicate[-2:] != b"\x05\x06":
        raise ValueError("unexpected DepartmentStore selector predicate")
    window = 1 + operand(predicate, 9, 2)
    positions = department_host_assignments(table, host_count)
    source = inner.config(asm)
    indicators = source["indicators"]
    domains = {record["index"]: domain for domain, records in indicators["c2_domains"].items()
               for record in records if record["pool"] == "CategoryProcessor"}
    if set(domains) != set(range(host_count)):
        raise ValueError("missing DepartmentStore stage hosts")
    hosts = [domains[position] for position in positions]
    stage, = (path for path in indicators["paths"] if "/get/" in path and path.endswith(".js"))
    event, = (path for path in indicators["paths"] if path.endswith("/event"))
    cache, = (value for value, records in source["decoded_string_pools"].items()
              if any(record.get("index") == 125 and record["pool"] == "RuleEngine.s_limit"
                     for record in records))
    headers = [name.rstrip(": ") for name in indicators["headers"] if name.startswith("X-")]
    return {
        "rotation": {"epoch_unix": epoch, "interval_seconds": interval, "window": window,
                     "index_bias": bias, "host_count": host_count,
                     "host_table": [{"url": "https://" + domain, "encoding": "FactoryBroker"}
                                    for domain in hosts]},
        "domains": hosts,
        "paths": {"stage_request": stage, "event": event, "cache": cache},
        "route_path_segment": stage.split("/")[1],
        "doh": {
            # The scan recovers the pool entries. Their order is unspecified.
            "resolvers": [{"ip": ip, "path": "/dns-query"} for ip in indicators["doh_resolvers"]],
            "query_template": "?name={fqdn}&type=A",
            "headers": ["Accept: application/dns-json", "Accept-Encoding: identity"],
        },
        "user_agents": list(indicators["user_agents"]),
        "auth_header_names": headers,
        "request_auth": {
            "mac": source["mac"]["algorithm"].replace("SHA-256", "SHA256"),
            "nonce_bytes": source["nonce_bytes"],
            "context_header_optional": True,
        },
    }


def extract(path):
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    profiles = {
        WRITER_HASH: ("WriterProxy", writer_config),
        DEPARTMENT_HASH: ("DepartmentStore", department_config),
    }
    if digest not in profiles:
        raise ValueError(f"unsupported stage-2 build (SHA-256 {digest})")
    name, decode = profiles[digest]
    image = Image(Assembly(data))
    assembly = image.asm.tables.Assembly.rows[0]
    if str(assembly.Name) != name:
        raise ValueError(f"expected assembly {name}")
    return {
        "sha256": digest,
        "assembly": name,
        "assembly_version": ".".join(str(getattr(assembly, part)) for part in
                                     ("MajorVersion", "MinorVersion", "BuildNumber", "RevisionNumber")),
        "mvid": str(image.mvid),
        **decode(image),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--start", type=date.fromisoformat, help="first day of UTC rotation output")
    parser.add_argument("--end", type=date.fromisoformat, help="last day of UTC rotation output, inclusive")
    parser.add_argument("--output", type=Path, help="write JSON to this path instead of stdout")
    args = parser.parse_args()
    if (args.start is None) != (args.end is None) or (args.start and args.start > args.end):
        parser.error("--start and --end must specify an ordered date range")
    try:
        result = extract(args.dll)
    except (ValueError, KeyError, struct.error, IndexError, OSError, AttributeError,
            StopIteration, PEFormatError) as exc:
        parser.exit(1, f"extract: {exc}\n")
    if args.start is not None:
        rotation = result["rotation"]
        servers = [entry["url"] for entry in rotation["host_table"]]
        utc_start = datetime.combine(args.start, datetime.min.time(), tzinfo=UTC)
        daily = {}
        for index in range((args.end - args.start).days + 1):
            instant = utc_start + timedelta(days=index)
            daily[instant.date().isoformat()] = select_hosts(
                servers, rotation["epoch_unix"], rotation["interval_seconds"], instant,
                rotation["index_bias"], rotation["window"])
        result["daily_utc_rotation"] = daily
    output = json.dumps(result, indent=2, ensure_ascii=True) + "\n"
    if args.output:
        try:
            with args.output.open("x", encoding="utf-8") as stream:
                stream.write(output)
        except OSError as exc:
            parser.exit(1, f"extract: {exc}\n")
    else:
        sys.stdout.write(output)


if __name__ == "__main__":
    main()
