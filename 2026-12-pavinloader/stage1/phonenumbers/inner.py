"""Lift the static string programs in the embedded DepartmentStore assembly."""

from collections import defaultdict
import json
import operator
from pathlib import Path
import re
from struct import iter_unpack, unpack_from

from .outer import MASK64, constant, row_id


INNER_MAP = json.loads(Path(__file__).with_name("inner-opcodes.json").read_text(encoding="utf-8"))


def disassemble_programs(asm):
    report = {}
    for method, operations in INNER_MAP.items():
        offset, data = field_program(asm, method)
        listing = []
        pc = 0
        while pc < len(data):
            start = pc
            op = data[pc]
            pc += 1
            label, encoding = operations[str(op)]
            operands = []
            for kind in encoding:
                if kind == "q":
                    value, = unpack_from("<Q", data, pc + 8)
                    pc += 16
                else:
                    value = operand(data, pc)
                    pc += 8
                operands.append(value)
            listing.append({"pc": start, "opcode": op, "instruction": label, "operands": operands})
        report[method] = {"file_offset": offset, "size": len(data), "instructions": listing}
    return report


def method_code(asm, method):
    index, = (i for i, name in asm.methods.items() if name.endswith(method))
    return asm.instructions(index)


def field_program(asm, method):
    field = next(row_id(instr) for instr in method_code(asm, method)
                 if instr.mnemonic == "ldsflda" and row_id(instr) in asm.field_rvas)
    return asm.field_data(field)


def inline_literal(data, pc):
    if data[pc + 2:pc + 5] != b"\0" * 3:
        return None
    size, = unpack_from("<I", data, pc + 9)
    end = pc + 13 + size
    if size < 2 or size > 4096 or size & 1 or end > len(data):
        return None
    key = data[pc + 1]
    if data[end - 2:end] != bytes([key, key]):
        return None
    text = bytes(value ^ key for value in data[pc + 13:end - 2])
    try:
        value = text.decode("utf-16le")
    except UnicodeDecodeError:
        return None
    if not all(c.isprintable() or c in "\r\n\t" for c in value):
        return None
    return value, end


def nibble_decode(text):
    if len(text) & 1 or any(not "0" <= c <= "?" for c in text):
        raise ValueError("Invalid DepartmentStore nibble encoding")
    encoded = [((ord(text[i]) - 48) << 4) | (ord(text[i + 1]) - 48)
               for i in range(0, len(text), 2)]
    if not encoded:
        return b""
    header, *data = encoded
    rotation = (header >> 4) & 7
    decoded = bytearray()
    for i, value in enumerate(data):
        value = (value + (i ^ len(data))) & 255
        value = ((value >> rotation) | (value << (8 - rotation))) & 255
        decoded.append((value ^ (header + i)) & 255)
    return bytes(decoded)


def string_pools(asm):
    rule_offset, rules = field_program(asm, "RuleEngine::.cctor")
    def read_literal(data, start):
        literal = inline_literal(data, start)
        if literal is None:
            raise ValueError(f"Unknown string encoding at {start:#x}")
        return literal

    seed, end = read_literal(rules, 18)
    rule_strings = []
    pc = end + 39
    # RuleEngine list construction: load list, push inline literal, append.
    while rules[pc] == 10 and rules[pc + 9] == 3:
        text, end = read_literal(rules, pc + 9)
        if rules[end] != 11:
            raise ValueError("Expected RuleEngine list append")
        rule_strings.append((text, rule_offset + pc + 9))
        pc = end + 9

    def read_array(owner, pc, operations):
        offset, data = field_program(asm, owner + "::.cctor")
        load, push, literal, store = operations
        result = {}
        while data[pc] == load and data[pc + 9] == push and data[pc + 18] == literal:
            slot, = unpack_from("<I", data, pc + 14)
            text, end = read_literal(data, pc + 18)
            if data[end] != store or slot in result:
                raise ValueError(f"Invalid {owner} string array store")
            result[slot] = (text, offset + pc + 18)
            pc = end + 1
        return result

    broker = read_array("PrincipalBroker", 52, (8, 1, 9, 10))
    capacity = read_array("CapacityStore", 51, (9, 2, 10, 11))
    if not rule_strings or not broker or not capacity:
        raise ValueError("Missing DepartmentStore string tables")
    return nibble_decode(seed), (
        (0, "RuleEngine.s_limit", dict(enumerate(rule_strings))),
        (144, "PrincipalBroker.s_stateMachine", broker),
        (287, "CapacityStore.m_tenant", capacity),
    )


def project_key(code, seed, count, index):
    """Interpret the pure ProjectValidator routine; native calls are byte copy and seed lookup."""
    stack = []
    ints = [count, index, 0, 0, 0, 0, 0]
    longs = [0]
    objects = [None] * 4
    pc = 0
    single = {1, 2, 3, 5, 6, 7, 10, 11, 12, 21, 27, 28, 36, 38}
    double = {8, 31, 35}
    math = {15: operator.lshift, 16: operator.or_, 20: operator.xor, 23: operator.add,
            24: operator.and_, 25: operator.add, 26: operator.mul, 29: operator.mul,
            30: operator.rshift, 34: operator.sub}
    for _ in range(100_000):
        opcode = code[pc]
        pc += 1
        if opcode in single or opcode in double:
            operand, = unpack_from("<i", code, pc + 4)
            pc += 8
        if opcode in double:
            other, = unpack_from("<i", code, pc + 4)
            pc += 8
        if opcode == 1 and operand == 0:
            stack.append(seed)
        elif opcode in (2, 10):
            objects[operand] = stack.pop()
        elif opcode in (3, 7):
            stack.append(ints[operand])
        elif opcode == 4:
            stack[-1] = bytearray(stack[-1])
        elif opcode == 5:
            stack.append(operand)
        elif opcode == 6:
            ints[operand] = stack.pop()
        elif opcode in double:
            right, left = stack.pop(), stack.pop()
            take_first = {8: left >= right, 31: left < right, 35: left <= right}[opcode]
            pc = operand if take_first else other
        elif opcode == 9:
            stack[-1] = [0] * stack[-1]
        elif opcode in (11, 12):
            stack.append(objects[operand])
        elif opcode in (13, 22):
            offset = stack.pop()
            stack[-1] = stack[-1][offset]
        elif opcode == 14:
            stack[-1] &= 0xFFFFFFFF
        elif opcode in math:
            right, left = stack.pop(), stack.pop()
            stack.append(math[opcode](left, right) & MASK64)
        elif opcode in (17, 33):
            value, offset, target = stack.pop(), stack.pop(), stack.pop()
            target[offset] = value & (255 if opcode == 33 else MASK64)
        elif opcode == 18:
            stack[-1] &= 0xFFFFFFFF
        elif opcode == 19:
            stack.append(unpack_from("<Q", code, pc + 8)[0])
            pc += 16
        elif opcode in (21, 38):
            pc = operand
        elif opcode == 27:
            longs[operand] = stack.pop()
        elif opcode == 28:
            stack.append(longs[operand])
        elif opcode == 32:
            stack[-1] &= 255
        elif opcode == 36 and operand == 1:
            length, dst_off, dst, src_off, src = (stack.pop() for _ in range(5))
            dst[dst_off:dst_off + length] = src[src_off:src_off + length]
        elif opcode == 37:
            return bytes(stack.pop())
        else:
            raise ValueError(f"Unknown ProjectValidator opcode {opcode} at {pc - 1:#x}")
    raise ValueError("ProjectValidator instruction budget exceeded")


def xor_string(encoded, key):
    value = bytes(byte ^ key[i % len(key)] for i, byte in enumerate(nibble_decode(encoded)))
    return value.decode("utf-8")


def operand(code, pc):
    return unpack_from("<i", code, pc + 4)[0]


def mix64(value, multiplier):
    value = value * multiplier & MASK64
    return (value ^ ((value >> 32) >> (value >> 60))) * multiplier & MASK64


def render_seed_byte(code, words, index, pass_index):
    """Resolve the integer-only byte generator in PermissionProcessor."""
    stack = []
    locals_ = [index, pass_index, 0]
    long_locals = [0]
    pc = 0
    for _ in range(1000):
        opcode = code[pc]
        pc += 1
        if opcode in (28, 29, 33, 34):
            right, left = stack.pop(), stack.pop()
            operation = {28: operator.mod, 29: operator.mul, 33: operator.and_,
                         34: operator.rshift}[opcode]
            stack.append(operation(left, right))
            continue
        if opcode == 35:
            stack[-1] &= 255
            continue
        if opcode == 36:
            return stack.pop()
        value = operand(code, pc)
        if opcode == 2:
            pc = operand(code, pc + 8 * (min(stack.pop(), value) + 1))
            continue
        if opcode == 3 or opcode == 37:
            pc = value
            continue
        if opcode in (5, 11):
            right, left = stack.pop(), stack.pop()
            take_first = (left < right) == (opcode == 5)
            pc = value if take_first else operand(code, pc + 8)
            continue
        if opcode in (1, 32):
            stack.append(locals_[value])
        elif opcode == 4:
            stack.append(value)
        elif opcode in (*range(6, 10), *range(12, 28)):
            stack.append(words[value])
        elif opcode == 10:
            long_locals[value] = stack.pop()
        elif opcode == 30:
            locals_[value] = stack.pop()
        elif opcode == 31:
            stack.append(long_locals[value])
        else:
            raise ValueError(f"Unknown seed opcode {opcode} at {pc - 1:#x}")
        pc += 8
    raise ValueError("Seed generator instruction budget exceeded")


def factory_seed(asm, multiplier):
    _, scope = field_program(asm, "MessageScope::.cctor")
    passes = operand(scope, 1)
    values = {}
    pc = 10
    while scope[pc] == 3:
        value, = unpack_from("<Q", scope, pc + 9)
        values[scope[pc + 17]] = value
        pc += 18
    scope_order = (7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12, 19, 18, 17, 16, 23, 22, 21, 20)
    scoped_words = [values[opcode] for opcode in scope_order]
    _, render = field_program(asm, "PermissionProcessor::RenderPermissionAsync")
    seed_word = 0
    # ReceiveController allocates 32 bytes; StopCommandAsync consumes its first eight.
    for i in range(8):
        byte = 0
        for j in range(passes):
            byte ^= render_seed_byte(render, scoped_words, j, i)
        seed_word |= byte << (i * 8)
    _, initializers = field_program(asm, "PermissionProcessor::.cctor")
    constants = {}
    pc = 0
    while pc < len(initializers):
        locate = initializers.find(b"\x31", pc)
        if locate < 0:
            break
        pc = locate + 1
        if locate + 17 >= len(initializers):
            continue
        value, = unpack_from("<Q", initializers, locate + 9)
        if initializers[locate + 1:locate + 9] == value.to_bytes(8, "big"):
            constants[initializers[locate + 17]] = value
    return [constants[a] ^ mix64(seed_word ^ constants[b], multiplier)
            for a, b in zip(range(50, 58), range(58, 66))]


def factory_string(words, count, seed, multiplier, gamma):
    result = []
    for index in range(count):
        block, unit = divmod(index, 4)
        value = (words[block] >> (16 * unit)) & 0xFFFF
        mixed = mix64(seed[block & 7] ^ ((index + 1) * gamma & MASK64), multiplier)
        rotate = ((mixed >> 16) % 15) + 1
        value = (value - (mixed >> 32)) & 0xFFFF
        value = ((value >> rotate) | (value << (16 - rotate))) & 0xFFFF
        result.append(chr(value ^ (mixed & 0xFFFF)))
    return "".join(result)


def factory_literals(asm):
    body = method_code(asm, "CategoryProcessor::StopCommandAsync")
    tokens = [row_id(instr) for instr in body if instr.mnemonic == "ldtoken"]
    start, program = field_program(asm, "CategoryProcessor::StopCommandAsync")
    count = operand(program, 1)
    if len(tokens) != count or len(program) != 11 + 50 * count:
        raise ValueError("Unknown domain-list program")
    _, mix = field_program(asm, "Acme.Security.Claims.DispatcherPolicy::ProvisionDiscount")
    _, factory = field_program(asm, "FactoryBroker::HashPolicy")
    multiplier, = unpack_from("<Q", mix, 18)
    gamma, = unpack_from("<Q", factory, 254)
    seed = factory_seed(asm, multiplier)
    records = []
    seen = set(tokens)
    for slot, token in enumerate(tokens):
        pc = 10 + slot * 50
        size = operand(program, pc + 11)
        offset, raw = asm.field_data(token)
        words = [word for word, in iter_unpack("<Q", raw)]
        value = factory_string(words, size, seed, multiplier, gamma)
        if not re.fullmatch(r"https://[a-z0-9.-]+", value):
            raise ValueError("Unexpected CategoryProcessor domain entry")
        records.append((value, {"pool": "CategoryProcessor", "index": slot, "file_offset": offset,
                                "instruction_offset": start + pc}))
    offset, journal = field_program(asm, "ChunkCache::OnboardJournal")
    if (journal[184], journal[212], journal[230]) == (17, 17, 9):
        words = [unpack_from("<Q", journal, pc + 9)[0] for pc in (184, 212)]
        value = factory_string(words, operand(journal, 156), seed, multiplier, gamma)
        records.append((value, {"pool": "ChunkCache::OnboardJournal inline words",
                                "file_offset": offset + 184}))
    # Signing headers can be resolved directly by reading the field references
    # from the callers. The remaining FieldRva scan is for untraced candidates.
    uses = {}
    for index, name in asm.methods.items():
        if ".BalanceEngine" not in name and not name.endswith(
                ("ChunkCache::BillRecord", "ChunkCache::OnboardJournal")):
            continue
        for instr in asm.instructions(index):
            if instr.mnemonic == "ldtoken":
                uses.setdefault(row_id(instr), []).append({"method": name, "il_offset": instr.offset})
    # Remaining encrypted fields use the same per-position transform. Keep ASCII
    # candidates and distinguish these from literals traced to an initializer.
    for token in sorted(asm.field_rvas.keys() - seen):
        try:
            offset, raw = asm.field_data(token)
        except (ValueError, StopIteration):
            continue
        if not 8 <= len(raw) <= 256 or len(raw) % 8:
            continue
        units = [unit for unit, in iter_unpack("<H", raw)]
        while units and units[-1] == 0:
            units.pop()
        if len(units) < 4:
            continue
        words = [word for word, in iter_unpack("<Q", raw)]
        value = factory_string(words, len(units), seed, multiplier, gamma)
        if re.fullmatch(r"[\x09\x0a\x0d\x20-\x7e]+", value) and re.search(r"[A-Za-z0-9]{2}", value):
            evidence = {"pool": "FactoryBroker FieldRva candidate", "field": asm.fields[token],
                        "file_offset": offset}
            if token in uses:
                evidence["references"] = uses[token]
            records.append((value, evidence))
    return records


def direct_literals(asm, seed, generator):
    """Resolve literal calls in the few unvirtualized network entry/state-machine methods."""
    target, = (i for i, name in asm.methods.items() if name.endswith("RuleEngine::ExecuteTransaction"))
    known = ("StatementStore::StopCommandAsync", "DispatcherAggregator+", "TenantBuilder+")
    for i, name in asm.methods.items():
        if not any(marker in name for marker in known):
            continue
        code = asm.instructions(i)
        for load, arg, call in zip(code, code[1:], code[2:]):
            if load.mnemonic != "ldstr" or call.mnemonic != "call" or row_id(call) != target:
                continue
            index = constant(arg)
            if index is None:
                continue
            text = str(asm.pe.net.user_strings.get(row_id(load)))
            value = xor_string(text, project_key(generator, seed, index, 16))
            yield value, {"pool": "#US", "index": index, "method": name, "il_offset": load.offset}


def config(asm):
    seed, pools = string_pools(asm)
    _, generator = field_program(asm, "RuleEngine::ProjectValidator")
    # ExecuteTransaction uses argument index and fixed count 16 at PCs 0x1b and 0x24.
    _, decryptor = field_program(asm, "RuleEngine::ExecuteTransaction")
    if decryptor[27] != 4 or decryptor[36] != 5 or unpack_from("<I", decryptor, 41)[0] != 16:
        raise ValueError("Unsupported DepartmentStore string decryptor")
    strings = defaultdict(list)
    for base, pool, entries in pools:
        for slot, (cipher, offset) in sorted(entries.items()):
            i = slot + base
            key = project_key(generator, seed, i, 16)
            value = xor_string(cipher, key)
            strings[value].append({"pool": pool, "index": i, "file_offset": offset})
    for value, evidence in factory_literals(asm) + list(direct_literals(asm, seed, generator)):
        strings[value].append(evidence)

    matches = {
        "c2_domains": r"https://(?:[a-z0-9-]+\.)+(?:blog|cfd)",
        "doh_resolvers": r"(?:\d{1,3}\.){3}\d{1,3}\|dns-query",
        "paths": r"/(?:dns-query.*|.*(?:/get/|/file/|/event).*)",
        "user_agents": r"(?:Windows-Update-Agent/|Microsoft BITS/).*",
        "headers": r"(?:X-Timestamp|X-Nonce|X-Signature|X-Request-Context|User-Agent|Accept|Host|Location):?",
    }
    indicators = {name: {value: evidence for value, evidence in strings.items()
                         if re.fullmatch(pattern, value, re.IGNORECASE)}
                  for name, pattern in matches.items()}
    indicators["c2_domains"] = {value.removeprefix("https://"): evidence
                                for value, evidence in indicators["c2_domains"].items()}
    indicators["doh_resolvers"] = {value.split("|")[0]: evidence
                                   for value, evidence in indicators["doh_resolvers"].items()}
    stage = next((re.fullmatch(r"/([^/]+)/get/([^/]+\.js)", path)
                  for path in indicators["paths"] if "/get/" in path), None)
    _, mac_program = field_program(asm, "TierRepository::RenewProduct")
    mac = None
    if ((mac_program[272], operand(mac_program, 129), operand(mac_program, 347),
         operand(mac_program, 375), operand(mac_program, 786), operand(mac_program, 840))
            == (21, 64, 0x36, 0x5C, 5, 5)):
        mac = {"algorithm": "HMAC-SHA-256", "signature_encoding": "base64",
               "evidence": "ChunkCache::OnboardJournal and TierRepository::RenewProduct"}
    _, nonce_program = field_program(asm, "ChunkCache::StopCommandAsync")
    nonce_size = operand(nonce_program, 1) if nonce_program[:1] == b"\x01" else None
    return {
        "assembly": str(asm.tables.Assembly.rows[0].Name),
        "string_pool_sizes": {pool: len(entries) for _, pool, entries in pools},
        "path_prefix": stage[1] if stage else None,
        "stage_name": stage[2] if stage else None,
        "mac": mac,
        "nonce_bytes": nonce_size,
        "indicators": indicators,
        "decoded_string_pools": dict(strings),
    }


def request_trace(conf):
    """Return static request templates. No sample code, networking or response body is run."""
    indicators = conf["indicators"]
    auth_headers = [name for name in indicators["headers"] if name.startswith("X-")]
    output = [
        {"operation": "TCP connect", "target": "<selected host or configured proxy>",
         "condition": "Direct or proxy route", "evidence": "DispatcherAggregator.EntityChannel"},
        {"operation": "GET", "scheme": "https", "target": "<selected DoH resolver>",
         "path": "/dns-query?name=<selected domain>&type=A",
         "condition": "Host is not an IP and DoH fallback is selected",
         "evidence": "BalanceEngine.UpdateJournal and decoded resolver literals"},
        {"operation": "GET", "scheme": "https", "target": "<selected domain>",
         "path": next((path for path in indicators["paths"] if "/get/" in path), None),
         "header_names": auth_headers,
         "evidence": "RuleEngine string 124 and ChunkCache.BillRecord"},
        {"operation": "GET", "target": "<response Location>", "condition": "Stage response is HTTP 302",
         "evidence": "RuleEngine strings for Location and 302_no_location; token shape reported by Netskope"},
        {"operation": "POST", "scheme": "https", "target": "<selected host>",
         "path": next((path for path in indicators["paths"] if path.endswith("/event")), None),
         "evidence": "Event path is embedded. Netskope reports the observed POST method."},
    ]
    return {"mode": "static request templates", "network": "disabled", "requests": output,
            "domain_candidates": list(indicators["c2_domains"]),
            "resolver_candidates": list(indicators["doh_resolvers"])}
