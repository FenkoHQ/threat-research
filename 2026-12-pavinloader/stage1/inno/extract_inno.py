"""Offline extractor for embedded, unencrypted Inno Setup 7.0.0.3 archives."""

import argparse
from collections import defaultdict
from hashlib import sha256
import json
import lzma
from pathlib import Path, PureWindowsPath
import re
from struct import Struct, error as StructError, unpack_from
from zlib import crc32


OFFSET_TABLE = Struct("<12sIQQIIQQII")
OFFSET_MAGIC = b"rDlPtS\xcd\xe6\xd7\x7b\x0b\x2a"
SETUP_ID = b"Inno Setup Setup Data (7.0.0.3)".ljust(64, b"\0")
LOCATION = Struct("<iiqqqq32s8sIIB")
MAX_OUTPUT = 256 * 1024 * 1024
RECORDS = {
    "language": (4, 4, 19),
    "custom_message": (2, 0, 4),
    "permission": (0, 1, 0),
    "type": (4, 0, 30),
    "component": (5, 0, 39),
    "task": (6, 0, 23),
    "dir": (7, 0, 27),
    "issig_key": (3, 0, 0),
    "file": (15, 1, 81),
    "location": None,
    "icon": (13, 0, 48),
    "ini": (10, 0, 21),
    "registry": (9, 0, 30),
    "install_delete": (7, 0, 21),
    "uninstall_delete": (7, 0, 21),
    "run": (14, 0, 28),
    "uninstall_run": (14, 0, 28),
}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def read(data, start, size):
    require(0 <= start <= start + size <= len(data), "Out-of-bounds data")
    return data[start:start + size]


def raw_lzma(data, method, limit):
    if method == 3:
        prop, dictionary = unpack_from("<BI", data)
        quotient, lc = divmod(prop, 9)
        pb, lp = divmod(quotient, 5)
        require(pb <= 4, "Invalid LZMA1 properties")
        settings = {"id": lzma.FILTER_LZMA1, "lc": lc, "lp": lp, "pb": pb}
        data = data[5:]
    elif method == 4:
        prop = data[0]
        require(prop < 40, "Unsupported LZMA2 dictionary size")
        dictionary = (2 | (prop & 1)) << (prop // 2 + 11)
        settings = {"id": lzma.FILTER_LZMA2}
        data = data[1:]
    else:
        raise ValueError(f"Unsupported compression method {method}")
    require(dictionary <= MAX_OUTPUT, "LZMA dictionary exceeds size limit")
    settings["dict_size"] = dictionary
    decoder = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[settings])
    result = decoder.decompress(data, max_length=limit + 1)
    require(len(result) <= limit, "LZMA output exceeds size limit")
    return result


def setup_block(data, offset):
    expected_crc, stored_size, compressed = unpack_from("<IqB", data, offset)
    require(crc32(read(data, offset + 4, 9)) == expected_crc, "Bad block header CRC")
    require(compressed in (0, 1), "Invalid compressed flag")
    offset += 13
    framed = read(data, offset, stored_size)
    blocks = []
    for start in range(0, len(framed), 4100):
        crc, = unpack_from("<I", framed, start)
        payload = framed[start + 4:start + 4100]
        require(bool(payload) and crc32(payload) == crc, "Bad block payload CRC")
        blocks.append(payload)
    payload = b"".join(blocks)
    decoded = raw_lzma(payload, 3, MAX_OUTPUT) if compressed else payload
    return decoded, offset + stored_size


class Cursor:
    def __init__(self, data):
        self.data = data
        self.pos = 0

    def take(self, size):
        result = read(self.data, self.pos, size)
        self.pos += size
        return result

    def string(self):
        size, = unpack_from("<I", self.take(4))
        return self.take(size)

    def record(self, wide, ansi, tail):
        strings = [self.string().decode("utf-16le") for _ in range(wide)]
        strings.extend(self.string() for _ in range(ansi))
        return strings, self.take(tail)

    def u32(self):
        return unpack_from("<I", self.take(4))[0]


def pascal_script_metadata(data):
    """Read the type and procedure tables of the embedded Pascal Script."""
    if not data:
        return None
    reader = Cursor(data)
    marker, build, types, procs, variables, main, imports = unpack_from("<4s6I", reader.take(28))
    require(marker == b"IFPS" and build == 23, "Unsupported compiled Pascal Script")
    require(max(types, procs) <= len(data), "Invalid Pascal Script counts")
    type_codes = []
    for _ in range(types):
        flags = reader.take(1)[0]
        kind = flags & 127
        type_codes.append(kind)
        if kind in (11, 21, 25):
            length = reader.u32()
            reader.take(length * 4 if kind == 11 else length)
        elif kind in (12, 23, 26, 22):
            reader.take({12: 4, 23: 4, 26: 16, 22: 12}[kind])
        if flags & 128:
            reader.string()
        require(reader.u32() == 0, "Unsupported Pascal Script type attributes")
    procedures = []
    for index in range(procs):
        record = {"index": index}
        flags = reader.take(1)[0]
        if flags & 1:
            record["name"] = reader.take(reader.take(1)[0]).decode("ascii")
            if flags & 2:
                decl = reader.string()
                if decl.startswith(b"dll:"):
                    dll, api, _ = decl[4:].split(b"\0", 2)
                    record.update(dll=dll.decode("ascii"), api=api.decode("ascii"))
                else:
                    record["declaration"] = decl.split(b"\0", 1)[0].decode("ascii")
        else:
            start, size = unpack_from("<II", reader.take(8))
            read(data, start, size)
            record.update(code_offset=start, code_size=size)
            if flags & 2:
                record["name"] = reader.string().decode("ascii")
                record["declaration"] = reader.string().decode("ascii")
        require(not flags & 4, "Unsupported Pascal Script procedure attributes")
        procedures.append(record)
    for proc in procedures:
        if "code_offset" in proc:
            proc["direct_calls"] = pascal_calls(
                read(data, proc["code_offset"], proc["code_size"]), type_codes, procedures
            )
    return {"build": build, "type_count": types, "global_count": variables, "main_procedure": main,
            "import_table_size": imports, "procedures": procedures}


def pascal_calls(code, types, procedures):
    """Decode instruction boundaries and report direct calls without running the script."""
    reader = Cursor(code)
    calls = []

    def variable():
        mode = reader.take(1)[0]
        value = reader.u32()
        if mode in (2, 3):
            reader.u32()
        elif mode == 1:
            kind = types[value]
            sizes = {1: 1, 2: 1, 3: 2, 4: 2, 5: 4, 6: 4, 7: 4,
                     8: 8, 17: 8, 18: 1, 20: 2, 21: 4, 24: 8, 29: 8}
            if kind in (10, 19, 28):
                reader.take(reader.u32() * (1 if kind == 10 else 2))
            else:
                require(kind in sizes, f"Unsupported Pascal Script literal type {kind}")
                reader.take(sizes[kind])
        else:
            require(mode == 0, f"Unsupported Pascal Script variable mode {mode}")

    while reader.pos < len(code):
        start = reader.pos
        opcode = reader.take(1)[0]
        if opcode in (4, 9, 255):
            continue
        if opcode == 5:
            index = reader.u32()
            target = procedures[index]
            name = target.get("api") or target.get("name") or target.get("declaration")
            calls.append({"pc": start, "procedure": index, "target": name})
        elif opcode in (0, 1, 12, 14):
            if opcode in (1, 12):
                reader.take(1)
            for _ in range(3 if opcode == 12 else 2):
                variable()
        elif opcode in (2, 3, 7, 8, 13, 15, 16, 17, 21, 23, 24):
            if opcode in (7, 8):
                reader.u32()
            variable()
            if opcode == 17:
                reader.take(1)
        elif opcode in (6, 10, 11, 18, 19, 20, 22, 25, 26):
            sizes = {10: 8, 19: 16, 20: 1}
            reader.take(sizes.get(opcode, 4))
        else:
            raise ValueError(f"Unsupported Pascal Script opcode {opcode} at {start:#x}")
    return calls


def reverse_call_filter(data):
    restored = bytearray(data)
    for start in range(0, len(restored), 65536):
        limit = min(start + 65536, len(restored))
        index = start
        while index + 4 < limit:
            if restored[index] not in (0xE8, 0xE9):
                index += 1
                continue
            if restored[index + 4] in (0, 255):
                relative = int.from_bytes(restored[index + 1:index + 4], "little")
                relative = (relative - index - 5) & 0xFFFFFF
                if relative & 0x800000:
                    restored[index + 4] ^= 255
                restored[index + 1:index + 4] = relative.to_bytes(3, "little")
            index += 5
    return bytes(restored)


def offset_table(data):
    matches = []
    for match in re.finditer(re.escape(OFFSET_MAGIC), data):
        offset = match.start()
        if offset + OFFSET_TABLE.size > len(data):
            continue
        fields = OFFSET_TABLE.unpack_from(data, offset)
        _, revision, total, setup_exe, _, _, setup0, setup1, _, crc = fields
        if (
            revision == 2
            and crc32(read(data, offset, OFFSET_TABLE.size - 4)) == crc
            and 0 < setup1 < setup0 < setup_exe < total <= len(data)
        ):
            matches.append((offset, setup0, setup1, setup_exe))
    require(len(matches) == 1, "Expected one valid embedded revision-2 offset table")
    return matches[0]


def slice_files(data, start, end, locations, method):
    chunks = defaultdict(list)
    output = {}
    total = 0
    for index, loc in enumerate(locations):
        first, last, offset, within, size, packed, digest, _, _, _, flags = loc
        require(first == last == 0 and not flags & 8, "Spanned or encrypted data chunk")
        require(0 <= within <= within + size <= MAX_OUTPUT, "Invalid file extent")
        total += size
        require(total <= MAX_OUTPUT, "Total file output exceeds size limit")
        chunks[offset, packed, bool(flags & 16)].append((index, within, size, digest, flags))
    for (offset, packed, compressed), entries in chunks.items():
        require(0 <= offset and start + offset + 4 + packed <= end, "Invalid chunk extent")
        offset += start
        require(read(data, offset, 4) == b"zlb\x1a", "Bad data chunk signature")
        payload = read(data, offset + 4, packed)
        expected_size = max(within + size for _, within, size, _, _ in entries)
        decoded = raw_lzma(payload, method, expected_size) if compressed else payload
        for index, within, size, digest, flags in entries:
            result = read(decoded, within, size)
            if flags & 4:
                result = reverse_call_filter(result)
            require(sha256(result).digest() == digest, f"Location {index} SHA-256 mismatch")
            output[index] = result
    return output


def extract(data, output_dir):
    table, setup0, setup1, setup_exe = offset_table(data)
    require(read(data, setup0, 64) == SETUP_ID, "Unsupported setup data version")
    encryption_crc, = unpack_from("<I", data, setup0 + 64)
    encryption = read(data, setup0 + 68, 49)
    require(crc32(encryption) == encryption_crc, "Bad encryption header CRC")
    require(encryption[0] == 0, "Encrypted installers are unsupported")
    block0 = setup0 + 117
    header, block1 = setup_block(data, block0)
    location_data, end = setup_block(data, block1)
    require(end == setup_exe, "Unexpected data after location block")

    reader = Cursor(header)
    strings, fields = reader.record(39, 4, 166)
    counts = dict(zip(RECORDS, unpack_from("<17I", fields)))
    require(all(count <= len(header) for count in counts.values()), "Invalid record count")
    method = fields[147]
    entries = {}
    for name, layout in RECORDS.items():
        if layout is not None:
            entries[name] = [reader.record(*layout) for _ in range(counts[name])]

    locations = list(LOCATION.iter_unpack(location_data))
    require(len(locations) == counts["location"], "Location count mismatch")
    files = slice_files(data, setup1, setup0, locations, method)
    output_plan = {
        "setup0-entries.bin.inert": header,
        "setup0-locations.bin.inert": location_data,
    }
    if strings[42]:
        output_plan["setup0-compiled-code.bin.inert"] = strings[42]
    output_names = {name.casefold() for name in output_plan}
    try:
        script = pascal_script_metadata(strings[42])
    except (ValueError, IndexError, StructError) as error:
        script = {"metadata_error": str(error)}
    report_files = []
    for file_strings, tail in entries["file"]:
        index, = unpack_from("<i", tail, 53)
        dest = file_strings[1]
        report = {"destination": dest, "location": index, "file_type": tail[80], "flags": tail[72:80].hex()}
        report_files.append(report)
        if index < 0:
            continue
        name = PureWindowsPath(dest).name or f"location-{index}"
        name = re.sub(r"[^A-Za-z0-9._-]", "_", name).strip(".") or f"location-{index}"
        filename = f"{name}.inert"
        suffix = 1
        while filename.casefold() in output_names:
            filename = f"{name}-{suffix}.inert"
            suffix += 1
        output_names.add(filename.casefold())
        output_plan[filename] = files[index]
        report.update(
            output=filename,
            sha256=sha256(files[index]).hexdigest(),
            size=len(files[index]),
            flags_location=locations[index][-1],
            chunk_offset=setup1 + locations[index][2],
            chunk_suboffset=locations[index][3],
        )
    for filename, payload in output_plan.items():
        with (output_dir / filename).open("xb") as stream:
            stream.write(payload)
    return {
        "version": "7.0.0.3",
        "setup_loader_table": table,
        "setup_0": setup0,
        "setup_0_entries_block": block0,
        "setup_0_locations_block": block1,
        "setup_1": setup1,
        "setup_exe": setup_exe,
        "app_name": strings[0],
        "default_dir": strings[10],
        "compiled_code_size": len(strings[42]),
        "compiled_code_version": unpack_from("<I", fields, 68)[0],
        "compiled_code": script,
        "compression_method": method,
        "counts": counts,
        "files": report_files,
        "run": [dict(
            zip(("name", "parameters", "working_dir", "run_once_id", "status", "verb",
                 "description", "components", "tasks", "languages", "check", "after_install",
                 "before_install", "on_log"), values),
            show_cmd=unpack_from("<i", tail, 20)[0],
            wait=tail[24], bitness=tail[25], flags=int.from_bytes(tail[26:28], "little"),
        ) for values, tail in entries["run"]],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("installer", type=Path)
    parser.add_argument("output", type=Path, help="Existing, empty extraction directory")
    args = parser.parse_args()
    if not args.output.is_dir() or any(args.output.iterdir()):
        parser.error("Output must be an existing empty directory")
    try:
        print(json.dumps(extract(args.installer.read_bytes(), args.output), indent=2))
    except (ValueError, lzma.LZMAError, IndexError, StructError, OSError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
