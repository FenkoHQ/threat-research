"""Derive the stage-1 VM profile of a PavinLoader Rebus-branch DLL from its IL and metadata. Read-only.

Recovers: XOR-decoded strings (_sgK), the 8-byte bytecode key, the 16-byte string-table seed, resource roles,
and the 256-slot opcode map (handler closures classified by an IL fingerprint).
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

from .cil import Module, ldc_value
from .stage1_vm import FILLER, PROFILE

# Handler fingerprints: sha1 of the normalized opcode sequence of each closure body.
# The labels come from inspection of build 9aa2f6dd.
FINGERPRINTS = Path(__file__).with_name("rebus_fingerprints.json")


def norm(ins_list):
    out = []
    for x in ins_list:
        v = ldc_value(x)
        if v is not None:
            out.append(f"ldc:{v}" if v in (0x5A, 14, 0, 1, 2, 3, 4, 8, 16, 24, 32767, 65536) else "ldc")
        else:
            out.append(x.op)
    return out


def fingerprint(ins_list):
    return hashlib.sha1(" ".join(norm(ins_list)).encode()).hexdigest()[:16]


def xor_decoders(m: Module):
    """MethodDef tokens of small static methods that XOR chars (the _sgK pattern)."""
    out = set()
    for i, row in enumerate(m.method_rows(), 1):
        ins = m.disasm(row)
        ops = [x.op for x in ins]
        if 0 < len(ins) < 40 and "xor" in ops and "conv.u2" in ops and any(
                x.op in ("callvirt", "call") and "ToCharArray" in m.token_name(x.arg) for x in ins):
            out.add(0x06000000 | i)
    return out


def decode_xor_strings(m: Module):
    """ldstr S; ldc K; call <xor decoder>  ->  S xor K (per char)."""
    out = []
    decs = xor_decoders(m)
    for row in m.method_rows():
        ins = m.disasm(row)
        for i in range(len(ins) - 2):
            a, b, c = ins[i], ins[i + 1], ins[i + 2]
            k = ldc_value(b)
            if a.op == "ldstr" and k is not None and c.op == "call" and c.arg in decs:
                s = m.user_string(a.arg)
                if s is None:
                    continue
                d = "".join(chr(ord(ch) ^ k) for ch in s)
                if d.isprintable():
                    out.append(d)
    return out


def const_arrays(m: Module, elem="Byte", store="stelem.i1", max_n=64):
    """`ldc N; newarr <elem>` followed by N explicit (ldc idx; ldc val; <store>) -> [(N, [values])]."""
    out = []
    for row in m.method_rows():
        ins = m.disasm(row)
        for i in range(len(ins) - 1):
            n = ldc_value(ins[i])
            if not n or n > max_n or ins[i + 1].op != "newarr" or elem not in m.token_name(ins[i + 1].arg):
                continue
            vals = {}
            for j in range(i + 2, min(len(ins) - 2, i + 2 + n * 6 + 12)):
                if ins[j].op == "newarr":
                    break
                a, b, c = ins[j], ins[j + 1], ins[j + 2]
                ia, ib = ldc_value(a), ldc_value(b)
                if ia is not None and ib is not None and c.op == store and 0 <= ia < n:
                    vals[ia] = ib
            # C# omits stores of 0 for zero-initialised arrays; accept if every stored index is in range
            if len(vals) >= max(1, n - n // 4):
                out.append((n, [vals.get(k, 0) for k in range(n)]))
    return out


def const_byte_arrays(m: Module):
    return [(n, bytes(v & 0xFF for v in vals)) for n, vals in const_arrays(m) if len(vals) == n]


def find_init_arrays(m: Module, size):
    """ldc size; newarr; dup; ldtoken <field>; call InitializeArray  ->  field RVA bytes."""
    out = []
    for row in m.method_rows():
        ins = m.disasm(row)
        for i in range(len(ins) - 4):
            if ldc_value(ins[i]) == size and ins[i + 1].op == "newarr" and ins[i + 2].op == "dup" and ins[i + 3].op == "ldtoken":
                tok = ins[i + 3].arg
                if tok >> 24 == 0x04:
                    d = m.field_rva_data(tok & 0xFFFFFF, size)
                    if d:
                        out.append(bytes(d))
    return out


def handler_tables(m: Module):
    """Find `newarr Action` of size 256 and 6 and the closures stored into them. Returns (main{idx:method}, filler[list])."""
    rows = m.method_rows()
    for row in rows:
        ins = m.disasm(row)
        if not any(ldc_value(ins[i]) == 256 and ins[i + 1].op == "newarr" for i in range(len(ins) - 1)):
            continue
        main, filler, cur = {}, [], None
        for i, x in enumerate(ins):
            if ldc_value(x) == 256 and i + 1 < len(ins) and ins[i + 1].op == "newarr":
                cur = "main"
            if ldc_value(x) == 6 and i + 1 < len(ins) and ins[i + 1].op == "newarr":
                cur = "filler"
            # plain:  ldloc arr; ldc idx; ldloc closure; ldftn M; newobj Action; stelem.ref
            # cached (capture-free lambda): ldloc arr; ldc idx; ldsfld cache; dup; brtrue L; pop; ldsfld <>9;
            #                                ldftn M; newobj; dup; stsfld cache; L: stelem.ref
            if x.op == "ldftn" and any(y.op == "stelem.ref" for y in ins[i + 1:i + 6]):
                j = i - 1
                while j > i - 10 and ldc_value(ins[j]) is None:
                    j -= 1
                idx = ldc_value(ins[j])
                target = rows[(x.arg & 0xFFFFFF) - 1]
                if cur == "filler" and len(filler) < 6:
                    filler.append(target)
                elif idx is not None:
                    main[idx] = target
        if main:
            return main, filler
    return {}, []


def derive(path, labels):
    m = Module(path)
    res = {str(r.name): bytes(r.data) for r in (m.pe.net.resources or []) if isinstance(r.data, (bytes, bytearray))}
    strings = decode_xor_strings(m)
    named = [s for s in strings if s in res]
    arrays = const_byte_arrays(m)
    keys = [b for n, b in arrays if n == 8]
    seeds = [b for n, b in arrays if n == 16] or find_init_arrays(m, 16)
    key = keys[0] if len(keys) == 1 else None
    if len(keys) > 1:
        print(f"warning: {len(keys)} candidate 8-byte keys", file=sys.stderr)
    main, filler = handler_tables(m)
    ops, unknown = {}, {}
    for idx, row in sorted(main.items()):
        fp = fingerprint(m.disasm(row))
        lab = labels.get(fp)
        if lab:
            ops[idx] = lab
        else:
            unknown[idx] = fp
    fill = [labels.get(fingerprint(m.disasm(r)), "?" + fingerprint(m.disasm(r))) for r in filler]

    # resource roles: the string tables parse with the seed; payload is the largest; code is what is left
    def parses(blob):
        if len(blob) < 3:
            return False
        c = struct.unpack_from("<H", blob)[0]
        if 3 + 6 * c > len(blob):
            return False
        data = len(blob) - 3 - 6 * c
        return all(o + n <= data for _, o, n in (struct.unpack_from("<HHH", blob, 3 + 6 * e) for e in range(c)))
    payload = max(named, key=lambda n: len(res[n])) if named else None
    rest = [n for n in named if n != payload]
    strtabs = [n for n in rest if parses(res[n])]
    code = [n for n in rest if n not in strtabs]
    return {
        "key": key.hex() if key else None,
        "strtab_seed": seeds[0].hex() if seeds else None,
        "res_code": code[0] if code else None,
        "res_payload": payload,
        "res_strtabs": strtabs,  # order matters: index 0/1 as used by native sub-op 6, verified by decoding
        "ops": {str(k): v for k, v in ops.items()},
        "filler": fill,
        "unknown_handlers": unknown,
        "xor_strings": strings,
        "resources": {n: len(b) for n, b in res.items()},
    }


def validate_profile(profile):
    if (profile["unknown_handlers"] or len(profile["ops"]) != len(PROFILE["ops"])
            or profile["filler"] != FILLER or not profile["key"] or not profile["strtab_seed"]
            or not profile["res_code"] or not profile["res_payload"] or len(profile["res_strtabs"]) != 2):
        raise ValueError("Unsupported Rebus profile: could not identify all handlers, keys, and resources")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("dll")
    parser.add_argument("--fingerprints", type=Path, default=FINGERPRINTS)
    parser.add_argument("--learn", type=Path, metavar="OUTPUT",
                        help="write fingerprints for the known opcode map to a new JSON file")
    args = parser.parse_args()
    labels = json.loads(args.fingerprints.read_text(encoding="utf-8"))
    if args.learn:
        m = Module(args.dll)
        main, filler = handler_tables(m)
        if set(main) != set(PROFILE["ops"]) or len(filler) != len(FILLER):
            parser.error("--learn requires the known Rebus dispatch layout")
        for idx, row in main.items():
            labels[fingerprint(m.disasm(row))] = PROFILE["ops"][idx]
        for k, row in enumerate(filler):
            labels.setdefault(fingerprint(m.disasm(row)), FILLER[k])
        with args.learn.open("x", encoding="utf-8") as stream:
            json.dump(labels, stream, indent=2, sort_keys=True)
            stream.write("\n")
        return
    profile = derive(args.dll, labels)
    try:
        validate_profile(profile)
    except ValueError as error:
        parser.exit(1, f"{error}\n")
    print(json.dumps(profile, indent=2))


if __name__ == "__main__":
    main()
