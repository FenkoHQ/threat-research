"""Unpack the PavinLoader Rebus branch without loading the assembly."""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from .cil import Module, ldc_value
from . import rebus_profile
from .stage1_vm import VM, disasm, lifted_program0


def int_init_arrays(m: Module):
    """ldc N; newarr Int32; dup; ldtoken <field>; call InitializeArray -> [list of int]."""
    out = []
    for row in m.method_rows():
        ins = m.disasm(row)
        for i in range(len(ins) - 4):
            n = ldc_value(ins[i])
            if n and ins[i + 1].op == "newarr" and "Int32" in m.token_name(ins[i + 1].arg) \
                    and ins[i + 2].op == "dup" and ins[i + 3].op == "ldtoken" and ins[i + 3].arg >> 24 == 0x04:
                d = m.field_rva_data(ins[i + 3].arg & 0xFFFFFF, 4 * n)
                if d:
                    out.append(list(struct.unpack(f"<{n}i", d)))
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    ap.add_argument("dll")
    ap.add_argument("-o", "--out", required=True, type=Path, help="new or empty output directory")
    ap.add_argument("--fingerprints", type=Path, default=rebus_profile.FINGERPRINTS)
    ap.add_argument("--disasm", action="store_true", help="also write the bytecode listing")
    a = ap.parse_args()

    if a.out.exists() and (not a.out.is_dir() or any(a.out.iterdir())):
        ap.error("Output must be a new or empty directory")
    labels = json.loads(a.fingerprints.read_text(encoding="utf-8"))
    prof_j = rebus_profile.derive(a.dll, labels)
    try:
        rebus_profile.validate_profile(prof_j)
    except ValueError as error:
        ap.exit(1, f"{error}\n")
    prof = {
        "key": bytes.fromhex(prof_j["key"]),
        "strtab_seed": bytes.fromhex(prof_j["strtab_seed"]),
        "res_code": prof_j["res_code"], "res_payload": prof_j["res_payload"], "res_strtabs": prof_j["res_strtabs"],
        "ops": {int(k): v for k, v in prof_j["ops"].items()},
    }
    m = Module(a.dll)
    res = {str(r.name): bytes(r.data) for r in (m.pe.net.resources or []) if isinstance(r.data, (bytes, bytearray))}
    selfb = Path(a.dll).read_bytes()
    code = res[prof["res_code"]]

    vm = VM(prof, code, res, selfb)
    tables = []
    for n in (1, 2):
        r, _ = vm.run(n)
        tables.append(r)
    # string-id map (_scw): (table << 16) | index
    cands = int_init_arrays(m) + [v for _, v in rebus_profile.const_arrays(m, "Int32", "stelem.i4", 4096)]
    maps = [x for x in cands if len(x) >= 8 and all((v >> 16) in (0, 1) and (v & 0xFFFF) < 4096 for v in x)
            and any(v >> 16 for v in x)]
    # The id map deliberately covers every string, decoys included. What separates real strings from decoys is
    # whether any call site asks for that id: find the accessor (call target whose constant arguments all fall
    # inside the map) and keep only the ids actually requested.
    used = set()
    if maps:
        idmap = maps[0]
        calls = {}
        for row in m.method_rows():
            ins = m.disasm(row)
            for i in range(1, len(ins)):
                v = ldc_value(ins[i - 1])
                if ins[i].op == "call" and v is not None:
                    calls.setdefault(ins[i].arg, set()).add(v)
        best = max((s for s in calls.values() if s and all(0 <= v < len(idmap) for v in s)), key=len, default=set())
        used = {((idmap[v] >> 16) & 0xFFFF, idmap[v] & 0xFFFF) for v in best}
    strings = [{"table": t, "index": i, "value": s, "referenced": (t, i) in used if maps else None}
               for t, tab in enumerate(tables) for i, s in enumerate(tab)]

    # Each four-byte index contributes one output byte.
    full = res[prof["res_payload"]]
    prefix = full[:65536]
    vm.res = dict(res, **{prof["res_payload"]: prefix})
    (_, emu), _ = vm.run(0)
    blob = lifted_program0(full, selfb)
    if emu != blob[:len(prefix) // 4]:
        ap.exit(1, "Lifted program 0 disagrees with the emulator\n")
    s2 = hashlib.sha256(blob).hexdigest()
    a.out.mkdir(parents=True, exist_ok=True)
    p2 = a.out / f"stage2_{s2[:8]}.dll.inert"
    with p2.open("xb") as stream:
        stream.write(blob)

    unused_res = [n for n in res if n not in (prof["res_code"], prof["res_payload"], *prof["res_strtabs"])
                  and not n.endswith(".snk")]
    report = {
        "input": {"path": Path(a.dll).name, "sha256": hashlib.sha256(selfb).hexdigest(), "size": len(selfb)},
        "profile": {k: prof_j[k] for k in ("key", "strtab_seed", "res_code", "res_payload", "res_strtabs", "filler")},
        "opcode_map": prof_j["ops"],
        "loader_strings": prof_j["xor_strings"],
        "string_tables": strings,
        "decoy_strings": [s["value"] for s in strings if s["referenced"] is False],
        "unreferenced_resources": unused_res,
        "stage2": {"path": p2.name, "sha256": s2, "size": len(blob), "emulator_checked_bytes": len(emu)},
        "emulator_cross_check": f"The emulator cross-check covers the first {len(emu):,} decoded bytes.",
    }
    with (a.out / "report.json").open("x", encoding="utf-8") as stream:
        stream.write(json.dumps(report, indent=2) + "\n")
    if a.disasm:
        with (a.out / "bytecode.lst").open("x", encoding="utf-8") as f:
            for n in range(3):
                f.write(f"; program {n} @ {VM(prof, code, {}, b'').entry(n):04x}\n" + "\n".join(disasm(prof, code, n)) + "\n\n")
    print(json.dumps({k: report[k] for k in ("input", "stage2", "emulator_cross_check")}, indent=1))
    print(f"strings: {len(strings)} ({len(report['decoy_strings'])} decoys); unreferenced resources: {unused_res}")


if __name__ == "__main__":
    main()
