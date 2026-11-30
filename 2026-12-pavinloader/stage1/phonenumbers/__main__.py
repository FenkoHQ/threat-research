"""Analyze the known PhoneNumbers.dll bootstrap layout without loading it."""

import argparse
from dataclasses import asdict
from hashlib import sha256
import json
from pathlib import Path
from .inspect_il import Assembly
from .outer import Bootstrap, Profile


PHONE_SHA256 = "a53311077a63b1799c8741a490f3dcc5590ea44aea2afd52a7d5c4e0f60c853b"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("assembly", type=Path)
    parser.add_argument("command", choices=("profile", "disasm", "inner-disasm", "lift", "config", "trace"))
    parser.add_argument("--export", type=Path, help="Export the decoded PE as a new .inert file")
    parser.add_argument("--clean", type=Path, help="Reference PhoneNumbers.dll for TypeDef comparison")
    args = parser.parse_args()
    if args.export and (args.command != "lift" or args.export.suffix != ".inert"):
        parser.error("--export requires the lift command and a new .inert file path")
    data = args.assembly.read_bytes()
    digest = sha256(data).hexdigest()
    if digest != PHONE_SHA256:
        parser.exit(1, f"Unsupported PhoneNumbers.dll build (SHA-256 {digest})\n")
    asm = Assembly(data)
    profile = Profile.extract(asm)
    vm = Bootstrap(asm, profile)
    if args.command == "profile":
        report = asdict(profile)
        if args.clean:
            clean = Assembly(args.clean.read_bytes())
            names = {clean.type_name(i) for i in range(1, len(clean.tables.TypeDef.rows) + 1)}
            report["added_types"] = {hex(0x02000000 | i): asm.type_name(i)
                                     for i in range(1, len(asm.tables.TypeDef.rows) + 1)
                                     if asm.type_name(i) not in names}
            actual_names = {asm.type_name(i) for i in range(1, len(asm.tables.TypeDef.rows) + 1)}
            report["removed_types"] = sorted(names - actual_names)
    elif args.command == "disasm":
        report = [list(vm.disassemble(program)) for program in range(len(vm.entries))]
    elif args.command == "lift":
        payload = vm.run(0)
        inner = Assembly(payload)
        report = {"size": len(payload), "sha256": sha256(payload).hexdigest(),
                  "assembly": str(inner.tables.Assembly.rows[0].Name), "events": vm.events}
        if args.export:
            with args.export.open("xb") as stream:
                stream.write(payload)
    elif args.command in ("inner-disasm", "config", "trace"):
        from .inner import config, disassemble_programs, request_trace
        payload = vm.run(0)
        embedded = Assembly(payload)
        if args.command == "inner-disasm":
            report = disassemble_programs(embedded)
        else:
            embedded_config = config(embedded)
            if args.command == "trace":
                report = request_trace(embedded_config)
            else:
                tables = [vm.run(1), vm.run(2)]
                report = {
                    "bootstrap_startup_wait": profile.startup_wait,
                    "bootstrap_strings": [tables[index >> 16][index & 0xFFFF] for index in profile.string_ids],
                    "embedded_assembly": {"sha256": sha256(payload).hexdigest(), **embedded_config},
                }
    print(json.dumps(report, indent=2, ensure_ascii=True))


if __name__ == "__main__":
    main()
