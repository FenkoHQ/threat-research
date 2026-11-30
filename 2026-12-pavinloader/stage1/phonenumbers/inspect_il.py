"""Print CLR metadata and IL without loading an assembly."""

import argparse
from pathlib import Path

import dnfile
from dncil.cil.body.reader import read_method_body_from_bytes


class Assembly:
    def __init__(self, data):
        self.data = data
        self.pe = dnfile.dnPE(data=data)
        if self.pe.net is None:
            raise ValueError("Input is not a managed .NET assembly")
        self.tables = self.pe.net.mdtables
        self.parents = {entry.NestedClass.row_index: entry.EnclosingClass.row_index
                        for entry in self.tables.NestedClass or ()}
        self.methods = {}
        self.fields = {}
        self.field_rvas = {entry.Field.row_index: entry.Rva for entry in self.tables.FieldRva or ()}
        for index, row in enumerate(self.tables.TypeDef, 1):
            owner = self.type_name(index)
            for entries, names in ((row.MethodList, self.methods), (row.FieldList, self.fields)):
                for entry in entries:
                    names[entry.row_index] = f"{owner}::{entry.row.Name}"

    def type_name(self, index):
        row = self.tables.TypeDef.rows[index - 1]
        if index in self.parents:
            return f"{self.type_name(self.parents[index])}+{row.TypeName}"
        return ".".join(filter(None, (str(row.TypeNamespace), str(row.TypeName))))

    def token_name(self, value):
        table, index = divmod(value, 0x1000000)
        if table == 0x70:
            entry = self.pe.net.user_strings.get(index)
            return repr(str(entry)) if entry else "''"
        if table == 2:
            return self.type_name(index)
        if table == 4:
            return self.fields[index]
        if table == 6:
            return self.methods[index]
        if table == 1:
            row = self.tables.TypeRef.rows[index - 1]
            return f"{row.TypeNamespace}.{row.TypeName}"
        if table == 10:
            row = self.tables.MemberRef.rows[index - 1]
            owner = row.Class
            prefix = {
                "TypeRef": lambda: f"{owner.row.TypeNamespace}.{owner.row.TypeName}",
                "TypeDef": lambda: self.type_name(owner.row_index),
            }.get(type(owner.table).__name__, lambda: type(owner.table).__name__)()
            return f"{prefix}::{row.Name}"
        return f"0x{value:08x}"

    def instructions(self, index):
        row = self.tables.MethodDef.rows[index - 1]
        if not row.Rva or row.ImplFlags.miNative or row.ImplFlags.miRuntime:
            return []
        offset = self.pe.get_offset_from_rva(row.Rva)
        return read_method_body_from_bytes(memoryview(self.data)[offset:]).instructions

    def resources(self):
        return {str(resource.name): resource.data for resource in self.pe.net.resources or ()
                if isinstance(resource.data, bytes)}

    def field_data(self, index):
        field = self.tables.Field.rows[index - 1]
        signature = field.Signature.value
        if len(signature) < 3 or signature[:2] != b"\x06\x11":
            raise ValueError(f"{self.fields[index]} has no explicit value-type size")
        first = signature[2]
        if first < 0x80:
            coded = first
        elif first < 0xC0:
            coded = int.from_bytes(signature[2:4], "big") & 0x3FFF
        else:
            coded = int.from_bytes(signature[2:6], "big") & 0x1FFFFFFF
        if coded & 3:
            raise ValueError("Expected a local TypeDef")
        size = next(row.ClassSize for row in self.tables.ClassLayout if row.Parent.row_index == coded >> 2)
        offset = self.pe.get_offset_from_rva(self.field_rvas[index])
        return offset, self.data[offset:offset + size]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("assembly", type=Path)
    parser.add_argument("pattern", nargs="*", help="Method name substrings or metadata row indices")
    parser.add_argument("--list", action="store_true")
    args = parser.parse_args()
    asm = Assembly(args.assembly.read_bytes())
    for index, name in asm.methods.items():
        if args.pattern and not any(p in name if not p.isdecimal() else int(p) == index
                                    for p in args.pattern):
            continue
        row = asm.tables.MethodDef.rows[index - 1]
        print(f"{index} 0x{row.Rva:08x} {name}")
        if not args.list:
            for instr in asm.instructions(index):
                operand = instr.operand
                if type(operand).__name__ in ("Token", "StringToken"):
                    operand = asm.token_name(operand.value)
                print(f"  {instr.offset:04x} {instr.mnemonic:<14} {'' if operand is None else operand}")


if __name__ == "__main__":
    main()
