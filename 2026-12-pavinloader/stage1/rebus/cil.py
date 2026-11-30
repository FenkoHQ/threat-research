"""Minimal CIL method-body reader on top of dnfile. Read-only; never executes anything."""
import struct
from dataclasses import dataclass

import dnfile

# operand kinds: 0 none, 1 int8/uint8, 2 int16, 4 int32/token, 8 int64/float64, 'f4' float32, 'sw' switch
_ONE = {
    0x00: ("nop", 0), 0x01: ("break", 0), 0x02: ("ldarg.0", 0), 0x03: ("ldarg.1", 0), 0x04: ("ldarg.2", 0),
    0x05: ("ldarg.3", 0), 0x06: ("ldloc.0", 0), 0x07: ("ldloc.1", 0), 0x08: ("ldloc.2", 0), 0x09: ("ldloc.3", 0),
    0x0A: ("stloc.0", 0), 0x0B: ("stloc.1", 0), 0x0C: ("stloc.2", 0), 0x0D: ("stloc.3", 0), 0x0E: ("ldarg.s", 1),
    0x0F: ("ldarga.s", 1), 0x10: ("starg.s", 1), 0x11: ("ldloc.s", 1), 0x12: ("ldloca.s", 1), 0x13: ("stloc.s", 1),
    0x14: ("ldnull", 0), 0x15: ("ldc.i4.m1", 0), 0x16: ("ldc.i4.0", 0), 0x17: ("ldc.i4.1", 0), 0x18: ("ldc.i4.2", 0),
    0x19: ("ldc.i4.3", 0), 0x1A: ("ldc.i4.4", 0), 0x1B: ("ldc.i4.5", 0), 0x1C: ("ldc.i4.6", 0), 0x1D: ("ldc.i4.7", 0),
    0x1E: ("ldc.i4.8", 0), 0x1F: ("ldc.i4.s", 1), 0x20: ("ldc.i4", 4), 0x21: ("ldc.i8", 8), 0x22: ("ldc.r4", 4),
    0x23: ("ldc.r8", 8), 0x25: ("dup", 0), 0x26: ("pop", 0), 0x27: ("jmp", 4), 0x28: ("call", 4), 0x29: ("calli", 4),
    0x2A: ("ret", 0), 0x2B: ("br.s", 1), 0x2C: ("brfalse.s", 1), 0x2D: ("brtrue.s", 1), 0x2E: ("beq.s", 1),
    0x2F: ("bge.s", 1), 0x30: ("bgt.s", 1), 0x31: ("ble.s", 1), 0x32: ("blt.s", 1), 0x33: ("bne.un.s", 1),
    0x34: ("bge.un.s", 1), 0x35: ("bgt.un.s", 1), 0x36: ("ble.un.s", 1), 0x37: ("blt.un.s", 1), 0x38: ("br", 4),
    0x39: ("brfalse", 4), 0x3A: ("brtrue", 4), 0x3B: ("beq", 4), 0x3C: ("bge", 4), 0x3D: ("bgt", 4), 0x3E: ("ble", 4),
    0x3F: ("blt", 4), 0x40: ("bne.un", 4), 0x41: ("bge.un", 4), 0x42: ("bgt.un", 4), 0x43: ("ble.un", 4),
    0x44: ("blt.un", 4), 0x45: ("switch", "sw"),
}
for i, n in enumerate(["ldind.i1", "ldind.u1", "ldind.i2", "ldind.u2", "ldind.i4", "ldind.u4", "ldind.i8", "ldind.i",
                       "ldind.r4", "ldind.r8", "ldind.ref", "stind.ref", "stind.i1", "stind.i2", "stind.i4", "stind.i8",
                       "stind.r4", "stind.r8", "add", "sub", "mul", "div", "div.un", "rem", "rem.un", "and", "or", "xor",
                       "shl", "shr", "shr.un", "neg", "not", "conv.i1", "conv.i2", "conv.i4", "conv.i8", "conv.r4",
                       "conv.r8", "conv.u4", "conv.u8"]):
    _ONE[0x46 + i] = (n, 0)
_ONE.update({0x6F: ("callvirt", 4), 0x70: ("cpobj", 4), 0x71: ("ldobj", 4), 0x72: ("ldstr", 4), 0x73: ("newobj", 4),
             0x74: ("castclass", 4), 0x75: ("isinst", 4), 0x76: ("conv.r.un", 0), 0x79: ("unbox", 4), 0x7A: ("throw", 0),
             0x7B: ("ldfld", 4), 0x7C: ("ldflda", 4), 0x7D: ("stfld", 4), 0x7E: ("ldsfld", 4), 0x7F: ("ldsflda", 4),
             0x80: ("stsfld", 4), 0x81: ("stobj", 4), 0x8C: ("box", 4), 0x8D: ("newarr", 4), 0x8E: ("ldlen", 0),
             0x8F: ("ldelema", 4), 0xA3: ("ldelem", 4), 0xA4: ("stelem", 4), 0xA5: ("unbox.any", 4),
             0xC2: ("refanyval", 4), 0xC3: ("ckfinite", 0), 0xC6: ("mkrefany", 4), 0xD0: ("ldtoken", 4),
             0xDD: ("leave", 4), 0xDE: ("leave.s", 1), 0xDF: ("stind.i", 0), 0xE0: ("conv.u", 0)})
for i, n in enumerate(["conv.ovf.i1.un", "conv.ovf.i2.un", "conv.ovf.i4.un", "conv.ovf.i8.un", "conv.ovf.u1.un",
                       "conv.ovf.u2.un", "conv.ovf.u4.un", "conv.ovf.u8.un", "conv.ovf.i.un", "conv.ovf.u.un"]):
    _ONE[0x82 + i] = (n, 0)
for i, n in enumerate(["ldelem.i1", "ldelem.u1", "ldelem.i2", "ldelem.u2", "ldelem.i4", "ldelem.u4", "ldelem.i8",
                       "ldelem.i", "ldelem.r4", "ldelem.r8", "ldelem.ref", "stelem.i", "stelem.i1", "stelem.i2",
                       "stelem.i4", "stelem.i8", "stelem.r4", "stelem.r8", "stelem.ref"]):
    _ONE[0x90 + i] = (n, 0)
for i, n in enumerate(["conv.ovf.i1", "conv.ovf.u1", "conv.ovf.i2", "conv.ovf.u2", "conv.ovf.i4", "conv.ovf.u4",
                       "conv.ovf.i8", "conv.ovf.u8"]):
    _ONE[0xB3 + i] = (n, 0)
for i, n in enumerate(["conv.u2", "conv.u1", "conv.i", "conv.ovf.i", "conv.ovf.u", "add.ovf", "add.ovf.un", "mul.ovf",
                       "mul.ovf.un", "sub.ovf", "sub.ovf.un", "endfinally"]):
    _ONE[0xD1 + i] = (n, 0)
_TWO = {0x00: ("arglist", 0), 0x01: ("ceq", 0), 0x02: ("cgt", 0), 0x03: ("cgt.un", 0), 0x04: ("clt", 0),
        0x05: ("clt.un", 0), 0x06: ("ldftn", 4), 0x07: ("ldvirtftn", 4), 0x09: ("ldarg", 2), 0x0A: ("ldarga", 2),
        0x0B: ("starg", 2), 0x0C: ("ldloc", 2), 0x0D: ("ldloca", 2), 0x0E: ("stloc", 2), 0x0F: ("localloc", 0),
        0x11: ("endfilter", 0), 0x12: ("unaligned.", 1), 0x13: ("volatile.", 0), 0x14: ("tail.", 0),
        0x15: ("initobj", 4), 0x16: ("constrained.", 4), 0x17: ("cpblk", 0), 0x18: ("initblk", 0), 0x19: ("no.", 1),
        0x1A: ("rethrow", 0), 0x1C: ("sizeof", 4), 0x1D: ("refanytype", 0), 0x1E: ("readonly.", 0)}


@dataclass
class Ins:
    off: int
    op: str
    arg: object = None


def ldc_value(ins):
    """Integer pushed by an ldc.i4* instruction, else None."""
    if ins.op.startswith("ldc.i4"):
        if ins.op == "ldc.i4.m1":
            return -1
        if ins.op in ("ldc.i4", "ldc.i4.s"):
            return ins.arg
        return int(ins.op.rsplit(".", 1)[1])
    return None


class Module:
    def __init__(self, path):
        self.path = path
        self.pe = dnfile.dnPE(path)
        self.md = self.pe.net.mdtables
        self.us = self.pe.net.user_strings

    # ---- metadata helpers ----
    def method_rows(self):
        return list(self.md.MethodDef.rows)

    def type_of_method(self):
        """Map MethodDef index (1-based) -> 'Namespace.Type'."""
        out = {}
        rows = list(self.md.TypeDef.rows)
        for t in rows:
            name = f"{t.TypeNamespace}.{t.TypeName}".lstrip(".")
            for m in t.MethodList:
                out[m.row_index] = name
        return out

    def user_string(self, token):
        s = self.us.get(token & 0xFFFFFF)
        return s.value if s is not None and hasattr(s, "value") else s

    def token_name(self, token):
        table, idx = token >> 24, token & 0xFFFFFF
        try:
            if table == 0x06:
                return str(self.md.MethodDef.rows[idx - 1].Name)
            if table == 0x0A:
                r = self.md.MemberRef.rows[idx - 1]
                return f"{r.Class.row.TypeName if hasattr(r.Class.row, 'TypeName') else '?'}::{r.Name}"
            if table == 0x04:
                return str(self.md.Field.rows[idx - 1].Name)
            if table == 0x01:
                r = self.md.TypeRef.rows[idx - 1]
                return f"{r.TypeNamespace}.{r.TypeName}"
            if table == 0x02:
                r = self.md.TypeDef.rows[idx - 1]
                return f"{r.TypeNamespace}.{r.TypeName}"
        except Exception:
            pass
        return f"tok_{token:08x}"

    def field_rva_data(self, field_row_index, size):
        for r in (self.md.FieldRva.rows if self.md.FieldRva else []):
            if r.Field.row_index == field_row_index:
                return self.pe.get_data(r.Rva, size)
        return None

    # ---- IL ----
    def body(self, method_row):
        rva = method_row.Rva
        if not rva:
            return None
        hdr = self.pe.get_data(rva, 12)
        if hdr[0] & 3 == 2:  # tiny
            size, start = hdr[0] >> 2, rva + 1
        else:
            size, start = struct.unpack_from("<I", hdr, 4)[0], rva + (hdr[1] >> 4) * 4
        return self.pe.get_data(start, size)

    def disasm(self, method_row):
        code = self.body(method_row)
        if code is None:
            return []
        out, i = [], 0
        while i < len(code):
            off = i
            b = code[i]; i += 1
            if b == 0xFE:
                name, kind = _TWO.get(code[i], (f"fe{code[i]:02x}", 0)); i += 1
            else:
                name, kind = _ONE.get(b, (f"op{b:02x}", 0))
            arg = None
            if kind == 1:
                arg = struct.unpack_from("<b" if name in ("ldc.i4.s",) or name.endswith(".s") and "br" in name or name in ("beq.s", "bge.s", "bgt.s", "ble.s", "blt.s", "bne.un.s", "bge.un.s", "bgt.un.s", "ble.un.s", "blt.un.s", "leave.s") else "<B", code, i)[0]; i += 1
            elif kind == 2:
                arg = struct.unpack_from("<H", code, i)[0]; i += 2
            elif kind == 4:
                arg = struct.unpack_from("<f" if name == "ldc.r4" else "<i", code, i)[0]; i += 4
                if name not in ("ldc.i4", "ldc.r4") and not name.startswith("b") and name not in ("leave",):
                    arg &= 0xFFFFFFFF
            elif kind == 8:
                arg = struct.unpack_from("<d" if name == "ldc.r8" else "<q", code, i)[0]; i += 8
            elif kind == "sw":
                n = struct.unpack_from("<I", code, i)[0]; i += 4
                arg = list(struct.unpack_from(f"<{n}i", code, i)); i += 4 * n
            out.append(Ins(off, name, arg))
        return out
