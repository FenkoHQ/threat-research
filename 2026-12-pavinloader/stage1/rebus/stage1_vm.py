"""PavinLoader stage-1 bootstrap VM: disassembler + emulator (Rebus.dll build 9aa2f6dd).

The loader's stack VM has a 256-entry dispatch table with 26 overrides.
Unassigned slots select one of six handlers by opcode modulo 6. Each byte
is XORed with the corresponding byte of a repeating eight-byte key.
Program N starts at the u16 stored at header offset 1 + 2N.

Nothing here executes the payload: sub-op 5 (AppDomain.Load) is emulated as "return the decrypted
bytes" so they can be written to disk for static analysis.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

MAP = json.loads(Path(__file__).with_name("opcodes.json").read_text(encoding="utf-8"))
PROFILE = {
    "key": bytes([0x41, 0x71, 0xE0, 0xF1, 0x9E, 0x98, 0x42, 0x4B]),
    "res_code": "Rebus.Resources.gsijgogjf",
    "res_payload": "Rebus.Config.wmoucjhfy",
    "res_strtabs": ["Rebus.Layout.uczhpdmo", "Rebus.Resources.gcgqql"],
    "strtab_seed": bytes([31, 171, 156, 41, 214, 230, 121, 36, 30, 81, 138, 228, 24, 235, 141, 71]),
    "ops": {int(opcode): name for opcode, name in MAP["overrides"].items()},
}
FILLER = MAP["fallback_by_opcode_mod_6"]
NATIVE = {int(opcode): name for opcode, name in MAP["native"].items()}


def opname(prof, op):
    return prof["ops"].get(op, "~" + FILLER[op % 6])


def xorshift32(x):
    x ^= (x << 13) & 0xFFFFFFFF
    x ^= x >> 17
    x ^= (x << 5) & 0xFFFFFFFF
    return x


def decrypt_strtab(blob: bytes, seed16: bytes) -> list:
    """Sub-op 6: per-resource string table. Header u16 count, u8 salt, then count x (u16 perm, u16 off, u16 len)."""
    count, salt = struct.unpack_from("<HB", blob)
    s = 0x9E3779B9 ^ salt
    for i in range(16):
        s ^= (seed16[i] << ((i & 3) * 8)) & 0xFFFFFFFF
        s = xorshift32(s)
    k32, k64 = bytearray(32), bytearray(64)
    for i in range(32):
        s = xorshift32(s); k32[i] = s & 0xFF
    for i in range(64):
        s = xorshift32(s); k64[i] = s & 0xFF
    sbox = list(range(256))
    for i in range(255, 0, -1):
        s = xorshift32(s); j = s % (i + 1); sbox[i], sbox[j] = sbox[j], sbox[i]
    primes = [3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47]
    s = xorshift32(s); mul = primes[s % 14]
    s = xorshift32(s); add = 17 + s % 235
    data0 = 3 + count * 6
    out = []
    for e in range(count):
        p, off, ln = struct.unpack_from("<HHH", blob, 3 + e * 6)
        out.append(bytes(blob[data0 + off + i] ^ k32[i % 32] ^ sbox[(i * mul + p) & 0xFF]
                         ^ k64[((i + salt * add) % 64 + 64) % 64] for i in range(ln)))
    return out


class VM:
    def __init__(self, prof, code, resources, self_bytes, trace=None):
        self.p, self.code, self.res, self.self_bytes, self.trace = prof, code, resources, self_bytes, trace
        self.api = None  # 32-byte key derived from the loader's own file

    def b(self, i):
        return self.code[i] ^ self.p["key"][i & 7]

    def entry(self, n):
        return self.b(1 + 2 * n) | (self.b(2 + 2 * n) << 8)

    def native(self, sub, st):
        if sub == 0:
            st.append(self.res[self.p["res_payload"]])
        elif sub == 1:
            fb = self.self_bytes
            self.api = bytearray(32)
            for i in range(min(len(fb), 64)):
                self.api[i % 32] ^= fb[i]
            m, a = self.api[0] | 1, self.api[1]
            st.append(bytes((m * i + a) & 0xFF for i in range(256)) + fb)
        elif sub == 2:
            st.append(bytearray(st.pop() // 4))
        elif sub == 3:
            idx = st.pop(); arr = st.pop(); st.append(struct.unpack_from("<i", arr, idx)[0])
        elif sub == 4:
            st.pop(); st.append(bytearray())
        elif sub == 5:
            arr = bytearray(st.pop())
            for i in range(len(arr)):
                arr[i] ^= self.api[i & 31]
            st.append(("ASSEMBLY", bytes(arr)))
        elif sub == 6:
            st.append(decrypt_strtab(self.res[self.p["res_strtabs"][st.pop()]], self.p["strtab_seed"]))
        elif sub == 7:
            st.append([x.decode("utf-8", "replace") for x in st.pop()])
        else:
            raise ValueError(f"native sub {sub}")

    def run(self, n, max_steps=500_000_000):
        pc, st, loc, steps = self.entry(n), [], [None] * 8, 0
        to_i32 = lambda v: ((v + 0x80000000) & 0xFFFFFFFF) - 0x80000000
        while steps < max_steps:
            steps += 1
            op = self.b(pc); pc += 1
            name = opname(self.p, op)
            if self.trace and steps <= self.trace:
                print(f"  {pc - 1:04x} {op:3} {name:10} sp={len(st)}", file=sys.stderr)
            n_ = name.lstrip("~")
            if n_ == "NOP":
                pass
            elif n_ == "PUSH_I8":
                v = self.b(pc); pc += 1; st.append(v - 256 if v > 127 else v)
            elif n_ == "PUSH_I32":
                st.append(to_i32(sum(self.b(pc + i) << (8 * i) for i in range(4)))); pc += 4
            elif n_ == "PUSH0":
                if len(st) < 14: st.append(0)
            elif n_ == "SKIP1":
                pc += 1
            elif n_ == "SKIP1B":
                if pc + 1 < len(self.code): pc += 1
            elif n_ == "POP_SOFT":
                if len(st) > 1: st.pop()
            elif n_ == "XOR5A":
                if st: st[-1] = st[-1] ^ 0x5A
            elif n_ == "NATIVE":
                sub = self.b(pc); pc += 1; self.native(sub, st)
            elif n_ == "STLOC":
                i = self.b(pc); pc += 1; loc[i] = st.pop()
            elif n_ == "LDLOC":
                i = self.b(pc); pc += 1; st.append(loc[i])
            elif n_ == "STELEM":
                v, i, arr = st.pop(), st.pop(), st.pop(); arr[i] = v & 0xFF
            elif n_ == "LDELEM":
                i = st.pop(); arr = st.pop(); st.append(arr[i])
            elif n_ == "LDLEN":
                st.append(len(st.pop()))
            elif n_ in ("ADD", "SUB", "XOR", "MOD"):
                b_, a_ = st.pop(), st.pop()
                if n_ == "MOD":
                    r = abs(a_) % abs(b_); r = -r if a_ < 0 else r
                else:
                    r = {"ADD": a_ + b_, "SUB": a_ - b_, "XOR": a_ ^ b_}[n_]
                st.append(to_i32(r))
            elif n_ == "JMP":
                d = self.b(pc) | (self.b(pc + 1) << 8); d -= 65536 if d > 32767 else 0; pc += 2 + d
            elif n_ == "JZ":
                v = st.pop(); d = self.b(pc) | (self.b(pc + 1) << 8); d -= 65536 if d > 32767 else 0; pc += 2
                if v == 0: pc += d
            elif n_ == "RET":
                return st.pop(), steps
            else:
                raise ValueError(name)
        raise RuntimeError("step limit")


def lifted_program0(payload_res: bytes, self_bytes: bytes) -> bytes:
    """Program 0 lifted: payload is int32 offsets into (256-byte affine table || loader file), then XOR api."""
    api = bytearray(32)
    for i in range(min(len(self_bytes), 64)):
        api[i % 32] ^= self_bytes[i]
    m, a = api[0] | 1, api[1]
    book = bytes((m * i + a) & 0xFF for i in range(256)) + self_bytes
    if len(payload_res) % 4:
        raise ValueError("Book index resource is not aligned to 4 bytes")
    out = bytearray()
    for (index,) in struct.iter_unpack("<i", payload_res):
        if not 0 <= index < len(book):
            raise ValueError(f"Book index {index} is out of range")
        out.append(book[index])
    key = bytes(api) * (len(out) // 32 + 1)
    return bytes(x ^ y for x, y in zip(out, key))


def disasm(prof, code, n, limit=400):
    vm = VM(prof, code, {}, b"")
    pc, seen = vm.entry(n), 0
    lines = []
    while seen < limit and pc < len(code):
        op = vm.b(pc); name = opname(prof, op); start = pc; pc += 1; arg = ""
        n_ = name.lstrip("~")
        if n_ in ("PUSH_I8", "STLOC", "LDLOC"):
            v = vm.b(pc); pc += 1; arg = str(v - 256 if (n_ == "PUSH_I8" and v > 127) else v)
        elif n_ == "NATIVE":
            v = vm.b(pc); pc += 1; arg = f"{v} ({NATIVE.get(v, '?')})"
        elif n_ == "PUSH_I32":
            v = sum(vm.b(pc + i) << (8 * i) for i in range(4)); pc += 4; arg = f"0x{v:08x}"
        elif n_ in ("JMP", "JZ"):
            d = vm.b(pc) | (vm.b(pc + 1) << 8); d -= 65536 if d > 32767 else 0; pc += 2; arg = f"-> {pc + d:04x}"
        elif n_ in ("SKIP1", "SKIP1B"):
            arg = f"(junk {vm.b(pc):02x})"; pc += 1
        lines.append(f"{start:04x}  {op:3}  {name:11} {arg}")
        seen += 1
        if n_ == "RET":
            break
    return lines


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("resdir", type=Path, help="directory with the extracted manifest resources")
    ap.add_argument("loader", type=Path, help="the exact loader DLL")
    ap.add_argument("-o", "--out", type=Path, help="new .inert output file")
    ap.add_argument("--disasm", action="store_true")
    ap.add_argument("--trace", type=int, default=0)
    a = ap.parse_args()
    prof = PROFILE
    if a.out and (a.disasm or a.out.suffix != ".inert" or a.out.exists()):
        ap.error("--out requires a new .inert file and is incompatible with --disasm")

    def rd(name):
        return (a.resdir / name).read_bytes()

    code = rd(prof["res_code"])
    if a.disasm:
        for n in range(3):
            print(f"; program {n} @ {VM(prof, code, {}, b'').entry(n):04x}")
            print("\n".join(disasm(prof, code, n)))
        return
    res = {n: rd(n) for n in [prof["res_payload"], *prof["res_strtabs"]]}
    selfb = a.loader.read_bytes()
    vm = VM(prof, code, res, selfb, a.trace)
    for n in (1, 2):
        r, steps = vm.run(n)
        print(f"program {n}: {len(r)} strings ({steps} steps)")
        for i, s in enumerate(r):
            print(f"  [{n - 1}:{i:2}] {s!r}")
    # Cross-check: emulate program 0 on a 64 KiB slice of the payload, compare with the lifted version.
    full = res[prof["res_payload"]]
    vm.res = dict(res, **{prof["res_payload"]: full[:65536]})
    (_, emu), steps = vm.run(0)
    blob = lifted_program0(full, selfb)
    if emu != blob[:len(emu)]:
        raise ValueError("Lifted program 0 disagrees with the emulator")
    print(f"program 0: emulator == lifted on first {len(emu)} bytes ({steps} steps)")
    print(f"program 0: Assembly {len(blob)} bytes, sha256 {hashlib.sha256(blob).hexdigest()} head {blob[:4].hex()}")
    if a.out:
        with a.out.open("xb") as stream:
            stream.write(blob)
        print("wrote", a.out)


if __name__ == "__main__":
    main()
