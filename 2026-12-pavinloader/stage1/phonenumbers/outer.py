"""Read the bootstrap profile from IL, disassemble and lift its six programs."""

from dataclasses import dataclass
from hashlib import blake2b
from itertools import cycle
import json
import operator
from pathlib import Path
from struct import calcsize, iter_unpack, unpack_from


MAP = json.loads(Path(__file__).with_name("opcodes.json").read_text(encoding="utf-8"))
MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1
ARITHMETIC = {"add": operator.add, "sub": operator.sub, "and": operator.and_,
              "or": operator.or_, "xor": operator.xor, "shl": operator.lshift,
              "shr.un": operator.rshift}


def constant(instr):
    op = instr.mnemonic
    if op in ("ldc.i4", "ldc.i4.s", "ldc.i8"):
        return instr.operand
    if op.startswith("ldc.i4."):
        suffix = op.rsplit(".", 1)[1]
        return -1 if suffix == "m1" else int(suffix)
    return None


def row_id(instr):
    return instr.operand.value & 0xFFFFFF


def constants(code, globals_=None):
    """Evaluate side-effect-free integer fragments used in literal initializers."""
    stack = []
    for instr in code:
        op = instr.mnemonic
        value = constant(instr)
        if value is not None:
            bits = 64 if op == "ldc.i8" else 32
            stack.append((value & ((1 << bits) - 1), bits))
        elif op == "ldsfld":
            stack.append((globals_[row_id(instr)], 64))
        elif op in ARITHMETIC:
            right, right_bits = stack.pop()
            left, left_bits = stack.pop()
            bits = left_bits if op in ("shl", "shr.un") else max(left_bits, right_bits)
            if op in ("shl", "shr.un"):
                right &= bits - 1
            stack.append((ARITHMETIC[op](left, right) & ((1 << bits) - 1), bits))
        elif op.startswith("conv."):
            value, _ = stack.pop()
            width = {"conv.u1": 8, "conv.u2": 16, "conv.u4": 32, "conv.i4": 32}[op]
            stack.append((value & ((1 << width) - 1), 32))
        else:
            raise ValueError(f"Unsupported literal operation {op} at {instr.offset:#x}")
    return [value for value, _ in stack]


def pairs(code, helper, mnemonic):
    return [left ^ right for a, b, call in zip(code, code[1:], code[2:])
            if call.mnemonic == "call" and call.operand.value == helper
            and a.mnemonic.startswith(mnemonic) and b.mnemonic.startswith(mnemonic)
            and (left := constant(a)) is not None and (right := constant(b)) is not None]


def words(params):
    return b"".join((value & MASK64).to_bytes(8, "little") for value in params)


def arrays(code, pattern, store):
    result = {}
    for index in range(2, len(code)):
        if code[index].mnemonic != store or not pattern(code[index - 3:index - 2]):
            continue
        slot, value = (constant(instr) for instr in code[index - 2:index])
        if slot is not None and value is not None:
            result[slot] = value
    return result


def literal_strings(asm, code, globals_):
    found = []
    active = None
    start = 0
    for index, instr in enumerate(code):
        op = instr.mnemonic
        if op not in ("newobj", "newarr", "stelem.i2", "call", "callvirt"):
            continue
        name = asm.token_name(instr.operand.value) if hasattr(instr.operand, "value") else ""
        if (op, name) in (("newobj", "System.Text.StringBuilder::.ctor"), ("newarr", "System.Char")):
            active = op
            chars = []
            start = index + 1
        elif active == "newobj" and name == "System.Text.StringBuilder::Append":
            value, = constants(code[start:index], globals_)
            chars.append(chr(value))
            start = index + 1
        elif active == "newarr" and op == "stelem.i2":
            slot, value = constants(code[start + 1:index], globals_)
            if slot != len(chars):
                raise ValueError("Unexpected char initializer order")
            chars.append(chr(value))
            start = index + 1
        elif (active == "newobj" and name == "System.Object::ToString") or (
            active == "newarr" and name == "System.String::.ctor"
        ):
            found.append("".join(chars))
            active = None
    return found


@dataclass
class Profile:
    resource: str
    xor_hex: str
    pin_hex: str
    pin_digest_size: int
    pin_key_hex: str
    pin_salt_hex: str
    pin_person_hex: str
    payload_resource: str
    string_resources: list[str]
    string_key_hex: str
    string_salt_hex: str
    string_person_hex: str
    string_ids: list[int]
    dispatch: dict[int, int]
    fallback: list[int]
    entry_candidates: list[str]
    startup_wait: dict[str, int]

    @classmethod
    def extract(cls, asm):
        # Locate the named task in the verified PhoneNumbers layout.
        owner = next(name.rsplit("::", 1)[0] for name in asm.methods.values()
                     if name.endswith("::Execute") and name.startswith("PhoneNumbers.Internal."))
        owned = [i for i, name in asm.methods.items()
                 if name.startswith((owner + "::", owner + "+"))]
        bodies = {i: asm.instructions(i) for i in owned}

        def named(code, name):
            return [i for i, instr in enumerate(code) if instr.mnemonic in ("call", "callvirt", "newobj")
                    and asm.token_name(instr.operand.value) == name]

        entry = next(code for code in bodies.values()
                     if len(named(code, "System.BitConverter::ToUInt64")) >= 2
                     and named(code, "System.Reflection.Assembly::GetManifestResourceStream"))
        before_reader = named(entry, "System.Reflection.Assembly::GetManifestResourceStream")[0]
        globals_ = {}
        for code in bodies.values():
            for i, instr in enumerate(code):
                if instr.mnemonic != "stsfld" or i < 1:
                    continue
                if code[i - 1].mnemonic == "ldc.i8":
                    globals_[row_id(instr)] = constant(code[i - 1]) & MASK64
                elif i >= 3 and [x.mnemonic for x in code[i - 3:i]] == ["ldsfld", "ldsfld", "xor"]:
                    globals_[row_id(instr)] = constants(code[i - 3:i], globals_)[0]
        resource, = literal_strings(asm, entry[:before_reader], globals_)
        pin_sites = named(entry, "System.BitConverter::ToUInt64")[:2]
        xor_helper = entry[pin_sites[0] + 3].operand.value
        pin = words(pairs(entry[pin_sites[0]:pin_sites[1] + 4], xor_helper, "ldc.i8"))
        hash_helper = next(instr for instr in reversed(entry[:pin_sites[0]])
                           if instr.mnemonic == "call")
        hash_code = bodies[row_id(hash_helper)]
        key_params = pairs(hash_code, xor_helper, "ldc.i8")
        if len(key_params) != 12:
            raise ValueError("Unsupported bootstrap MAC parameter layout")
        end_call = [instr for instr in hash_code if instr.mnemonic == "call"][-2]
        digest_size, = pairs(hash_code, end_call.operand.value, "ldc.i4")[-1:]
        start_key = next(i for i in range(pin_sites[1], len(entry))
                         if entry[i].mnemonic == "newarr" and constant(entry[i - 1]) == 8)
        closure_at = next(i for i in range(start_key, len(entry)) if entry[i].mnemonic == "ldftn")
        key = arrays(entry[start_key:closure_at], lambda p: p and p[0].mnemonic == "ldfld", "stelem.i1")
        xor_key = bytes(key[i] for i in range(8))
        closure = bodies[row_id(entry[closure_at])]
        action_arrays = named(closure, "System.Action::.ctor")
        dispatch = {}
        fallback = []
        for n, i in enumerate(action_arrays):
            operand = next(constant(instr) for instr in reversed(closure[i - 9:i - 1])
                           if constant(instr) is not None)
            handler = row_id(closure[i - 1])
            if n < 6:
                if operand != n:
                    raise ValueError("Unsupported fallback order")
                fallback.append(handler)
            else:
                dispatch[operand] = handler
        if len(dispatch) != len(MAP["overrides_in_il_order"]):
            raise ValueError("Unsupported bootstrap dispatch layout")
        native = bodies[list(dispatch.values())[11]]
        table_params = pairs(native, xor_helper, "ldc.i8")
        all_resources = asm.resources()
        native_strings = []
        for instr in native:
            if instr.mnemonic == "ldftn":
                native_strings.extend(literal_strings(asm, bodies[row_id(instr)], globals_))
        native_strings.extend(literal_strings(asm, native, globals_))
        payload, *tables = dict.fromkeys(s for s in native_strings if s in all_resources)
        if len(tables) != 2 or len(table_params) != 8:
            raise ValueError("Unsupported string table parameter layout")

        string_ids = []
        for i, name in asm.methods.items():
            if not name.startswith("PhoneNumbers.Internal."):
                continue
            code = asm.instructions(i)
            members = arrays(code, lambda p: p and p[0].mnemonic == "dup", "stelem.i4")
            if len(members) == 64 and all((value >> 16) < 2 for value in members.values()):
                string_ids = [members[idx] for idx in range(64)]
                break
        candidates = literal_strings(asm, entry[before_reader:], globals_)
        for instr in entry:
            if instr.mnemonic == "ldftn":
                candidates.extend(literal_strings(asm, bodies.get(row_id(instr), []), globals_))
        startup_wait = {}
        for site in named(entry, "System.Math::Min"):
            if entry[site - 1].mnemonic != "call":
                continue
            helper = entry[site - 1].operand.value
            values = pairs(entry[max(0, site - 45):site], helper, "ldc.i4")
            if len(values) != 6 or values[2] != values[5]:
                continue
            startup_wait = dict(zip(
                ("base_ms", "jitter_tick_mask", "chunk_threshold_ms", "chunk_base_ms",
                 "chunk_tick_mask", "chunk_cap_ms"), values
            ))
            startup_wait["max_total_ms"] = values[0] + values[1]
            break
        return cls(resource, xor_key.hex(), pin.hex(), digest_size, words(key_params[:8]).hex(),
                   words(key_params[8:10]).hex(), words(key_params[10:]).hex(),
                   payload, tables, words(table_params[:4]).hex(), words(table_params[4:6]).hex(),
                   words(table_params[6:]).hex(), string_ids, dispatch, fallback, candidates, startup_wait)


class Bootstrap:
    def __init__(self, asm, profile):
        self.asm = asm
        self.profile = profile
        self.resources = asm.resources()
        raw = self.resources[profile.resource]
        tag = blake2b(raw, digest_size=profile.pin_digest_size,
                      key=bytes.fromhex(profile.pin_key_hex), salt=bytes.fromhex(profile.pin_salt_hex),
                      person=bytes.fromhex(profile.pin_person_hex)).digest()
        if not tag.startswith(bytes.fromhex(profile.pin_hex)):
            raise ValueError("Bootstrap BLAKE2b pin mismatch")
        self.code = bytes(a ^ b for a, b in zip(raw, cycle(bytes.fromhex(profile.xor_hex))))
        self.entries = list(unpack_from(f"<{self.code[0]}H", self.code, 1))
        self.handlers = dict(zip(profile.dispatch, MAP["overrides_in_il_order"]))
        self.events = []

    def decode(self, pc):
        op = self.code[pc]
        label, fmt = self.handlers.get(op, (MAP["fallback_by_opcode_mod_6"][op % 6], ""))
        args = unpack_from("<" + fmt, self.code, pc + 1)
        return op, label, args, pc + 1 + calcsize("<" + fmt)

    def disassemble(self, program):
        pc = self.entries[program]
        end = self.entries[program + 1] if program + 1 < len(self.entries) else len(self.code)
        while pc < end:
            op, label, args, after = self.decode(pc)
            rec = {"pc": pc, "opcode": op, "instruction": label, "operands": args}
            if label in ("JUMP", "JUMP_ZERO"):
                rec["target"] = after + args[0]
            elif label == "NATIVE":
                rec["native"] = MAP["native"].get(str(args[0]), "UNMAPPED")
            yield rec
            pc = after + (label == "SKIP" or label == "SKIP_IF_ROOM" and after + 1 < len(self.code))

    def decrypt_table(self, index):
        raw = self.resources[self.profile.string_resources[index]]
        count, bank = unpack_from("<HB", raw)
        base = 3 + 6 * count
        params = {param: bytes.fromhex(getattr(self.profile, f"string_{param}_hex"))
                  for param in ("key", "salt", "person")}
        result = []
        for i in range(count):
            string_id, offset, size = unpack_from("<HHH", raw, 3 + 6 * i)
            encrypted = raw[base + offset:base + offset + size]
            if len(encrypted) != size:
                raise ValueError("String extends beyond resource")
            decoded = bytearray()
            for block, start in enumerate(range(0, size, 64)):
                seed = bytes([bank]) + string_id.to_bytes(2, "little") + block.to_bytes(4, "little")
                tag = blake2b(seed, **params).digest()
                decoded.extend(a ^ b for a, b in zip(encrypted[start:start + 64], tag))
            result.append(bytes(decoded))
        return result

    def run(self, program, probe=b"\0" * 5):
        stack, locals_ = [], [None] * 8
        pc = self.entries[program]
        locals_[2] = probe
        key = bytes(a ^ b for a, b in zip(self.asm.data[:32], self.asm.data[32:64]))
        native_ops = {
            0: lambda arg: b"",
            1: lambda length: bytearray(-(-length // 4) if length < 0 else length // 4),
            2: lambda: bytes(((key[0] | 1) * i + key[1]) & 255 for i in range(256)) + self.asm.data,
            3: lambda: self.resources[self.profile.payload_resource],
            4: lambda data: bytes(a ^ b for a, b in zip(data, cycle(key))),
            5: lambda data, offset: unpack_from("<i", data, offset)[0],
            6: self.decrypt_table,
            7: lambda table: [entry.decode("utf-8", errors="replace") for entry in table],
        }
        budget = 2_000_000 if program == 0 else 100_000
        # Lift the canonical loop after verifying the complete instruction sequence.
        if program == 0 and self.matches_book_program():
            source = native_ops[3]()
            size = self.decode(self.entries[0] + 9)[2][0]
            if size < 0 or size % 4 or size > len(source):
                raise ValueError("Invalid book program extent")
            book = native_ops[2]()
            decoded = bytes(book[value] for (value,) in iter_unpack("<I", source[:size]))
            output = native_ops[4](decoded)
            self.events.append({"effect": "Assembly.Load", "simulated": True, "size": len(output),
                                "indexed_bytes": size, "ignored_trailer_bytes": len(source) - size})
            return output
        for _ in range(budget):
            _, label, args, pc = self.decode(pc)
            if label in ("PUSH_I8", "PUSH_I32"):
                stack.append(args[0])
            elif label == "RETURN":
                return stack.pop()
            elif label == "LOCAL_SET":
                locals_[args[0]] = stack.pop()
            elif label == "LOCAL_GET":
                stack.append(locals_[args[0]])
            elif label == "JUMP" or label == "JUMP_ZERO" and stack.pop() == 0:
                pc += args[0]
            elif label == "NATIVE":
                count = (1, 1, 0, 0, 1, 2, 1, 1)[args[0]]
                values = [stack.pop() for _ in range(count)][::-1]
                stack.append(native_ops[args[0]](*values))
                if args[0] == 4:
                    self.events.append({"effect": "Assembly.Load", "simulated": True,
                                        "size": len(stack[-1])})
            elif label in ("ADD_I32", "SUB_I32", "XOR_I32", "REM_I32"):
                right = stack.pop()
                left = stack.pop()
                op = {"ADD_I32": operator.add, "SUB_I32": operator.sub, "XOR_I32": operator.xor,
                      "REM_I32": lambda a, b: a % abs(b) if a >= 0 else -((-a) % abs(b))}[label]
                value = op(left, right)
                stack.append(((value + (1 << 31)) & MASK32) - (1 << 31))
            elif label == "BYTE_LENGTH":
                stack.append(len(stack.pop()))
            elif label == "BYTE_GET":
                index = stack.pop()
                data = stack.pop()
                if not 0 <= index < len(data):
                    raise ValueError("VM byte array index is out of range")
                stack.append(data[index])
            elif label == "BYTE_SET":
                value, index, data = stack.pop(), stack.pop(), stack.pop()
                if not 0 <= index < len(data):
                    raise ValueError("VM byte array index is out of range")
                data[index] = value & 255
            elif label == "SKIP" or label == "SKIP_IF_ROOM" and pc + 1 < len(self.code):
                pc += 1
            elif label == "XOR_TOP_5A_IF_PRESENT" and stack:
                stack[-1] ^= 0x5A
            elif label == "DROP_IF_TWO" and len(stack) > 1:
                stack.pop()
            elif label == "PUSH_ZERO_GUARDED" and len(stack) < 14:
                stack.append(0)
        raise ValueError(f"Program {program} exceeded the instruction budget")

    def matches_book_program(self):
        # Match semantic instructions, including branch destinations, after opcode remapping.
        expected = [
            ("NATIVE", (2,)), ("LOCAL_SET", (7,)), ("NOP", ()),
            ("NATIVE", (3,)), ("LOCAL_SET", (1,)), ("PUSH_I32", ()),
            ("LOCAL_SET", (5,)), ("NOP", ()), ("LOCAL_GET", (5,)),
            ("NATIVE", (1,)), ("LOCAL_SET", (3,)), ("NOP", ()),
            ("PUSH_I8", (0,)), ("LOCAL_SET", (0,)), ("PUSH_I8", (0,)), ("LOCAL_SET", (4,)),
            ("LOCAL_GET", (4,)), ("LOCAL_GET", (5,)), ("SUB_I32", ()), ("JUMP_ZERO", (32,)),
            ("LOCAL_GET", (3,)), ("LOCAL_GET", (0,)), ("LOCAL_GET", (7,)),
            ("LOCAL_GET", (1,)), ("LOCAL_GET", (4,)), ("NATIVE", (5,)),
            ("BYTE_GET", ()), ("BYTE_SET", ()), ("NOP", ()),
            ("LOCAL_GET", (0,)), ("PUSH_I8", (1,)), ("ADD_I32", ()), ("LOCAL_SET", (0,)),
            ("LOCAL_GET", (4,)), ("PUSH_I8", (4,)), ("ADD_I32", ()), ("LOCAL_SET", (4,)),
            ("JUMP", (-40,)), ("NOP", ()), ("LOCAL_GET", (3,)), ("NATIVE", (4,)),
            ("NOP", ()), ("NOP", ()), ("NOP", ()), ("RETURN", ()),
        ]
        return expected == [(rec["instruction"], () if rec["instruction"] == "PUSH_I32" else rec["operands"])
                            for rec in self.disassemble(0)]
