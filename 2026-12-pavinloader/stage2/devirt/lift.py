"""Lift PavinLoader's x64 inline interpreters without loading the managed assembly."""

import argparse
import csv
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import re
import struct


FETCH = ("ldloc", "ldind.i1", "stloc", "ldloc", "ldc.i4", "add", "stloc")
CONDITIONALS = {
    "blt": "clt", "blt.un": "clt.un", "bgt": "cgt", "bgt.un": "cgt.un",
    "beq": "ceq", "bne.un": "ne", "bge": "ge", "bge.un": "ge.un",
    "ble": "le", "ble.un": "le.un",
}
BINARY = {
    "add": "+", "sub": "-", "mul": "*", "and": "&", "or": "|", "xor": "^",
    "div": "/", "rem": "%", "rem.un": "%u", "shl": "<<", "shr": ">>", "shr.un": ">>>",
    "ceq": "==", "ne": "!=", "cgt": ">", "cgt.un": ">u", "clt": "<",
    "clt.un": "<u", "ge": ">=", "ge.un": ">=u", "le": "<=", "le.un": "<=u",
}
COMPARE = set(CONDITIONALS.values())
TOKENS = {
    "ldsfld", "ldsflda", "stsfld", "ldfld", "ldflda", "stfld", "call",
    "callvirt", "calli", "newobj", "newarr", "ldelema", "ldelem", "stelem",
    "box", "unbox", "unbox.any", "castclass", "isinst", "initobj", "ldtoken",
    "ldftn", "ldstr", "constrained.",
}
BASE = ("var", "program_base")
CURSOR = ("var", "operands")
START = ("var", "record_start")
EH_BASE = ("var", "eh_base")
UNKNOWN = ("var", "?")
AUX = ("var", "stack.aux")
SP = ("var", "sp")
UNKNOWN_FLOW = object()


class LiftError(Exception):
    pass


def numeric(op, left, right):
    if op.endswith(".un") and op != "ne":
        left, right = left & 0xffffffff, right & 0xffffffff
    match op:
        case "add": return left + right
        case "sub": return left - right
        case "mul": return left * right
        case "and": return left & right
        case "or": return left | right
        case "xor": return left ^ right
        case "div": return (abs(left) // abs(right)) * (-1 if (left < 0) != (right < 0) else 1)
        case "rem": return left - numeric("div", left, right) * right
        case "rem.un": return left % right
        case "shl": return left << (right & 63)
        case "shr" | "shr.un": return left >> (right & 63)
        case "ceq": return int(left == right)
        case "ne": return int(left != right)
        case "cgt" | "cgt.un": return int(left > right)
        case "clt" | "clt.un": return int(left < right)
        case "ge" | "ge.un": return int(left >= right)
        case "le" | "le.un": return int(left <= right)
    raise LiftError(f"unsupported integer operator {op}")


def binary(op, left, right):
    # Python integers do not encode the CIL operand width. Keep rem.un
    # symbolic instead of folding it as an i4 operation.
    if op != "rem.un" and isinstance(left, int) and isinstance(right, int):
        if op not in ("div", "rem") or right != 0:
            return numeric(op, left, right)
    if op == "add" and isinstance(left, int):
        left, right = right, left
    if op in ("add", "sub") and isinstance(right, int):
        if right == 0:
            return left
        if isinstance(left, tuple) and left[0] == "add" and isinstance(left[2], int):
            return binary("add", left[1], numeric(op, left[2], right))
        if op == "sub":
            return ("add", left, -right)
    return (op, left, right)


def relative(value, base):
    if value == base:
        return 0
    if isinstance(value, tuple) and value[0] == "add" and value[1] == base and isinstance(value[2], int):
        return value[2]
    return None


def children(value):
    if isinstance(value, tuple):
        yield value
        for element in value[1:]:
            yield from children(element)


@dataclass
class Outcome:
    stop: str
    pc: object
    condition: tuple
    effects: tuple
    changes: dict


@dataclass
class Handler:
    entry: int
    stack: tuple
    opcodes: list = field(default_factory=list)
    instructions: set = field(default_factory=set)
    reads: set = field(default_factory=set)
    tables: set = field(default_factory=set)
    outcomes: list = field(default_factory=list)
    capped: bool = False
    stop_reasons: set = field(default_factory=set)
    fingerprint: str = ""
    family: str = ""


@dataclass
class State:
    index: int
    stack: list
    locals: dict
    conditions: list
    effects: list
    visited: set

    def fork(self, index, test, expect):
        return State(index, self.stack.copy(), self.locals.copy(),
                     [*self.conditions, (test, expect)], self.effects.copy(), self.visited.copy())


class Interpreter:
    def __init__(self, method, symbols, slots):
        self.method = method
        self.token = method["Token"]
        self.symbols = symbols
        self.slots = slots
        self.types = method["Locals"]
        self.il = [(i["Offset"], i["Op"], i["Arg"]) for i in method["Il"]]
        self.offsets = {offset: i for i, (offset, _, _) in enumerate(self.il)}
        fetches = [i for i in range(len(self.il) - len(FETCH))
                   if tuple(ins[1] for ins in self.il[i:i + len(FETCH)]) == FETCH
                   and self.il[i][2] == self.il[i + 3][2] == self.il[i + 6][2]
                   and self.il[i + 4][2] == 1]
        if len(fetches) != 1:
            raise LiftError(f"expected one opcode fetch, found {len(fetches)}")
        self.fetch = fetches[0]
        self.dispatch = self.fetch + len(FETCH)
        self.pc = self.il[self.fetch][2]
        self.opcode = self.il[self.fetch + 2][2]
        self.start = self.il[self.fetch - 1][2]
        self.loop = self.fetch - 8
        if tuple(ins[1] for ins in self.il[self.loop:self.fetch]) not in (
            ("nop", "ldloc", "ldc.i4", "bne.un", "br", "nop", "ldloc", "stloc"),
            ("nop", "ldloc", "ldc.i4", "bne.un", "leave", "nop", "ldloc", "stloc"),
        ):
            raise LiftError("expected loop guard and instruction-start save")
        self.exit_flag = self.il[self.loop + 1][2]
        self.epilogue = self.offsets[self.il[self.loop + 4][2]]
        self.fields = method["Fields"]
        if len(self.fields) != 1 + bool(method["Regions"]):
            raise LiftError("expected a program FieldRVA and one additional FieldRVA for a CLR catch")
        self.code = bytes.fromhex(symbols[self.fields[0]]["Hex"])
        self.eh = bytes.fromhex(symbols[self.fields[1]]["Hex"]) if len(self.fields) > 1 else b""
        self.roles = {self.pc: "pc", self.start: "record_start", self.exit_flag: "exit_flag",
                      self.opcode: "opcode"}
        self.known = {self.pc: CURSOR, self.start: START, self.exit_flag: 0}
        self.allocations = []
        self.setup_roles()
        aux_locals = {local for local, role in self.roles.items() if role == "stack.aux"}
        self.aux_entry_known = method["Init"] and self.sp is not None and bool(aux_locals) and all(
            not (arg == self.sp and op in ("stloc", "ldloca"))
            and not (op in ("ldloc", "ldloca") and arg in aux_locals)
            for _, op, arg in self.il[:self.loop]
        )
        self.handlers = {}
        self.default_handler = None
        self.route_all()

    def setup_roles(self):
        stack_prologue = None
        for i, (_, op, arg) in enumerate(self.il[:self.loop]):
            if op == "ldsflda" and arg in self.fields:
                local = self.il[i + 1][2]
                role, value = ("program_base", BASE) if arg == self.fields[0] else ("eh_base", EH_BASE)
                self.roles[local] = role
                self.known[local] = value
            if op == "mul" and self.il[i - 1][1] == "ldc.i4" and self.il[i + 1][1] == "stloc":
                local = self.il[i + 1][2]
                value = self.il[i - 1][2]
                self.roles[local] = f"width{value}"
                self.known[local] = value
                if value == 8 and stack_prologue is None:
                    stack_prologue = len(self.allocations)
            if op == "newarr":
                j = i + 1
                if self.il[j][1] == "dup":
                    j += 1
                    pinned = self.il[j][2]
                    j += 1
                else:
                    pinned = None
                if self.il[j][1] != "stloc":
                    continue
                size_ins = self.il[i - 1] if self.il[i - 1][1] != "br" else self.il[i - 2]
                count = size_ins[2] if size_ins[1] == "ldc.i4" else "?"
                self.allocations.append((self.il[j][2], pinned, self.symbols[arg]["Name"], count))
        if stack_prologue is None:
            raise LiftError("operand stride prologue not found")
        index = Counter()
        bit_banks = [n for n, (_, _, element, _) in enumerate(self.allocations) if element == "System.Int64"]
        bits = bit_banks[-1] if bit_banks else -1
        for n, (local, pinned, element, _) in enumerate(self.allocations):
            index[element] += 1
            which = index[element]
            basic = {
                "System.Byte": "stack.tag", "System.Object": "stack.ref",
                "System.Int32": "stack.aux", "System.Int64": "stack.bits",
            }
            if n < stack_prologue:
                name = "string_scratch"
            elif n < stack_prologue + 3:
                name = basic.get(element, f"bank{n}")
            elif n == bits:
                name = "stack.bits"
            elif element == "System.Object":
                name = "frame.ref"
            else:
                name = f"frame.{element.split('.')[-1].lower()}{which}"
            self.roles[local] = name
            if pinned is not None:
                self.roles[pinned] = name
        increments = Counter()
        for i in range(self.dispatch, len(self.il) - 3):
            a, b, c, d = self.il[i:i + 4]
            if (a[1], b[1], c[1], d[1]) not in (
                ("ldloc", "ldc.i4", "add", "stloc"),
                ("ldloc", "ldc.i4", "sub", "stloc"),
            ):
                continue
            if a[2] == d[2] and a[2] not in self.roles:
                increments[a[2]] += 1
        self.sp = increments.most_common(1)[0][0] if increments else None
        if self.sp is not None:
            self.roles[self.sp] = "sp"

    def route(self, opcode):
        """Evaluate only the integer comparison tree. All VM effects stay symbolic."""
        i = self.dispatch
        stack = []
        while True:
            _, op, arg = self.il[i]
            if op == "ldloc" and arg == self.opcode:
                stack.append(opcode)
            elif op == "ldc.i4":
                stack.append(arg)
            elif op in BINARY and len(stack) >= 2:
                right, left = stack.pop(), stack.pop()
                stack.append(numeric(op, left, right))
            elif op in CONDITIONALS and len(stack) >= 2:
                right, left = stack.pop(), stack.pop()
                if numeric(CONDITIONALS[op], left, right):
                    i = self.offsets[arg]
                    continue
            elif op == "br":
                if self.offsets[arg] < self.dispatch:
                    break
                i = self.offsets[arg]
                continue
            elif op != "nop":
                break
            i += 1
        return i, tuple(stack)

    def route_all(self):
        first = self.il[self.dispatch + 1][2]
        last = self.il[self.dispatch + 4][2]
        if not (0 < first <= last < 256):
            raise LiftError(f"invalid dispatch range {first}..{last}")
        for opcode in range(first, last + 1):
            key = self.route(opcode)
            self.handlers.setdefault(key, Handler(*key)).opcodes.append(opcode)
        default = self.route(0)
        if any(self.route(opcode) != default for opcode in range(256) if not first <= opcode <= last):
            raise LiftError("out-of-range dispatch has multiple handler entries")
        self.default_handler = self.handlers.setdefault(default, Handler(*default))
        self.by_opcode = dict(sorted((opcode, h) for h in self.handlers.values() for opcode in h.opcodes))

    def local(self, i):
        return ("var", self.roles.get(i, f"v{i}"))

    def format_symbol(self, token):
        sym = self.symbols.get(token)
        if sym is None:
            return f"0x{token:08x}"
        if token >> 24 == 0x70:
            return json.dumps(sym["Name"], ensure_ascii=True)
        sig = sym["Sig"]
        if sig:
            return f"{sym['Name']}({', '.join(sig['Args'])}):{sig['Return']}"
        return sym["Name"]

    def instruction(self, i):
        offset, op, arg = self.il[i]
        if op in TOKENS:
            arg = self.format_symbol(arg)
        elif op in CONDITIONALS or op in ("br", "leave", "brfalse", "brtrue"):
            arg = f"IL_{arg:04x}"
        elif op in ("ldloc", "stloc", "ldloca"):
            arg = f"v{arg} ({self.roles[arg]})" if arg in self.roles else f"v{arg}"
        return f"IL_{offset:04x}  {op:12s} {'' if arg is None else arg}".rstrip()

    def indirect(self, handler, op, address):
        offset = relative(address, CURSOR)
        if offset is not None:
            kind = op.split(".", 1)[1]
            handler.reads.add((offset, kind))
            return ("operand", offset, kind)
        if isinstance(address, tuple) and address[0] == "unative":
            address = address[1]
        return ("load", op.split(".", 1)[1], address)

    def walk(self, handler):
        queue = deque([State(handler.entry, list(handler.stack), {}, [], [], set())])
        steps = 0
        states = 0
        while queue:
            state = queue.popleft()
            states += 1
            if states > 96:
                handler.capped = True
                handler.stop_reasons.add("state-cap")
                break
            stack, locals_, effects = state.stack, state.locals, state.effects
            stop = None
            while stop is None:
                i = state.index
                steps += 1
                if steps > 10000:
                    handler.capped = True
                    handler.stop_reasons.add("step-cap")
                    stop = "step-cap"
                    queue.clear()
                    break
                if not 0 <= i < len(self.il):
                    raise LiftError("handler branched outside method")
                if i == self.loop or i == self.fetch or i == self.dispatch:
                    ending = locals_.get(self.exit_flag, 0) == 1
                    if not ending:
                        stop = "dispatch"
                        break
                    state.index = self.epilogue
                    continue
                if i in state.visited:
                    stop = "local-loop"
                    break
                state.visited.add(i)
                handler.instructions.add(i)
                _, op, arg = self.il[i]
                state.index = i + 1
                if op == "ldloc":
                    stack.append(locals_.get(arg, self.known.get(arg, self.local(arg))))
                elif op == "stloc":
                    locals_[arg] = stack.pop()
                elif op == "ldloca":
                    stack.append(("address", self.local(arg)))
                elif op == "ldarg":
                    stack.append(("var", f"arg{arg}"))
                elif op == "ldarga":
                    stack.append(("address", ("var", f"arg{arg}")))
                elif op == "ldc.i4":
                    stack.append(arg)
                elif op in ("ldc.i8", "ldc.r4", "ldc.r8"):
                    stack.append((op, arg))
                elif op == "ldnull":
                    stack.append(("var", "null"))
                elif op in ("ldtoken", "ldftn", "ldstr", "ldsfld"):
                    stack.append((op, arg))
                elif op == "ldsflda":
                    stack.append(("address", ("ldsfld", arg)))
                elif op == "dup":
                    stack.append(stack[-1])
                elif op == "pop":
                    stack.pop()
                elif op in BINARY:
                    right, left = stack.pop(), stack.pop()
                    stack.append(binary(op, left, right))
                elif op in ("neg", "not"):
                    value = stack.pop()
                    stack.append((-value if op == "neg" else ~value) if isinstance(value, int) else (op, value))
                elif op.startswith("conv."):
                    value = stack.pop()
                    # Native casts ahead of ldelema address reads don't change the address.
                    if op == "conv.u" and isinstance(value, tuple) and value[0] == "address":
                        stack.append(value)
                    elif op == "conv.i4" and isinstance(value, int):
                        stack.append(((value + (1 << 31)) & 0xffffffff) - (1 << 31))
                    else:
                        stack.append((op, value))
                elif op.startswith("ldind."):
                    stack.append(self.indirect(handler, op, stack.pop()))
                elif op.startswith("stind."):
                    value, address = stack.pop(), stack.pop()
                    effects.append(("store", op.split(".", 1)[1], address, value))
                elif op.startswith("ldelem") and op != "ldelema":
                    index, arr = stack.pop(), stack.pop()
                    element = ("element", arr, index)
                    if arr == AUX:
                        label = ("var", f"r{self.il[i][0]:04x}")
                        effects.append(("read-aux", label, element))
                        stack.append(label)
                    else:
                        stack.append(element)
                elif op == "ldelema":
                    index, arr = stack.pop(), stack.pop()
                    stack.append(("address", ("element", arr, index)))
                elif op.startswith("stelem"):
                    value, index, arr = stack.pop(), stack.pop(), stack.pop()
                    effects.append(("assign", ("element", arr, index), value))
                elif op == "ldlen":
                    stack.append(("len", stack.pop()))
                elif op == "newarr":
                    stack.append(("newarr", arg, stack.pop()))
                elif op in ("box", "unbox", "unbox.any", "castclass", "isinst"):
                    stack.append((op, arg, stack.pop()))
                elif op == "stsfld":
                    effects.append(("assign", ("ldsfld", arg), stack.pop()))
                elif op == "stfld":
                    value, obj = stack.pop(), stack.pop()
                    effects.append(("assign", ("field", obj, arg), value))
                elif op == "initobj":
                    effects.append(("initobj", arg, stack.pop()))
                elif op in ("call", "callvirt", "calli", "newobj"):
                    sig = self.symbols[arg]["Sig"]
                    function = stack.pop() if op == "calli" else ("method", arg)
                    count = len(sig["Args"]) + (sig["Instance"] and op != "newobj")
                    args = tuple(stack.pop() for _ in range(count))[::-1]
                    if op == "calli":
                        if isinstance(function, tuple) and function[0] == "element" and isinstance(function[1], tuple):
                            if function[1][0] == "ldsfld":
                                handler.tables.add((function[1][1], function[2], arg))
                    result = sig["Return"] != "Void" or op == "newobj"
                    label = ("var", f"r{self.il[i][0]:04x}") if result else None
                    effects.append(("invoke", label, op, function, args, arg))
                    if result:
                        stack.append(label)
                elif op in CONDITIONALS or op in ("brtrue", "brfalse"):
                    if op in CONDITIONALS:
                        right, left = stack.pop(), stack.pop()
                        test = binary(CONDITIONALS[op], left, right)
                    else:
                        value = stack.pop()
                        test = binary("ne" if op == "brtrue" else "ceq", value, 0)
                    target = self.offsets[arg]
                    if isinstance(test, int):
                        if test:
                            state.index = target
                    else:
                        queue.append(state.fork(target, test, True))
                        state.conditions.append((test, False))
                elif op in ("br", "leave"):
                    state.index = self.offsets[arg]
                    if op == "leave":
                        stack.clear()
                elif op == "throw":
                    effects.append(("throw", stack.pop()))
                    stop = "throw"
                elif op == "ret":
                    effects.append(("return", stack.pop() if stack else None))
                    stop = "return"
                elif op != "nop":
                    raise LiftError(f"unsupported handler instruction {self.instruction(i)}")
            handler.outcomes.append(Outcome(stop, locals_.get(self.pc, CURSOR),
                                            tuple(state.conditions), tuple(effects), locals_))
            handler.stop_reasons.add(stop)
        handler.family = self.family(handler)
        handler.fingerprint = self.fingerprint(handler, exact_calls=True)

    def cfg(self, handler):
        """Recover all handler IL, including paths the symbolic walker caps."""
        pending = [handler.entry]
        seen = set()
        while pending:
            i = pending.pop()
            if i in seen or i in (self.loop, self.fetch, self.dispatch):
                continue
            seen.add(i)
            _, op, arg = self.il[i]
            if op in ("ret", "throw"):
                continue
            if op in ("br", "leave") or op in CONDITIONALS or op in ("brtrue", "brfalse"):
                pending.append(self.offsets[arg])
            if op not in ("br", "leave"):
                pending.append(i + 1)
        return seen

    def fingerprint(self, handler, exact_calls):
        """Canonical typed IL shape. Metadata identity and local numbers are ignored."""
        local_names = {}
        labels = {}
        queue = deque()

        def peel(index):
            while index not in (self.loop, self.epilogue, self.fetch, self.dispatch):
                _, op, arg = self.il[index]
                if op == "nop":
                    index += 1
                elif op == "br":
                    index = self.offsets[arg]
                else:
                    break
            return index

        def label(index):
            index = peel(index)
            if index == self.epilogue:
                return "epilogue"
            if index in (self.loop, self.fetch, self.dispatch):
                return "loop"
            if index not in labels:
                labels[index] = len(labels)
                queue.append(index)
            return labels[index]

        shape = [["entry", label(handler.entry), handler.stack]]
        while queue:
            index = queue.popleft()
            here = labels[index]
            _, op, arg = self.il[index]
            if op in ("ldloc", "ldloca", "stloc"):
                arg = self.roles.get(arg) or local_names.setdefault(arg, f"temp{len(local_names)}")
            elif op in TOKENS:
                sym = self.symbols[arg]
                if sym["Sig"]:
                    arg = sym["Sig"] if op == "calli" and exact_calls else [
                        sym["Sig"]["Instance"], type_kind(sym["Sig"]["Return"]),
                        [type_kind(t) for t in sym["Sig"]["Args"]],
                    ]
                else:
                    arg = type_kind(sym["Type"] or sym["Name"])
            elif op in ("leave", "brtrue", "brfalse") or op in CONDITIONALS:
                arg = label(self.offsets[arg])
            follow = None if op in ("ret", "throw", "leave") else label(index + 1)
            shape.append([here, op, arg, follow])
        return hashlib.sha256(json.dumps(shape, sort_keys=True).encode()).hexdigest()[:16]

    def family(self, handler):
        ops = {self.il[i][1] for i in handler.instructions}
        returning = any(out.stop == "return" for out in handler.outcomes)
        if returning:
            return "return"
        if any(isinstance(effect, tuple) and EH_BASE in set(children(effect))
               for out in handler.outcomes for effect in (*out.effects, out.pc)):
            return "exception-transfer"
        if handler.tables:
            return "indirect-call"
        if ("stind.i1" in ops and "ldind.i1" in ops and "xor" in ops
                and (0, "i1") in handler.reads and (8, "i4") in handler.reads):
            return "inline-string"
        if "throw" in ops:
            return "throw"
        if any(out.stop == "dispatch" and relative(out.pc, CURSOR) is None for out in handler.outcomes):
            if any(any(node[:2] == ("load", "i4") and CURSOR in set(children(node[2]))
                       for node in children(out.pc)) for out in handler.outcomes):
                return "switch"
            if len(handler.reads) > 1:
                return "conditional-branch"
            return "branch"
        if "ldsfld" in ops:
            return "load-field"
        if "stsfld" in ops or "stfld" in ops:
            return "store-field"
        if "initobj" in ops:
            return "init-object"
        if "newarr" in ops:
            return "new-array"
        if "ldlen" in ops:
            return "array-length"
        if "isinst" in ops:
            return "is-instance"
        if handler.reads:
            return "operand"
        return "stack"

    def handlers_ready(self):
        for h in self.handlers.values():
            self.walk(h)

    def operand(self, position, offset, kind):
        formats = {"i1": "b", "u1": "B", "i2": "h", "u2": "H", "i4": "i",
                   "u4": "I", "i8": "q", "r8": "d"}
        try:
            return struct.unpack_from("<" + formats[kind], self.code, position + 1 + offset)[0]
        except (KeyError, struct.error) as error:
            raise LiftError(f"invalid {kind} operand at vm_{position:04x}+{1 + offset}") from error

    def decode(self):
        records = []
        position = 0
        while position < len(self.code):
            opcode = self.code[position]
            if opcode not in self.by_opcode:
                raise LiftError(f"unexpected opcode 0x{opcode:02x} at vm_{position:04x}")
            handler = self.by_opcode[opcode]
            if (handler.capped or "local-loop" in handler.stop_reasons) and handler.family not in (
                    "exception-transfer", "inline-string"):
                raise LiftError(f"incomplete ordinary handler at vm_{position:04x}: {walk_status(handler)}")
            text = None
            cases = ()
            if handler.family == "inline-string":
                count = self.operand(position, 8, "i4")
                end = position + 13 + count
                if count < 2 or count % 2 or end > len(self.code):
                    raise LiftError(f"invalid inline string size {count} at vm_{position:04x}")
                key = self.code[position + 1]
                clear = bytes(b ^ key for b in self.code[position + 13:end])
                if clear[-2:] != b"\0\0":
                    raise LiftError(f"unterminated inline string at vm_{position:04x}")
                text = clear.decode("utf-16-le", errors="surrogatepass").partition("\0")[0]
            elif handler.family == "switch":
                count = self.operand(position, 4, "i4")
                end = position + 1 + 8 * (count + 2)
                if count < 0 or end > len(self.code):
                    raise LiftError(f"invalid switch count {count} at vm_{position:04x}")
                cases = tuple(self.operand(position, 12 + 8 * i, "i4") for i in range(count + 1))
            else:
                cells = {(4, "i4"): 8, (12, "i4"): 16, (8, "i8"): 16, (8, "r8"): 16}
                if any(key not in cells for key in handler.reads):
                    raise LiftError(f"unexpected operand layout at vm_{position:04x}: {handler.reads}")
                width = max((cells[key] for key in handler.reads), default=0)
                for outcome in handler.outcomes:
                    advance = relative(outcome.pc, CURSOR)
                    if outcome.stop == "dispatch" and advance is not None and advance != width:
                        raise LiftError(f"operand width {width} disagrees with PC advance {advance} at vm_{position:04x}")
                end = position + 1 + width
            if end > len(self.code):
                raise LiftError(f"record at vm_{position:04x} overruns RVA field")
            operands = tuple((offset, kind, self.operand(position, offset, kind))
                             for offset, kind in sorted(handler.reads)
                             if handler.family != "inline-string")
            records.append(Record(position, end, opcode, handler, operands, text, cases))
            position = end
        starts = {record.position for record in records}
        for record in records:
            values = tuple(value for _, _, value in record.operands)
            kind = record.handler.family
            if kind == "switch":
                values = record.cases
            if kind in ("branch", "conditional-branch", "switch") or kind == "exception-transfer" and values:
                for target in values:
                    if target not in starts:
                        raise LiftError(f"vm_{record.position:04x} targets non-record offset {target}")
            record.flow_verified = self.verified_record_flow(record)
            for table, index, signature in record.handler.tables:
                if isinstance(index, tuple) and index[0] == "operand":
                    slot = self.operand(record.position, index[1], index[2])
                    target = self.slots.get((table, slot))
                    if target is None:
                        raise LiftError(f"unmapped table {table:08x}[{slot}] at vm_{record.position:04x}")
                    record.calls.append((table, slot, target, signature))
                elif isinstance(index, int):
                    target = self.slots.get((table, index))
                    if target is None:
                        raise LiftError(f"unmapped table {table:08x}[{index}] at vm_{record.position:04x}")
                    record.calls.append((table, index, target, signature))
                else:
                    record.dynamic.append((table, index, signature))
        return records

    def verified_record_flow(self, record):
        if record.handler.capped or record.handler.family == "exception-transfer":
            return False
        if record.handler.family == "inline-string":
            return True
        for outcome in record.handler.outcomes:
            if outcome.stop in ("return", "throw"):
                continue
            if outcome.stop != "dispatch":
                return False
            family = record.handler.family
            if family == "branch":
                if outcome.pc != ("add", BASE, ("operand", 4, "i4")):
                    return False
            elif family == "conditional-branch":
                if conditional_destinations(self, record, outcome.pc) is None:
                    return False
            elif family == "switch":
                selector = switch_selector(outcome.pc)
                count = ("operand", 4, "i4")
                out_of_range = binary("cgt.un", selector, binary("sub", count, 1))
                selected = binary("sub", selector, binary("mul", binary("sub", selector, count), out_of_range))
                address = binary("add", binary("add", CURSOR, binary("mul", binary("add", selected, 1), 8)), 4)
                if outcome.pc != binary("add", BASE, ("load", "i4", address)):
                    return False
            elif relative(outcome.pc, CURSOR) != record.end - record.position - 1:
                return False
        return bool(record.handler.outcomes)

    def exception_map(self, records):
        if not self.eh:
            return None
        base_local = next(local for local, role in self.roles.items() if role == "eh_base")
        offsets = set()
        for i in range(self.dispatch, len(self.il) - 6):
            a, b, c, d, e, f, g = self.il[i:i + 7]
            if (a[1:], b[1], c[1], d[1], e[1:], f[1], g[1]) == (
                    ("ldloc", base_local), "ldc.i4", "add", "ldloc", ("ldc.i4", 24), "mul", "add"):
                offsets.add(b[2])
        if len(offsets) != 2:
            raise LiftError(f"expected two EH range banks, found {sorted(offsets)}")
        first, second = sorted(offsets)

        def cells(offset, count):
            if offset < 0 or offset % 8 or offset + 8 * count > len(self.eh):
                raise LiftError(f"bad EH record at +{offset}")
            return tuple(struct.unpack_from("<i", self.eh, offset + i * 8 + 4)[0] for i in range(count))

        starts = {record.position for record in records} | {len(self.code)}
        ranges = []
        for lo, hi in ((first, second), (second, len(self.eh))):
            bank = [cells(i, 3) for i in range(lo, hi, 24)]
            end = 0
            for start, size, descriptor in bank:
                if start != end or start not in starts or size <= 0:
                    raise LiftError(f"bad EH range at vm_{start:04x}, size {size}")
                end = start + size
                if descriptor != -1 and not 0 <= descriptor < first:
                    raise LiftError(f"bad EH descriptor +{descriptor}")
            if end != len(self.code):
                raise LiftError(f"EH range ends at {end}, expected {len(self.code)}")
            ranges.append(bank)

        groups = {}
        clauses = {}
        pending = {descriptor for _, _, descriptor in ranges[0] if descriptor != -1}
        while pending:
            offset = min(pending)
            pending.remove(offset)
            if offset in groups:
                continue
            if offset + 32 > first:
                raise LiftError(f"EH group +{offset} overlaps range bank")
            parent, head, cleanup, anchor = cells(offset, 4)
            groups[offset] = (parent, head, cleanup, anchor)
            if parent != -1:
                pending.add(parent)
        pending = {x for group in groups.values() for x in group[1:3] if x != -1}
        pending.update(descriptor for _, _, descriptor in ranges[1] if descriptor != -1)
        while pending:
            offset = min(pending)
            pending.remove(offset)
            if offset in clauses:
                continue
            if offset + 48 > first:
                raise LiftError(f"EH clause +{offset} overlaps range bank")
            group, kind, type_slot, target, filter_start, next_ = cells(offset, 6)
            if group not in groups or target not in starts or filter_start != -1 and filter_start not in starts:
                raise LiftError(f"bad EH clause at +{offset}")
            clauses[offset] = (group, kind, type_slot, target, filter_start, next_)
            if next_ != -1:
                pending.add(next_)
        types = {}
        for i in range(2, self.loop - 1):
            _, op, token = self.il[i]
            if op == "ldtoken" and self.il[i - 1][1] == "ldc.i4" and self.il[i + 1][1] == "stelem":
                types[self.il[i - 1][2]] = self.format_symbol(token)
        return ExceptionMap(first, second, ranges[0], ranges[1], groups, clauses, types)

    def resolve_dynamic(self, records, exception_map, slots_by_field):
        if not any(r.dynamic for r in records):
            return
        # The exception tables identify handler entries, but the structural decoder
        # does not model all re-entry paths or their stack state.
        states = self.aux_states(records) if exception_map is None else {}
        capacity = self.aux_capacity()
        for record in records:
            incoming = states.get(record.position, UNKNOWN_FLOW)
            observations = defaultdict(list)
            if incoming is not UNKNOWN_FLOW and not record.handler.capped and all(
                    outcome.stop in ("dispatch", "return", "throw") for outcome in record.handler.outcomes):
                for outcome in record.handler.outcomes:
                    _, calls = self.aux_transfer(record, outcome, incoming, capacity)
                    if calls is None:
                        observations.clear()
                        break
                    for site, indices in calls.items():
                        observations[site].append(indices)
            for site in record.dynamic:
                table, _, signature = site
                matches = {slot for slot, token in slots_by_field.get(table, {}).items()
                           if self.symbols[token]["Sig"] == self.symbols[signature]["Sig"]}
                values = observations[site]
                if values and None not in values:
                    possible = frozenset().union(*values)
                    if possible and possible <= matches:
                        confidence = "proven" if len(possible) == 1 else "constrained-set"
                        record.dynamic_targets[site] = Resolution(confidence, "stack-flow", tuple(sorted(possible)))
                        continue
                    record.dynamic_targets[site] = Resolution("unresolved", "incompatible-flow-slots", ())
                    continue
                if matches:
                    record.dynamic_targets[site] = Resolution("constrained-set", "signature", tuple(sorted(matches)))
                else:
                    record.dynamic_targets[site] = Resolution("unresolved", "no-matching-slot", ())

    def aux_capacity(self):
        return next((count for local, _, _, count in self.allocations if self.roles[local] == "stack.aux"), 0)

    def aux_states(self, records):
        by_position = {r.position: r for r in records}
        work = deque()
        states = {}
        capacity = self.aux_capacity()
        if not self.aux_entry_known or not isinstance(capacity, int) or not all(record.flow_verified for record in records):
            return states

        def add_state(position, value):
            if position not in by_position:
                return
            old = states.get(position)
            if old is UNKNOWN_FLOW:
                return
            if old is None:
                merged = value
            elif value is UNKNOWN_FLOW or len(old) != len(value):
                merged = UNKNOWN_FLOW
            else:
                merged = tuple(merge_aux(a, b) for a, b in zip(old, value))
            if old != merged:
                states[position] = merged
                work.append(position)

        add_state(0, ())
        while work:
            position = work.popleft()
            record = by_position[position]
            targets = successors(record)
            if not targets:
                continue
            incoming = states[position]
            if incoming is UNKNOWN_FLOW or record.handler.capped or record.handler.family == "exception-transfer":
                for target in targets:
                    add_state(target, UNKNOWN_FLOW)
                continue
            if record.handler.family == "inline-string":
                # The dedicated decoder models the complete string loop: it pushes
                # one reference and does not write the auxiliary bank.
                outgoing = (*incoming, None) if len(incoming) < capacity else UNKNOWN_FLOW
                add_state(record.end, outgoing)
                continue
            for outcome in record.handler.outcomes:
                if outcome.stop in ("throw", "return"):
                    continue
                outgoing, _ = self.aux_transfer(record, outcome, incoming, capacity)
                for target in targets:
                    add_state(target, outgoing)
        return states

    def aux_transfer(self, record, outcome, incoming, capacity):
        """Transfer one lifted handler path. Keep a separate snapshot for each aux read."""
        aux = list(incoming) + [None] * (capacity - len(incoming))
        reads = {}
        bank_locals = {local for local, role in self.roles.items() if role == "stack.aux"}
        if any(local in outcome.changes for local in bank_locals):
            return UNKNOWN_FLOW, None
        calls = {}

        def evaluate(value):
            if isinstance(value, int):
                return frozenset({value})
            if value == SP:
                return frozenset({len(incoming)})
            if not isinstance(value, tuple):
                return None
            op = value[0]
            if op == "var":
                return reads.get(value)
            if op == "operand":
                scalar = self.operand(record.position, value[1], value[2])
                return frozenset({scalar}) if isinstance(scalar, int) else None
            if value[:2] == ("element", AUX):
                indices = evaluate(value[2])
                if indices is not None and all(0 <= i < capacity and aux[i] is not None for i in indices):
                    return frozenset().union(*(aux[i] for i in indices))
            if op in ("add", "sub"):
                left, right = evaluate(value[1]), evaluate(value[2])
                if left is not None and right is not None:
                    values = frozenset(numeric(op, a, b) for a in left for b in right)
                    if len(values) <= 64 and all(-(1 << 31) <= i < (1 << 31) for i in values):
                        return values
            return None

        def write_aux(index, value):
            indices = evaluate(index)
            if indices is None or any(not 0 <= i < capacity for i in indices):
                aux[:] = [None] * capacity
                return
            for i in indices:
                aux[i] = value if len(indices) == 1 else merge_aux(aux[i], value)

        for effect in outcome.effects:
            kind = effect[0]
            if kind == "read-aux":
                reads[effect[1]] = evaluate(effect[2])
            elif kind == "assign":
                dest, value = effect[1:]
                if contains_aux_reference(value):
                    return UNKNOWN_FLOW, None
                if dest[:2] == ("element", AUX):
                    write_aux(dest[2], evaluate(value))
                elif dest[0] == "element" and not distinct_bank(dest[1]):
                    aux[:] = [None] * capacity
            elif kind in ("store", "initobj"):
                address = effect[2]
                if kind == "store" and contains_aux_reference(effect[3]):
                    return UNKNOWN_FLOW, None
                if address[:1] == ("address",) and address[1][:2] == ("element", AUX):
                    value = evaluate(effect[3]) if kind == "store" and effect[1] == "i4" else None
                    write_aux(address[1][2], value)
                elif address == ("address", SP):
                    return UNKNOWN_FLOW, None
                elif not disjoint_address(address):
                    aux[:] = [None] * capacity
            elif kind == "invoke":
                function = effect[3]
                if effect[2] == "calli" and function[:1] == ("element",) and function[1][:1] == ("ldsfld",):
                    site = (function[1][1], function[2], effect[5])
                    if site in record.dynamic:
                        indices = evaluate(site[1])
                        calls[site] = merge_aux(calls[site], indices) if site in calls else indices
                if any(contains_aux_reference(arg) for arg in effect[4]):
                    return UNKNOWN_FLOW, None
        if any(contains_aux_reference(value) for value in outcome.changes.values()):
            return UNKNOWN_FLOW, None
        if outcome.stop == "dispatch":
            depth = evaluate(outcome.changes.get(self.sp, SP))
            if depth is not None and len(depth) == 1:
                size = next(iter(depth))
                if 0 <= size <= capacity:
                    return tuple(aux[:size]), calls
            return UNKNOWN_FLOW, None
        return UNKNOWN_FLOW, calls if outcome.stop in ("throw", "return") else None


def merge_aux(left, right):
    if left is None or right is None:
        return None
    combined = left | right
    # Widen growing sets so loop analysis reaches a fixed point.
    return combined if len(combined) <= 64 else None


def contains_aux_reference(value):
    if not isinstance(value, tuple):
        return False
    if value[:2] == ("element", AUX):
        return False
    if value in (AUX, ("address", SP)) or value[:1] == ("address",) and value[1][:2] == ("element", AUX):
        return True
    return any(contains_aux_reference(child) for child in value[1:])


def distinct_bank(value):
    if value[:1] == ("castclass",):
        return distinct_bank(value[2])
    if value[:1] == ("element",):
        # Arrays loaded out of the object frame cannot be the private aux array
        # unless the interpreter has already leaked it.
        return value[1] in (("var", "stack.ref"), ("var", "frame.ref"))
    return value[:1] == ("var",) and value[1].startswith(("stack.", "frame.", "string_scratch")) and value != AUX


def disjoint_address(value):
    if value[:1] != ("address",):
        return False
    target = value[1]
    return target[:1] == ("ldsfld",) or target[:1] == ("element",) and distinct_bank(target[1])


@dataclass(frozen=True)
class Resolution:
    confidence: str
    source: str
    slots: tuple


@dataclass
class Record:
    position: int
    end: int
    opcode: int
    handler: Handler
    operands: tuple
    text: str | None
    cases: tuple
    calls: list = field(default_factory=list)
    dynamic: list = field(default_factory=list)
    dynamic_targets: dict = field(default_factory=dict)
    flow_verified: bool = True


@dataclass
class ExceptionMap:
    try_offset: int
    handler_offset: int
    try_ranges: list
    handler_ranges: list
    groups: dict
    clauses: dict
    types: dict


def successors(record):
    family = record.handler.family
    if family in ("return", "throw"):
        return ()
    if family == "switch":
        return tuple(dict.fromkeys(record.cases))
    if family in ("branch", "conditional-branch", "exception-transfer"):
        return tuple(dict.fromkeys(value for _, _, value in record.operands))
    return (record.end,)


def vm_label(offset):
    return f"vm_{offset:04x}"


def expression(vm, value, record=None):
    if value is None:
        return ""
    if isinstance(value, (int, float)):
        return repr(value)
    op, *args = value

    def render(operand):
        return expression(vm, operand, record)

    if op == "var":
        return "sp0" if args[0] == "sp" else args[0]
    if op == "operand":
        return repr(vm.operand(record.position, *args)) if record is not None else f"{args[1]}(operands+{args[0]})"
    if op in ("ldsfld", "method", "ldstr"):
        return vm.format_symbol(args[0])
    if op in ("ldtoken", "ldftn"):
        return f"{op}({vm.format_symbol(args[0])})"
    if op in ("ldc.i8", "ldc.r4", "ldc.r8"):
        return f"{op[4:]}({args[0]})"
    if op in BINARY:
        left, right = args
        if op == "add" and isinstance(right, int) and right < 0:
            return f"({render(left)} - {-right})"
        return f"({render(left)} {BINARY[op]} {render(right)})"
    if op in ("conv.u", "conv.i") or op.startswith("conv.") or op in ("len", "neg", "not"):
        return f"{op}({render(args[0])})"
    if op == "load":
        kind, address = args
        if address[0] == "address":
            return f"{render(address[1])}.{kind}"
        return f"{kind}({render(address)})"
    if op == "address":
        return f"&{render(args[0])}"
    if op == "element":
        index = render(args[1])
        return f"{render(args[0])}[{index.removeprefix('(').removesuffix(')') if index.startswith('(') else index}]"
    if op == "field":
        return f"field({render(args[0])}, {vm.format_symbol(args[1])})"
    if op in ("box", "unbox", "unbox.any", "castclass", "isinst", "newarr"):
        token, source = args
        return f"{op}<{vm.format_symbol(token)}>({render(source)})"
    raise LiftError(f"unhandled expression {value!r}")


def condition_target(vm, record, value, comparison, truth):
    if value == comparison:
        return truth
    if value == BASE:
        return 0
    if isinstance(value, int):
        return value
    if value[0] == "operand":
        return vm.operand(record.position, value[1], value[2])
    if value[0] in BINARY and value[0] != "rem.un":
        left, right = [condition_target(vm, record, v, comparison, truth) for v in value[1:]]
        if left is not None and right is not None:
            return numeric(value[0], left, right)
    return None


def conditional_destinations(vm, record, pc):
    comparisons = {value for value in children(pc) if value[0] in COMPARE}
    if len(comparisons) != 1:
        return None
    comparison = next(iter(comparisons))
    true, false = (condition_target(vm, record, pc, comparison, truth) for truth in (1, 0))
    destinations = {value for _, _, value in record.operands}
    return (comparison, true, false) if {true, false} == destinations else None


def switch_selector(pc):
    return next((value for value in children(pc) if value[:2] == ("load", "i4")
                 and value[2][:1] == ("address",)
                 and ("var", "stack.bits") in set(children(value[2]))), None)


def transfer_text(vm, record, eh=None):
    family = record.handler.family
    values = [value for _, _, value in record.operands]
    if family == "branch":
        return f"goto {vm_label(values[0])}"
    if family == "exception-transfer":
        if values:
            return f"leave {vm_label(values[0])} (reset stack, run intervening cleanup)"
        op = vm.il[record.handler.entry][1]
        if op == "ldloc":
            return "endfilter (resume exception search or enter matching handler)"
        prefix = tuple(ins[1] for ins in vm.il[record.handler.entry:record.handler.entry + 6])
        if prefix == ("stloc", "ldloc", "ldc.i4", "ldelem.ref", "castclass", "stloc"):
            return "rethrow (use the current exception)"
        if prefix == ("stloc", "ldloc", "ldc.i4", "ldelem.ref", "unbox.any", "ldc.i4"):
            kind = next((eh.clauses[clause][1] for start, size, clause in eh.handler_ranges
                         if clause != -1 and start <= record.position < start + size), None) if eh else None
            transfer = {2: "endfinally", 4: "endfault"}.get(kind, "endfinally/endfault")
            return f"{transfer} (resume pending transfer)"
        return "exception transfer (see handler IL)"
    if family == "switch":
        pc = next(out.pc for out in record.handler.outcomes if out.stop == "dispatch")
        selector = switch_selector(pc)
        cases = [f"{i}: {vm_label(target)}" for i, target in enumerate(record.cases[:-1])]
        cases.append(f"default: {vm_label(record.cases[-1])}")
        if selector is None:
            return f"goto program offset {expression(vm, pc, record)}"
        return f"switch {expression(vm, selector, record)} {{ " + ", ".join(cases) + " }"
    if family == "conditional-branch":
        pc = next(out.pc for out in record.handler.outcomes if out.stop == "dispatch")
        destinations = conditional_destinations(vm, record, pc)
        if destinations is not None:
            comparison, true, false = destinations
            return f"if {expression(vm, comparison, record)} goto {vm_label(true)} else goto {vm_label(false)}"
        return f"goto program offset {expression(vm, pc, record)}"
    return None


def wrapper_summary(vm, target, wrappers):
    body = wrappers.get(target)
    if body is None:
        return ""
    operations = [ins for ins in body if ins["Op"] not in ("nop", "ret")]
    if not operations:
        return "empty thunk"
    facts = []
    for ins in operations:
        if ins["Op"] in ("call", "callvirt", "newobj", "stsfld", "stfld", "ldsfld", "ldfld",
                          "ldflda", "ldsflda", "ldftn", "ldtoken"):
            facts.append(f"{ins['Op']} {vm.format_symbol(ins['Arg'])}")
    return "; ".join(dict.fromkeys(facts))


def effect_text(vm, record, effect, slots_by_field, wrappers):
    kind, *args = effect

    def render(operand):
        return expression(vm, operand, record)

    if kind == "assign":
        return [f"{render(args[0])} = {render(args[1])}"]
    if kind == "read-aux":
        return [f"{render(args[0])} = {render(args[1])}"]
    if kind == "store":
        typ, addr, value = args
        dest = f"{render(addr[1])}.{typ}" if addr[0] == "address" else f"{typ}({render(addr)})"
        return [f"{dest} = {render(value)}"]
    if kind == "initobj":
        return [f"initobj<{vm.format_symbol(args[0])}>({render(args[1])})"]
    if kind in ("return", "throw"):
        return [(kind + " " + render(args[0])).rstrip()]
    result, op, target, parameters, signature = args
    arguments = ", ".join(map(render, parameters))
    detail = ""
    thunk = ""
    if op == "calli" and target[0] == "element" and target[1][0] == "ldsfld":
        table, index = target[1][1], target[2]
        table_name = vm.symbols[table]["Name"].split("::")[-1]
        if isinstance(index, int) or index[0] == "operand":
            slot = index if isinstance(index, int) else vm.operand(record.position, index[1], index[2])
            token = vm.slots[(table, slot)]
            function = vm.symbols[token]["Name"]
            detail = f"  // 0x{token:08x}, {table_name}[{slot}]"
            thunk = wrapper_summary(vm, token, wrappers)
        else:
            resolution = record.dynamic_targets[(table, index, signature)]
            function = f"{table_name}[{render(index)}]"
            candidates = ", ".join(f"{slot}=0x{slots_by_field[table][slot]:08x} "
                                    f"{vm.symbols[slots_by_field[table][slot]]['Name']}" for slot in resolution.slots)
            detail = f"  // {resolution.confidence} ({resolution.source})"
            if candidates:
                detail += f": {candidates}"
    else:
        function = vm.symbols[target[1]]["Name"] if op != "calli" else render(target)
    prefix = f"{render(result)} = " if result is not None else ""
    lines = [f"{prefix}{op} {function}({arguments}){detail}"]
    if thunk:
        lines.append(f"    // thunk IL: {thunk}")
    return lines


def filename(vm):
    name = vm.symbols[vm.token]["Name"].replace("::", ".")
    safe = re.sub(r"[^A-Za-z0-9_.+-]", "_", name).lstrip(".")[:180]
    return f"{vm.token:08x}-{safe}.txt"


def walk_status(handler):
    return ", ".join(sorted(handler.stop_reasons))


def render_listing(vm, records, eh, slots_by_field, wrappers, raw_il):
    code = vm.symbols[vm.fields[0]]
    lines = [
        f"{vm.format_symbol(vm.token)}  [0x{vm.token:08x}]",
        f"Method RVA 0x{vm.method['Rva']:x}; program {code['Name']} "
        f"[0x{vm.fields[0]:08x}], RVA 0x{code['Rva']:x}, {len(vm.code)} bytes",
        f"Dispatch loop IL_{vm.il[vm.loop][0]:04x}; epilogue IL_{vm.il[vm.epilogue][0]:04x}",
        "sp0 is the stack depth on entry to the record. rXXXX values are record-local temporaries.",
        f"Records using capped handlers: {sum(record.handler.capped for record in records)}",
        "",
        "Frame setup (CLR IL before first dispatch)",
        *[vm.instruction(i) for i in range(vm.loop)],
        "",
    ]
    if eh is not None:
        data = vm.symbols[vm.fields[1]]
        lines.append(f"Exception metadata: {data['Name']} [0x{vm.fields[1]:08x}], RVA 0x{data['Rva']:x}, {len(vm.eh)} bytes")
        for heading, offset, ranges in (("Protected-range bank", eh.try_offset, eh.try_ranges),
                                        ("Handler-range bank", eh.handler_offset, eh.handler_ranges)):
            lines.append(f"  {heading} at +{offset}:")
            for start, size, descriptor in ranges:
                desc = f"+{descriptor}" if descriptor != -1 else "none"
                lines.append(f"    [{vm_label(start)}, {vm_label(start + size)}): {desc}")
        for offset, (parent, head, cleanup, anchor) in eh.groups.items():
            lines.append(f"  Group +{offset}: parent={parent}, first clause={head}, cleanup={cleanup}, start={vm_label(anchor)}")
        for offset, (group, kind, slot, target, filt, next_) in eh.clauses.items():
            desc = {0: "catch", 1: "filter", 2: "finally", 4: "fault"}.get(kind, f"kind {kind}")
            if slot != -1:
                typ = f", type={eh.types.get(slot, f'slot {slot}')}"
            else:
                typ = ", type=catch-all" if kind == 0 else ""
            filt = f", filter={vm_label(filt)}" if filt != -1 else ""
            lines.append(f"  Clause +{offset}: {desc}, group=+{group}, handler={vm_label(target)}"
                         f"{typ}{filt}, next={next_}")
        lines.append("")
    lines.append("Decoded bytecode")
    for record in records:
        handler = record.handler
        hint = [f"0x{value:x}" if isinstance(value, int) and value > 255 else repr(value)
                for _, _, value in record.operands]
        if handler.family in ("branch", "conditional-branch", "exception-transfer"):
            hint = [vm_label(value) for _, _, value in record.operands]
        operands = "  " + ", ".join(hint) if hint else ""
        lines.append(f"{vm_label(record.position)}  {record.opcode:02x}  {handler.family:19s}{operands}".rstrip())
        if handler.capped:
            lines.append(f"    [handler-walk capped: {walk_status(handler)}]")
        elif "local-loop" in handler.stop_reasons:
            lines.append("    [handler-walk stopped at a local loop]")
        if record.text is not None:
            lines.append(f"    push.string {json.dumps(record.text, ensure_ascii=True)}")
            continue
        if handler.family == "exception-transfer":
            lines.append("    [structural EH decode]")
        if handler.family != "exception-transfer":
            for out in handler.outcomes:
                if out.condition:
                    constraints = " and ".join(f"{'not ' if not truth else ''}{expression(vm, test, record)}"
                                               for test, truth in out.condition)
                    lines.append(f"    when {constraints}:")
                indent = "      " if out.condition else "    "
                sp = out.changes.get(vm.sp)
                for effect in out.effects:
                    lines.extend(indent + text for text in effect_text(vm, record, effect, slots_by_field, wrappers))
                if sp is not None:
                    delta = relative(sp, ("var", "sp"))
                    if delta:
                        lines.append(indent + f"sp {'+=' if delta > 0 else '-='} {abs(delta)}")
                    elif delta is None:
                        lines.append(indent + f"sp = {expression(vm, sp, record)}")
        transfer = transfer_text(vm, record, eh)
        if transfer is not None:
            lines.append("    " + transfer)
    lines.extend(("", "Dispatch map (opcode, CLR IL entry, family, typed shape ID, record count, walk stops)"))
    usage = Counter(record.opcode for record in records)
    for opcode, handler in vm.by_opcode.items():
        lines.append(f"  {opcode:02x}  IL_{vm.il[handler.entry][0]:04x}  {handler.family:19s}"
                     f"  {handler.fingerprint}  {usage[opcode]}  {walk_status(handler)}")
    lines.append(f"  outside assigned range  IL_{vm.il[vm.default_handler.entry][0]:04x}  {vm.default_handler.family}")
    lines.extend(("", "Return epilogue (CLR IL)"))
    for index in range(vm.epilogue, len(vm.il)):
        lines.append(vm.instruction(index))
        if vm.il[index][1] == "ret":
            break
    if raw_il:
        lines.extend(("", "Original CLR IL"))
        for region in vm.method["Regions"]:
            lines.append(f"  {region['Kind']} IL_{region['Try']:04x} to IL_{region['TryEnd']:04x}; "
                         f"handler IL_{region['Handler']:04x} to IL_{region['HandlerEnd']:04x}, "
                         f"{vm.format_symbol(region['Type'])}")
        lines.extend(vm.instruction(i) for i in range(len(vm.il)))
    return "\n".join(lines) + "\n"


def type_kind(name):
    if name.endswith("&"):
        return "byref:" + type_kind(name[:-1])
    if name.endswith("[]"):
        return "array:" + type_kind(name[:-2])
    if name.endswith("*"):
        return "ptr:" + type_kind(name[:-1])
    n = name.removeprefix("System.")
    if n in {"Byte", "SByte", "Boolean", "Char", "Int16", "UInt16", "Int32", "UInt32", "Int64",
             "UInt64", "IntPtr", "UIntPtr", "Single", "Double", "Object", "Void", "String", "Type"}:
        return n
    return "type"


def run(model, out, filters, raw_il):
    if model.get("machine") != "Amd64":
        raise LiftError(f"inline VM profile requires Amd64, found {model.get('machine')!r}")
    if out.exists() and (not out.is_dir() or any(out.iterdir())):
        raise LiftError("Output must be a new or empty directory")
    symbols = {int(key): value for key, value in model["symbols"].items()}
    wrappers = {int(key): value for key, value in model["wrappers"].items()}
    slots = {}
    slots_by_initializer = defaultdict(set)
    for row in model["tables"]:
        field, slot, target, initializer = (row[key] for key in ("Field", "Index", "Target", "Initializer"))
        key = (field, slot)
        if key in slots and slots[key] != target:
            raise LiftError(f"conflicting assignments to table 0x{field:08x}[{slot}]")
        slots[key] = target
        slots_by_initializer[field, initializer].add(slot)
    slots_by_field = defaultdict(dict)
    for (table, index), target in slots.items():
        slots_by_field[table][index] = target
    table_lengths = {}
    allocated_fields = set()
    for row in model["allocations"]:
        field = row["Field"]
        if field not in slots_by_field:
            continue
        if field in allocated_fields:
            raise LiftError(f"ambiguous allocations for table 0x{field:08x}")
        allocated_fields.add(field)
        table_lengths[field, row["Initializer"]] = row["Length"]
    for key, indices in slots_by_initializer.items():
        if key not in table_lengths or indices != set(range(table_lengths[key])):
            field, initializer = key
            raise LiftError(f"incomplete table 0x{field:08x} in initializer 0x{initializer:08x}")
    failures = []
    handler_stats = Counter()
    fingerprint_stats = {}
    generic_fingerprints = set()
    opcode_by_shape = defaultdict(set)
    eh_kinds = Counter()
    totals = Counter()
    method_rows = []
    call_rows = []
    table_rows = []
    field_set = set()
    program_rvas = set()
    exception_rvas = set()
    capped_records = []
    out.mkdir(parents=True, exist_ok=True)
    destination = out / "methods"
    destination.mkdir(exist_ok=True)
    for method in model["methods"]:
        token = method["Token"]
        name = symbols[token]["Name"]
        if filters and not any(term.lower() in name.lower() or term.lower() == f"{token:08x}" for term in filters):
            continue
        totals["selected_methods"] += 1
        try:
            vm = Interpreter(method, symbols, slots)
            vm.handlers_ready()
            records = vm.decode()
            exception_map = vm.exception_map(records)
            vm.resolve_dynamic(records, exception_map, slots_by_field)
            relative_path = Path("methods") / filename(vm)
            listing = render_listing(vm, records, exception_map, slots_by_field, wrappers, raw_il)
            (out / relative_path).write_text(listing, encoding="utf-8")
        except (LiftError, IndexError, KeyError, TypeError, ValueError, StopIteration) as error:
            failures.append({"token": f"{token:08x}", "name": name, "error": f"{type(error).__name__}: {error}"})
            continue
        field_set.update(vm.fields)
        program_rvas.add(symbols[vm.fields[0]]["Rva"])
        if len(vm.fields) > 1:
            exception_rvas.add(symbols[vm.fields[1]]["Rva"])
        totals["decoded_methods"] += 1
        totals["program_bytes"] += len(vm.code)
        totals["exception_bytes"] += len(vm.eh)
        totals["records"] += len(records)
        totals["fixed_slot_calli"] += sum(len(r.calls) for r in records)
        totals["computed_slot_calli"] += sum(len(r.dynamic) for r in records)
        totals.update(f"computed_slot_{resolution.confidence}"
                      for r in records for resolution in r.dynamic_targets.values())
        totals.update(f"computed_slot_source_{resolution.source}"
                      for r in records for resolution in r.dynamic_targets.values())
        totals["inline_string_records"] += sum(r.text is not None for r in records)
        totals["switch_records"] += sum(r.handler.family == "switch" for r in records)
        if exception_map:
            totals["methods_with_exception_metadata"] += 1
            eh_kinds.update(clause[1] for clause in exception_map.clauses.values())
        order = list(dict.fromkeys(record.opcode for record in records))
        totals["starts_at_opcode_1"] += order[0] == 1
        totals["dense_opcodes_from_1"] += list(vm.by_opcode) == list(range(1, max(vm.by_opcode) + 1))
        totals["all_opcodes_in_first_use_order"] += order == list(vm.by_opcode)
        totals["ascending_first_use"] += order == sorted(order)
        body_order = [opcode for opcode in order if opcode != max(vm.by_opcode)]
        totals["ascending_first_use_except_final_opcode"] += body_order == sorted(body_order)
        nonsynthetic = [opcode for opcode in order if vm.by_opcode[opcode].family not in ("branch", "switch")]
        totals["ascending_first_use_except_unconditional_branches_and_switches"] += nonsynthetic == sorted(nonsynthetic)
        used = set(order)
        totals["unused_opcode_slots"] += len(set(vm.by_opcode) - used)
        totals["assigned_opcode_slots"] += len(vm.by_opcode)
        totals["distinct_handler_entries_across_methods"] += len(vm.handlers)
        capped_in_method = sum(record.handler.capped for record in records)
        loops_in_method = sum("local-loop" in record.handler.stop_reasons for record in records)
        totals["capped_handlers"] += sum(h.capped for h in vm.handlers.values())
        totals["records_using_capped_handlers"] += capped_in_method
        totals["handlers_with_local_loop"] += sum("local-loop" in h.stop_reasons for h in vm.handlers.values())
        totals["records_using_local_loop_handlers"] += loops_in_method
        totals["default_is_final_opcode"] += max(vm.by_opcode) in vm.default_handler.opcodes
        totals["default_is_first_opcode"] += min(vm.by_opcode) in vm.default_handler.opcodes
        method_rows.append((f"{token:08x}", name, vm.format_symbol(token), str(relative_path),
                            f"{method['Rva']:x}", f"{vm.fields[0]:08x}", f"{symbols[vm.fields[0]]['Rva']:x}",
                            len(vm.code), len(records), len(vm.by_opcode), len(vm.eh),
                            capped_in_method, loops_in_method))
        for handler in vm.handlers.values():
            handler_stats[handler.family] += 1
            generic = vm.fingerprint(handler, exact_calls=False)
            generic_fingerprints.add(generic)
            opcode_by_shape[handler.fingerprint].update(handler.opcodes)
            shape = fingerprint_stats.setdefault(handler.fingerprint, [generic, handler.family, 0, 0,
                f"{token:08x}", f"IL_{vm.il[handler.entry][0]:04x}", str(relative_path)])
            shape[2] += 1
            shape[3] += sum(opcode in used for opcode in handler.opcodes)
        for record in records:
            if record.handler.capped:
                capped_records.append({
                    "token": f"{token:08x}",
                    "pc": vm_label(record.position),
                    "opcode": f"{record.opcode:02x}",
                    "handler_il": f"IL_{vm.il[record.handler.entry][0]:04x}",
                    "walk_stops": sorted(record.handler.stop_reasons),
                    "listing": str(relative_path),
                })
            def call_row(table, slot, target, signature, source, confidence, site):
                return (f"{token:08x}", name, vm_label(record.position), f"{table:08x}",
                        slot if slot is not None else "", f"{target:08x}" if target is not None else "",
                        symbols[target]["Name"] if target is not None else "", vm.format_symbol(signature),
                        source, wrapper_summary(vm, target, wrappers), confidence, site)

            for site, (table, slot, target, signature) in enumerate(sorted(record.calls), 1):
                call_rows.append(call_row(table, slot, target, signature, "operand", "proven", site))
            for site, ((table, _, signature), resolution) in enumerate(
                    sorted(record.dynamic_targets.items()), 1 + len(record.calls)):
                for slot in resolution.slots or (None,):
                    target = slots[table, slot] if slot is not None else None
                    call_rows.append(call_row(table, slot, target, signature,
                                              resolution.source, resolution.confidence, site))
    for row in model["tables"]:
        table_rows.append((f"{row['Field']:08x}", symbols[row["Field"]]["Name"], row["Index"],
                           f"{row['Target']:08x}", symbols[row["Target"]]["Name"],
                           f"{row['Initializer']:08x}", symbols[row["Initializer"]]["Name"],
                           table_lengths.get((row["Field"], row["Initializer"]), "")))

    def tsv(name, header, rows):
        with (out / name).open("w", encoding="utf-8", newline="") as file:
            writer = csv.writer(file, delimiter="\t", lineterminator="\n")
            writer.writerow(header.split())
            writer.writerows(rows)

    tsv("index.tsv", "token name signature listing method_rva program_field program_rva bytes records opcodes "
        "eh_bytes capped_records local_loop_records", method_rows)
    tsv("calls.tsv", "caller name pc table slot target target_name signature provenance thunk_il confidence site", call_rows)
    tsv("table-slots.tsv", "field table slot target target_name initializer initializer_name length", table_rows)
    tsv("handler-shapes.tsv", "typed_id generic_id family entries used_slots example_method example_il listing",
        ((key, *value) for key, value in sorted(fingerprint_stats.items())))
    summary = {
        "sha256": model["sha256"],
        "machine": model.get("machine"),
        "cil_bodies": model["bodies"],
        "opcode_fetch_matches": model.get("opcodeFetches"),
        "fetch_matches_without_rva_field": [f"{token:08x}" for token in model.get("unmatchedFetches", [])],
        "rva_interpreter_candidates": len(model["methods"]),
        **dict(sorted(totals.items())),
        "computed_slot_proven": totals["computed_slot_proven"],
        "computed_slot_constrained-set": totals["computed_slot_constrained-set"],
        "computed_slot_unresolved": totals["computed_slot_unresolved"],
        "capped_records": capped_records,
        "rva_fields_recovered": len(field_set),
        "physical_program_rvas": len(program_rvas),
        "physical_exception_rvas": len(exception_rvas),
        "pointer_tables": len(slots_by_field),
        "pointer_table_slots": len(slots),
        "pointer_tables_with_complete_allocation": len(allocated_fields),
        "typed_handler_shapes": len(fingerprint_stats),
        "generic_handler_shapes": len(generic_fingerprints),
        "typed_shapes_at_multiple_opcode_numbers": sum(len(opcodes) > 1 for opcodes in opcode_by_shape.values()),
        "handler_families": dict(sorted(handler_stats.items())),
        "exception_clause_kinds": dict(sorted(eh_kinds.items())),
        "failure_count": len(failures),
        "failures": failures,
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"{totals['decoded_methods']} methods, {totals['records']} records, {len(failures)} failures. {out / 'summary.json'}")
    return bool(failures)


def main():
    parser = argparse.ArgumentParser(description="Static decoder for the x64 WriterProxy and DepartmentStore inline VM.")
    parser.add_argument("model", type=Path)
    parser.add_argument("out", type=Path, help="new or empty directory for decoded listings")
    parser.add_argument("--match", action="append", default=[], help="select by token or case-insensitive name fragment")
    parser.add_argument("--raw-il", action="store_true", help="append complete original CLR IL")
    args = parser.parse_args()
    with args.model.open() as file:
        model = json.load(file)
    try:
        raise SystemExit(run(model, args.out, args.match, args.raw_il))
    except LiftError as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
