"""Pinned listing verifier for WriterProxy only."""

import argparse
from collections import Counter, defaultdict
import csv
from hashlib import sha256
import json
from pathlib import Path
import re

from . import lift


SAMPLE_SHA256 = "6701b55ab0ce465b52e8b45361f42327dddb09b470a36a3c7a8e981a9e65a868"
CALLS_SHA256 = "d1df4f5a161a808fb27c8d2bd8bfbb91b12bfadf82458038a202d219e4721849"
CALL_FIELDS = ("table", "slot", "target", "signature", "provenance", "confidence", "thunk_il")
SET_SERVICE_CALLS = {
    ("040006ff", "8", "06001e96", "calli(Object, IntPtr, Object[]):System.Runtime.CompilerServices.TaskAwaiter`1<Boolean>&",
     "stack-flow", "proven", ""),
    ("040006ff", "9", "06001e97", "calli(System.Runtime.CompilerServices.TaskAwaiter`1<Boolean>&):Boolean",
     "operand", "proven", "call System.Runtime.CompilerServices.TaskAwaiter`1<Boolean>::GetResult():!0"),
}
NAMED_THUNKS = (
    ("06001e7d", "vm_00f6", "6", "06001e94",
     "call System.Threading.WaitHandle.ClockEntry::EndContext(String[], System.Func`2<String, "
     "System.Threading.Tasks.Task`1<Boolean>>, String):System.Threading.Tasks.Task`1<Boolean>"),
    ("06002236", "vm_0009", "0", "0600223b", "call System.Linq.ConverterView::ConvertEngine(System.DateTime):Int64"),
    ("06002236", "vm_0082", "7", "06002242", "call System.Diagnostics.Contracts.AttributeExtensions::CommitSignature():String[]"),
    ("06002237", "vm_0035", "3", "0600224a", "call System.DateTimeOffset::ToUnixTimeSeconds():Int64"),
    ("060025b5", "vm_0066", "2", "060025c2", "call System.Security.Policy.PacketError::UnsubscribeMonitor(String, Int32):String"),
    ("060025b5", "vm_00e5", "4", "060025c4", "callvirt System.String::get_Chars(Int32):Char"),
    ("06002557", "vm_0009", "0", "0600256b", "call System.Net.Http.Headers.SignatureProxy::TrimHelper(String):Byte[]"),
    ("06002557", "vm_0012", "1", "0600256c", "call System.Diagnostics.ModuleCore::SetPayload(Byte[]):String"),
    ("06002557", "vm_0024", "2", "0600256d", "call System.Security.Policy.PacketError::LookupDispatcher(String, Int32):String"),
)
EXPECTED_TOTALS = {
    "cil_bodies": 9452,
    "decoded_methods": 1187,
    "records": 68002,
    "fixed_slot_calli": 10544,
    "computed_slot_calli": 806,
    "computed_slot_proven": 449,
    "computed_slot_constrained-set": 357,
    "computed_slot_unresolved": 0,
    "computed_slot_source_stack-flow": 449,
    "computed_slot_source_signature": 357,
    "methods_with_exception_metadata": 209,
    "capped_handlers": 218,
    "records_using_capped_handlers": 24,
    "failure_count": 0,
    "failures": [],
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def tsv(path):
    with path.open(newline="", encoding="utf-8") as file:
        return list(csv.DictReader(file, delimiter="\t"))


def verify_calls(path):
    calls = tsv(path)
    target_site = [tuple(row[field] for field in CALL_FIELDS) for row in calls
                   if (row["caller"], row["pc"]) == ("06001e7d", "vm_0122")]
    require(len(target_site) == 2 and set(target_site) == SET_SERVICE_CALLS,
            "06001e7d vm_0122: expected exact slot 8 resolver and slot 9 GetResult rows")
    actual_thunks = {tuple(row[field] for field in ("caller", "pc", "slot", "target", "thunk_il"))
                     for row in calls if (row["provenance"], row["confidence"]) == ("operand", "proven")}
    for expected in NAMED_THUNKS:
        require(expected in actual_thunks, f"{expected[0]} {expected[1]}: wrong thunk")

    sites = defaultdict(set)
    for row in calls:
        key = tuple(row[field] for field in ("caller", "pc", "site"))
        sites[key].add((row["provenance"], row["confidence"]))
    require(all(len(labels) == 1 for labels in sites.values()), "conflicting call-site confidence")
    require(Counter(next(iter(labels)) for labels in sites.values()) == {
        ("operand", "proven"): 10544,
        ("stack-flow", "proven"): 449,
        ("signature", "constrained-set"): 357,
    }, "wrong call-site provenance totals")
    require(sha256(path.read_bytes()).hexdigest() == CALLS_SHA256, "calls.tsv differs from the pinned reference")


def verify_model(model):
    symbols = {int(key): value for key, value in model["symbols"].items()}
    slots = {(row["Field"], row["Index"]): row["Target"] for row in model["tables"]}
    methods = {row["Token"]: row for row in model["methods"]}

    def decode(token):
        vm = lift.Interpreter(methods[token], symbols, slots)
        vm.handlers_ready()
        return vm, vm.decode()

    _, records = decode(0x0600254F)
    require([r.position for r in records] == [0, 9, 18, 27], "wrong handoff record offsets")
    require([r.calls[0][2] for r in records[:-1]] == [0x06002550, 0x06002551, 0x06002552],
            "wrong handoff thunk slots")
    for token in (0x06002550, 0x06002551):
        require([i["Op"] for i in model["wrappers"][str(token)]] == ["nop", "ret"], "expected empty handoff thunk")
    thunk = model["wrappers"][str(0x06002552)]
    require([i["Op"] for i in thunk] == ["call", "ret"] and
            symbols[thunk[0]["Arg"]]["Name"] == "System.Net.Sockets.RepositoryFactory::CommitSignature",
            "wrong handoff destination")

    sp, bits = ("var", "sp"), ("var", "stack.bits")
    for token in (0x06002544, 0x06001713, 0x06001C08):
        vm, records = decode(token)
        require([(r.position, r.opcode) for r in records] == [(0, 1), (9, 2)] and len(vm.code) == 10,
                f"{token:08x}: wrong callback records")
        push, ret = [record.handler.outcomes for record in records]
        require(len(push) == len(ret) == 1 and not push[0].condition and not ret[0].condition,
                f"{token:08x}: wrong callback path")
        store = ("store", "i4", ("address", ("element", bits, sp)), ("operand", 4, "i4"))
        read = ("load", "i4", ("address", ("element", bits, ("add", sp, -1))))
        require(push[0].stop == "dispatch" and push[0].changes.get(vm.sp) == ("add", sp, 1)
                and [effect for effect in push[0].effects if effect[0] == "store"] == [store]
                and vm.operand(records[0].position, 4, "i4") == 1
                and ret[0].stop == "return" and ret[0].effects == (("return", read),)
                and symbols[token]["Sig"]["Return"] == "Boolean",
                f"{token:08x}: the return does not read the i4 slot containing one")

    vm, records = decode(0x06001E7D)
    producer = next(r for r in records if r.position == 0x111)
    require([value for _, _, value in producer.operands] == [3, 8]
            and slots.get((0x040006FF, 8)) == 0x06001E96 and slots.get((0x040006FF, 9)) == 0x06001E97,
            "SetService resolver operands or initializer do not match the hand check")
    vm, records = decode(0x06000050)
    switch = next(r for r in records if r.handler.family == "switch")
    require((switch.position, switch.end, switch.cases) == (9, 58, (67, 307, 511, 715, 58)) and
             lift.transfer_text(vm, switch).startswith("switch stack.bits[sp0 - 1].i4"),
            "wrong switch selector or targets")
    vm, records = decode(0x0600004A)
    eh = vm.exception_map(records)
    require(list(eh.clauses.values()) == [(48, 0, 0, 417, -1, -1)] and eh.types[0] == "System.Object"
            and (eh.try_offset, eh.handler_offset) == (80, 128), "wrong virtual catch map")
    _, records = decode(0x06000035)
    require([r.text for r in records if r.text is not None][:3] == [":43=24", ":40", "<18"],
            "wrong inline strings")


def verify_listings(root, summary):
    index = tsv(root / "index.tsv")
    indexed = {row["listing"] for row in index}
    on_disk = {item.relative_to(root).as_posix() for item in (root / "methods").glob("*.txt")}
    require(len(index) == len(indexed) == 1187 and indexed == on_disk, "listing set differs from index")
    listed_caps = set()
    for row in index:
        listing = (root / row["listing"]).read_text(encoding="utf-8")
        marked = re.findall(r"^(vm_[0-9a-f]+) +([0-9a-f]+) +[^\n]+\n +\[handler-walk capped:", listing, re.M)
        require(len(marked) == int(row["capped_records"]), f"{row['token']}: capped record count differs from index")
        listed_caps.update((row["token"], pc, opcode, row["listing"]) for pc, opcode in marked)
    reported = [tuple(record[key] for key in ("token", "pc", "opcode", "listing"))
                for record in summary["capped_records"]]
    require(len(reported) == len(listed_caps) == 24 and set(reported) == listed_caps,
            "summary does not identify the 24 capped records in the listings")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="directory containing the complete WriterProxy run")
    parser.add_argument("--model", type=Path, help="metadata model; defaults to model.json in the output directory")
    args = parser.parse_args()
    try:
        root = args.output
        model_path = args.model if args.model is not None else root / "model.json"
        model = json.loads(model_path.read_text())
        summary = json.loads((root / "summary.json").read_text())
        require(model["sha256"] == summary["sha256"] == SAMPLE_SHA256, "expected the pinned WriterProxy hash")
        verify_calls(root / "calls.tsv")
        verify_model(model)
        for key, value in EXPECTED_TOTALS.items():
            require(summary.get(key) == value, f"{key}: expected {value!r}, found {summary.get(key)!r}")
        verify_listings(root, summary)
    except (ValueError, KeyError, IndexError, TypeError, OSError) as error:
        parser.exit(1, f"Reference regression check failed: {error}\n")
    print("WriterProxy regression checks passed: pinned call index, named IL checks, totals and cap markers.")


if __name__ == "__main__":
    main()
