# Per-method virtual machine format

The decoder handles the x64 inline VM in WriterProxy and DepartmentStore. It locates an opcode fetch in CIL and a `ldsflda` reference to a field with an RVA. It uses the field's class layout size to bound each program. The opcode-to-handler map is local to the method. The decoder evaluates the CIL dispatch comparisons for each opcode and records where each handler begins.

The operand cursor points at the byte after the opcode. The following offsets are relative to that cursor.

| Record | Operand layout |
|---|---|
| No operand | The opcode occupies the whole record. |
| 32-bit | Each 8-byte cell holds a signed `i32` at offset 4. A second cell holds its value at offset 12. |
| 64-bit or double | A 16-byte area holds the value at offset 8. |
| Branch | One cell for an unconditional target, two for a conditional branch. Targets are absolute offsets from the start of the program. |
| Switch | One cell gives case count `N`. The next `N` cells give the targets, followed by the default. |
| Inline string | A key byte at offset 0 and an `i32` byte length at offset 8. Data begins at offset 12. XOR each byte with the key to recover NUL-terminated UTF-16LE. |

The interpreter stores type tags, objects, auxiliary integers and raw numeric bits in parallel evaluation stack arrays. A separate frame holds arguments and locals. A handler can embed a metadata token in CIL or read a slot for a method-specific `IntPtr[]`. Table initializers use `ldftn` and the call sites use `calli` with a CLR standalone signature.

The output labels fixed operands and converged singletons as `proven`. A signature-only match or multiple modeled candidates remains `constrained-set`, even if filtering leaves only one signature match. A target thunk may itself perform a runtime-dependent virtual or delegate call. Read the call index by caller token, bytecode offset and site number, since one site can have several rows.

## Exception maps

An exception-aware interpreter reads a second RVA field. Two range banks cover the program. One maps bytecode ranges to protected groups and the other maps them to handler descriptors. Records below use the high 32 bits of each eight-byte cell.

| Structure | Fields in order |
|---|---|
| Range, 24 bytes | Start, length, descriptor offset |
| Protected group, 32 bytes | Parent group, first clause, cleanup clause, protected start |
| Clause, 48 bytes | Group, kind, catch type slot, handler entry, filter entry, next clause |

Clause kinds are `0` catch, `1` filter, `2` finally and `4` fault. Catch type slot `-1` means catch-all. An absent descriptor uses `-1` as well. The listings show the transfers but do not simulate unwinding.

The decoder recovered 209 such maps in WriterProxy and 210 in DepartmentStore. Its handler walk reaches its exploration limit for 24 WriterProxy records and 25 DepartmentStore records. The listings mark those records.
