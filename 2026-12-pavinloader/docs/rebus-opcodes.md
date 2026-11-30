# Rebus opcode map

The Rebus build has a 149-byte program resource. Its first decoded byte precedes a table of little-endian `u16` offsets. Read entry `n` at `1 + 2*n`. XOR each resource byte with the repeating eight-byte key at its absolute offset, including bytes in the entry table and operands. Programs 0, 1 and 2 decode the embedded assembly and the two bootstrap string tables.

The [JSON map](../stage1/rebus/opcodes.json) records 26 overrides for this build. Unassigned opcodes select one of six fallback handlers using `opcode % 6`. The fallback order is `XOR5A`, `POP_SOFT`, `SKIP1`, `NOP`, `PUSH0`, `SKIP1B`.

| Hex opcode | Name | Operand or effect |
|---|---|---|
| `00`, `6b`, `ae` | `NOP` | No effect |
| `28` | `PUSH0` | Push zero if depth is below 14 |
| `29` | `RET` | Pop and return the result |
| `37` | `JZ` | Pop the condition. If zero, take the signed `i16` displacement. |
| `38` | `LDELEM` | Pop byte-array index and array. Push the unsigned byte. |
| `3b` | `LDLEN` | Replace the array on the stack with its length |
| `3f`, `ff` | `LDLOC`, `STLOC` | `u8` local slot; read or pop to store |
| `40`, `e0` | `SKIP1` | Advance past one byte |
| `4d`, `6f`, `f2` | `SKIP1B` | Skip one byte if `pc + 1 < resource length` |
| `5d` | `MOD` | Signed remainder; the sign follows the dividend |
| `6c`, `85`, `96` | `SUB`, `ADD`, `XOR` | Pop right and left. Push the `i32` result of left op right. |
| `77`, `b1` | `XOR5A` | If the stack is nonempty, XOR its top with `0x5a` |
| `86`, `be` | `PUSH_I32`, `PUSH_I8` | Signed immediate |
| `8d` | `NATIVE` | `u8` sub-opcode |
| `d1` | `JMP` | Signed `i16` displacement |
| `d6` | `STELEM` | Pop value, index and array. Store the low byte. |

Operands are little-endian. Branch displacements are relative to the end of the operand. `POP_SOFT`, a fallback, pops only when depth exceeds one.

| Native sub-opcode | Effect |
|---:|---|
| 0 | Push the encoded payload resource |
| 1 | Construct the affine prefix and append the exact DLL |
| 2 | Allocate a byte array a quarter of the supplied length |
| 3 | Read a signed little-endian `i32` from a supplied byte array and offset |
| 4 | Replace the top stack item with an empty byte array |
| 5 | XOR with the folded DLL key. The loader then calls `AppDomain.Load`. |
| 6 | Decode a string table at the supplied bank index |
| 7 | Decode each entry in the bank as UTF-8 |

The unpacker recovers this map from the DLL by matching each handler's IL against [known fingerprints](../stage1/rebus/rebus_fingerprints.json).
