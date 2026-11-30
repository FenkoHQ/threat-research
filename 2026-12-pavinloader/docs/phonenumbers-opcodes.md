# PhoneNumbers opcode map

## PhoneNumbers.dll bootstrap

The resource starts with one count byte followed by that many little-endian `u16` entry offsets. The dispatcher uses `1 + 2 * program_id` to read an entry. It XORs every byte read at absolute offset `p` with `key[p & 7]`. This applies to both opcodes and operands. Each call has 24 evaluation-stack slots and eight local slots. Local 2 receives a shared byte-array reference. The VM uses CLR objects and arrays; it has no separate addressable heap.

All operands are little-endian. Branch displacements are signed and relative to the first byte after the operand.

| Hex | Decimal | Instruction | Operand or effect |
|---|---:|---|---|
| `04` | 4 | `PEEK_IDENTITY` | Leave the stack unchanged |
| `07`, `43`, `60`, `8c` | 7, 67, 96, 140 | `PUSH_ZERO_GUARDED` | Push 0 if stack depth is below 14 |
| `08` | 8 | `SUB_I32` | Pop right and left, push `left - right` |
| `0b` | 11 | `PUSH_I32` | `i32` |
| `1f` | 31 | `BYTE_GET` | Pop index and byte array, push indexed byte as `i32` |
| `20` | 32 | `NOP` | No effect |
| `2e` | 46 | `DROP_IF_TWO` | Pop if depth exceeds one |
| `2f` | 47 | `LOCAL_GET` | `u8` local index |
| `3e` | 62 | `RETURN` | Pop result and end this invocation |
| `44` | 68 | `NATIVE` | `u8` sub-opcode |
| `55` | 85 | `ADD_I32` | Pop right and left, push wrapped `i32` sum |
| `57` | 87 | `BYTE_LENGTH` | Replace array with its length |
| `58` | 88 | `XOR_I32` | Pop two values, push bitwise XOR |
| `c7` | 199 | `REM_I32` | Signed remainder, sign follows dividend |
| `cd` | 205 | `JUMP_ZERO` | `i16` displacement, pop condition |
| `d3` | 211 | `BYTE_SET` | Pop value, index, array and store `value & 255` |
| `e0`, `e3` | 224, 227 | `SKIP_IF_ROOM` | Advance PC one byte if `pc + 1 < resource length` |
| `e1` | 225 | `PUSH_I8` | Signed byte, push as `i32` |
| `e2` | 226 | `LOCAL_SET` | `u8` local index, pop value into local |
| `e4` | 228 | `JUMP` | `i16` displacement |

The initializer installs a fallback in all 256 slots, then writes 24 overrides. For untouched slots, `opcode % 6` selects these operations in order: XOR top with `0x5a` if present, guarded drop, skip one byte, identity, guarded push zero, guarded skip. The [JSON map](../stage1/phonenumbers/opcodes.json) has the override sequence, sample opcode values and fallback.

### Native instruction

| Sub-opcode | Pops | Pushes | Effect |
|---:|---:|---:|---|
| 0 | 1 | 1 | Discard input, return empty bytes |
| 1 | 1 | 1 | Allocate `length / 4` bytes using signed integer division |
| 2 | 0 | 1 | Build 256-byte affine prefix and append this DLL's on-disk bytes |
| 3 | 0 | 1 | Read the book-index manifest resource |
| 4 | 1 | 1 | XOR with the 32-byte folded DLL key, then call `AppDomain.Load(byte[])`. |
| 5 | 2 | 1 | Read `i32` little-endian at the supplied byte-array index |
| 6 | 1 | 1 | Decrypt string-table bank into a jagged byte array |
| 7 | 1 | 1 | Decode each bank entry as UTF-8 |

## DepartmentStore

Opcode numbers change with each method. `inner-disasm` lists these nine methods using the [DepartmentStore maps](../stage1/phonenumbers/inner-opcodes.json):

| Method | File offset | Bytes | Purpose |
|---|---:|---:|---|
| `ContextProxy::StopCommandAsync` | `0x94e78` | 28 | Dispatch to `StatementStore.StopCommandAsync` after two no-op callbacks |
| `CategoryProcessor::StopCommandAsync` | `0x8e8d0` | 761 | Populate the 15-entry domain array from RVA fields |
| `RuleEngine::ProjectValidator` | `0x94e98` | 2362 | Derive bytes for a string ID |
| `RuleEngine::ExecuteTransaction` | `0x957d8` | 322 | Decode the masked nibble string and XOR with a derived 16-byte key |
| `ChunkCache::BillRecord` | `0x6d708` | 301 | Build signing headers and optionally add request context |
| `ChunkCache::OnboardJournal` | `0x6d838` | 432 | Format timestamp and Base64 nonce and signature |
| `ChunkCache::SearchContract` | `0x6dd00` | 300 | Frame the URL, timestamp and nonce for the MAC |
| `ChunkCache::SearchPlan` | `0x6de30` | 1042 | Derive a per-request SHA-256 key |
| `TierRepository::RenewProduct` | `0x8aee0` | 922 | HMAC-SHA-256 using SHA-256 calls and explicit pads |

These programs begin with a one-byte opcode. With `pc` at the first operand byte, the interpreter reads an `i32` at `pc + 4` and advances 8 bytes, or reads a `u64` at `pc + 8` and advances 16 bytes. A two-target branch consumes two `i32` operand records. Operands often contain a mirrored copy in the preceding bytes. Branch destinations are byte offsets from the method's bytecode base. A particular opcode can also carry an embedded string literal or push a field handle tied to its CLR handler; neither is part of a common format.

The stack, call tables and exception data follow the [per-method VM format](inline-vm.md).
