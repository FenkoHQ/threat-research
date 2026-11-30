# Inno Setup 7 layout

The installer uses setup data version `7.0.0.3`, which innoextract 1.9 cannot read. The matching record definitions are in the [Inno Setup `is-7_0_0` source revision](https://github.com/jrsoftware/issrc/tree/fb73b9d2ecbcf18124eeb11e46ef835a085d308d). The extractor supports an unencrypted embedded archive without disk spanning.

| Reference file offset | Record |
|---:|---|
| `0x0d7a20` | Revision 2 loader table, 64 bytes. The final `u32` is CRC-32 of the preceding 60 bytes. |
| `0x0d8a00` | Setup-1, starting with a data-chunk signature and raw LZMA2 stream. |
| `0x1099d4c` | Setup-0 identifier padded to 64 bytes, a `u32` CRC, and a 49-byte encryption header. The encryption-use byte is zero. |
| `0x1099dc1` | Setup-0 header and entries block. |
| `0x109ee5d` | Setup-0 file-location block. |
| `0x109ef25` | Packed setup engine. The extractor does not use it. |

Each Setup-0 block starts with a `u32` CRC covering the next nine bytes. Those bytes are an `i64` stored length and a one-byte compression flag. The block contains chunks of up to 4,096 bytes, each prefixed by its own CRC-32. Removing the CRCs from a compressed block exposes a raw LZMA1 stream with five property bytes.

The entries block contains the setup header and record lists. A string begins with a `u32` byte length and contains UTF-16LE or ANSI text as defined by the record. Each 89-byte location record includes slice indices, chunk offset, offset within the decompressed chunk, size, packed size, SHA-256 and flags.

All three drops are within one LZMA2 chunk, at decompressed offsets 0, 366 and 252,678. The PE file flags request an E8/E9 call optimization. The extractor reverses it in 65,536-byte blocks, then compares each file digest with its location record. The run entry identifies the renamed MSBuild executable, its project argument, and the hidden, no-wait launch. The compiled Pascal Script hides the wizard and posts a click to the Next button. The extractor lists its imports and direct calls.

The extractor writes recovered files and Setup-0 data under the supplied empty directory with `.inert` suffixes. Its JSON report contains the digests, record counts and file offsets.
