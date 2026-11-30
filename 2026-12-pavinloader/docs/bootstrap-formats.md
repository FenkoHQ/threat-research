# String tables and book cipher

## Bootstrap string banks

Both branches start each bank with a `u16` record count and a one-byte parameter. Each six-byte directory entry has a `u16` record parameter, `u16` offset and `u16` byte length. Integers are little-endian. Data offsets are relative to the end of the directory. A logical string ID maps to a packed value whose upper 16 bits select a bank and whose lower 16 bits select an entry.

**Rebus.** The header parameter is a salt and the entry parameter selects a permutation offset. The 16-byte seed and salt initialize `xorshift32`. Successive outputs generate 32- and 64-byte masks, shuffle a 256-entry table and select two constants. The decoder XORs each entry byte against both masks and the selected permutation value. Each bank has 35 strings. The loader never requests 13 of the 70.

**PhoneNumbers.** The header parameter is the bank number and the entry parameter is a record ID. Keyed BLAKE2b supplies a 64-byte XOR mask for each block. Its input is the bank byte, record ID as `u16` and block number as `u32`. The key, salt and personalization differ from those for the bootstrap integrity check. The bootstrap decodes and caches a full bank on its first use.

The PhoneNumbers integrity check is keyed BLAKE2b over the 265-byte VM program, with a 31-byte digest of which the first 16 bytes are compared.

## Book cipher

Both decoders fold the first 64 bytes of the original DLL into 32 bytes: `fold[i] = dll[i] XOR dll[i + 32]`. A 256-byte table precedes the original DLL bytes in the book. At index `j` that prefix contains `((fold[0] | 1) * j + fold[1]) & 255`. Each little-endian signed `i32` in the encoded resource selects a byte in the book. The decoder XORs the selected byte with `fold[output_offset % 32]`.

The Rebus reference consumes the whole index resource. The PhoneNumbers program consumes 21,596,160 bytes of its 21,596,313-byte resource and ignores the 153-byte trailer. Decoding needs the exact DLL.

## Stage 2 strings

WriterProxy decodes pairs of characters from `0` through `?` into bytes. A leading byte controls per-position arithmetic and rotation. The decoder then XORs the result with a repeating 24-byte stream derived from the module version identifier, string index and embedded constants. A 16-byte salt modifies the first 16 stream bytes. The handler-local UTF-16LE literals described in [the inline VM format](inline-vm.md) are a separate mechanism.

WriterProxy host records contain a little-endian `u16` length followed by bytes XORed with a caller-specific constant. The record container is Base64. Blob 453 in the service string table is also Base64, but uses RC4. Its decoded form contains `u16` ID, `u16` length and data. The decoder joins fragments for each ID in input order.

DepartmentStore assembles three string pools from UTF-16LE VM literals. Its nibble wrapper also uses characters `0` through `?`; a method derives a 16-byte XOR stream for each logical string ID. A separate routine decodes hostnames from 64-bit words in RVA fields.
