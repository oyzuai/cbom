# Constant-only objects

These four unlinked ELF files contain four functions named f0 to f3, each
returning one of the existing ROUNDS test labels from src/crypto/marks.rs.
No function calls, algorithm implementation or external code are included.
The files are only ever read as data.

To reproduce the code sections with LLVM 19, put the four unsigned decimal
labels into four definitions of the following form in sample.ll, replacing
the index and value on each line.

    define i32 @f0() { ret i32 1116352408 }

Use llc with -O2 -filetype=obj and the following target and CPU pairs.
The checked-in objects were made through LLVM 19's target machine C API.

| Object | Triple | CPU |
| --- | --- | --- |
| ARM.o | armv7-unknown-linux-gnueabihf | cortex-a9 |
| Mips.o | mips-unknown-linux-gnu | mips32 |
| PowerPC.o | powerpc-unknown-linux-gnu | generic |
| RISCV.o | riscv64-unknown-linux-gnu | generic-rv64 |
