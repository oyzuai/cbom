# Building it

With Rust 1.99 or later:

```sh
cargo build --release
cargo test
```

`release/build.sh FOLDER` makes the program as one file for each of Linux, macOS and
Windows, on x86-64 and ARM, all on one Linux machine. The one for Linux needs nothing of
the system, not even its C library, so it runs in Alpine and in an empty image too. The
same commit gives the same files, byte for byte. Those for macOS and for Windows on ARM
have been built and never been started, since no such machine was at hand.

`release/notices.py` gathers the licences of everything that is linked in, and a release
carries them. All of them allow any use.

`tests/corpus/build.sh` makes the planted artifacts anew. The private keys among them were
made for these tests and are used nowhere else.
