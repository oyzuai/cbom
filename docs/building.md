# Building it

With Rust 1.99 or later:

```sh
cargo build --release
cargo test
```

[oyzu](https://oyzu.ai) can also build the program with its own Rust. The lock pins Rust
plugin 0.1.3, which was tested with an Oyzu 0.5.0 development build on x86-64 Linux.
Use Cargo with other Oyzu builds, on macOS (including Intel Macs), and on ARM.

```sh
oyzu build         # the program, under dist/
oyzu build --full  # with the format, lint and tests
```

`oyzu.toml` and `oyzu.lock` are for that alone. After a new version of Rust in
`rust-toolchain.toml`, put it into `oyzu.toml` as well and run `oyzu pin`.

`release/build.sh FOLDER` makes the program as one file for each of Linux, macOS and
Windows, on x86-64 and ARM, all on one Linux machine. The one for Linux needs nothing of
the system, not even its C library, so it runs in Alpine and in an empty image too. The
same commit gives the same files, byte for byte. The workflow
[Release](../.github/workflows/release.yml) then starts each one on a machine of its kind,
and all have to give the same answers for the planted artifacts.

`release/notices.py` gathers the licences of everything that is linked in, and a release
carries them. All of them allow any use.

`tests/corpus/build.sh` makes the planted artifacts anew. The private keys among them were
made for these tests and are used nowhere else.
