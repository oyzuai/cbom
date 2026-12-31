# Building it

With Rust 1.99 or later:

```sh
cargo build --release
cargo test
```

The [Oyzu](https://oyzu.ai) lock pins Rust plugin 0.1.3 for x86-64 Linux and Windows. Use
Cargo until the Oyzu 0.5.0 release candidate is verified with this lock. Use Cargo on macOS
(including Intel Macs) and on ARM, where the lock has no plugin payload.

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
carries them. All of them allow any use. Each pull request is checked for that too.

`tests/corpus/build.sh` makes the planted artifacts anew. The private keys among them were
made for these tests and are used nowhere else.
