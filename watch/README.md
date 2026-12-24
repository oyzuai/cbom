# The watch

Finds new releases of Go, Java, .NET, Node.js and OpenSSL, measures what each one does,
and holds that against what `oyzu-cbom` says. It uses no AI and never changes the
program. [docs/staying-current.md](../docs/staying-current.md) says what it is a part of.

```
cargo build --release
python3 watch/watch.py releases          # what is out, and what was measured
python3 watch/watch.py run               # measures what is new, and writes WATCHED.md
python3 watch/watch.py run --again       # everything, such as after a change to a reader
python3 watch/test_watch.py
```

It needs Linux on x86-64, Python 3.12, bubblewrap, a C compiler with make and Perl for
OpenSSL, and the `openssl` command for its own tests. Everything takes about ten minutes
the first time, most of it for building OpenSSL.

| File | What it does |
| --- | --- |
| `libraries.toml` | What is watched |
| `releases.py` | Finds releases, and fetches one if its checksum is right |
| `box.py` | Runs a release without a network, secrets or a place to write to |
| `stacks.py`, `probes/` | Ask a release for all its names, write a use of each, and start a TLS client |
| `hello.py` | Reads what that client offers, outside the box |
| `reader.py` | Asks `oyzu-cbom` about the same uses and programs |
| `watch.py`, `report.py` | Compare the two, and write `measured/` and `WATCHED.md` |
| `decided.toml` | Names that have no algorithm, and why |

## What it doesn't see

- It checks that the program names *an* algorithm for each name, and not that it is the
  right one. `measured/` has each answer, so a change shows in review. What TLS offers is
  compared exactly.
- Settings are only tried for Go. For the others it is what they do with nothing set.
- TLS is looked at from the client's side.
- It asks for each name with nothing around it. A reader that says nothing about
  `key.Bytes()` may well have named the key where it was made.
- The box is a container and not a virtual machine. That is enough for releases with the
  checksum of their own publisher, and not for anything that a stranger sent.
- Nothing starts it by itself yet.
