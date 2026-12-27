# oyzu-cbom

Finds the cryptography inside built software and its settings: which algorithms a
program, jar, .NET assembly, Rust program, app for Android, iPhone or Mac, Python
package or container image asks for, with their modes, key sizes and curves, who asks
for them, and which certificates and keys lie among the files. It writes a
cryptography bill of materials (CBOM) in CycloneDX 1.7, or SARIF 2.1.0.

```
oyzu-cbom scan app.jar > cbom.json
oyzu-cbom scan --format sarif --output crypto.sarif ./server image.tar
oyzu-cbom scan --source ./checkout ./server > cbom.json
oyzu-cbom scan --source ./checkout > cbom.json
```

It needs no account, network, source code or build tool. It only reads what it
is given and never runs any of it.

## Getting it

A [release](https://github.com/oyzuai/cbom/releases) has the program as one file for each of
Linux, macOS and Windows, on x86-64 and ARM, with their digests in `SHA256SUMS`. Nothing
else has to be installed. In GitHub Actions, `uses: oyzuai/cbom@` with the name of a release
does it all: [docs/tools.md](docs/tools.md) shows how.

The programs aren't signed, so macOS and Windows warn about one that a browser fetched.

## What it can and can't read

[COVERAGE.md](COVERAGE.md) is written by the tests, from real artifacts with
cryptography planted in them. It names every miss, and the places that are known where an
answer looks cleaner than it is.

What can't be read is said each time, on standard error and in the document:
finding nothing in a file that wasn't read must never look like finding nothing.
In CycloneDX the artifact is then in a `compositions` entry with the aggregate
`incomplete` or `unknown`, and each part that wasn't read is a property
`oyzu-cbom:not-read`. What it looks for at all is one property `oyzu-cbom:covers` for each
kind, such as `java` or `certificates`.

[SCOREBOARD.md](SCOREBOARD.md) has what it and two other open source tools find in the
same twelve projects, held against what is really there.

## How sure a finding is

Each occurrence says how it was seen, first in its `additionalContext`:

| Word | Meaning |
| --- | --- |
| `own-call` | The program's own code asks for it. |
| `dependency-call` | Code of a dependency in the artifact asks for it. |
| `source` | A checkout has it, whether or not it ships. |
| `config` | A setting chooses it, such as one for nginx, Kubernetes or Terraform. |
| `linked` | The linker kept it, which it only does for code that can be reached. |
| `certificate` | A certificate or key uses it. |
| `library-name` | It is there, and nothing shows that it is used. |

In a container image, the layer follows: `own-call from main, in layer 2 of 5 (base
image), replaced in layer 4`. Such a file is still in the image that ships, and
nobody who runs it sees it. The artifact has one `oyzu-cbom:layer` property for each
layer, with its digest, if the layer really has it, and the kind of instruction that
made it. Of a command only the program is told, and nothing of what it was given, nor
the files and addresses of a copy, since passwords end up there.

A find that only the code of a protocol uses has the property `oyzu-cbom:part-of` with
its name, such as `TLS`. Go programs with TLS have X25519 this way, whether or not they
offer it. The entry of the protocol lists what it offers.

A find of TLS has the property `oyzu-cbom:certificate-check` where the code or a setting
turns the check of certificates `off`, so that anyone in between can read along, or only
that of the host name (`hostname-off`). The occurrence with that place says it too. It
isn't there where nothing of the kind was seen, which doesn't say that the check is on.

In CycloneDX an artifact *depends on* what it uses, and *provides* what is only
there. It never says whether an algorithm is good or bad: that is for the reader.

Each find also says what it is inside of. An image's layers, and the jars and programs
in them, are components of their own with their SHA-256 digests, which are the ones
that their own builds and registries know them by.

## Building it

With Rust 1.99 or later:

```
cargo build --release
cargo test
```

`release/build.sh FOLDER` makes the program as one file for each of Linux, macOS and
Windows, on x86-64 and ARM, all on one Linux machine. The one for Linux needs nothing of
the system, not even its C library, so it runs in Alpine and in an empty image too. The
same commit gives the same files, byte for byte. [release/](release/README.md) has how a
release is made, and how each program is tried on its own system before that.

`tests/corpus/build.sh` makes the planted artifacts anew. The private keys among
them were made for these tests and are used nowhere else.
[docs/design.md](docs/design.md) describes how it works,
[docs/settings.md](docs/settings.md) how settings and scripts are read, and
[docs/source.md](docs/source.md) how source is joined to what ships, and
[docs/tools.md](docs/tools.md) what GitHub and Dependency-Track make of the results.
[docs/staying-current.md](docs/staying-current.md) proposes how it keeps up with new
releases of libraries. The part that measures them is in [watch/](watch/README.md), and
[WATCHED.md](WATCHED.md) has what it found.

oyzu-cbom is under the [Apache License 2.0](LICENSE). A release carries the licences of
all that is linked into it, which `release/notices.py` gathers from what the build uses.
All dependencies are under licences that allow any use:
[docs/dependencies.md](docs/dependencies.md) lists them.
