# oyzu-cbom

Finds the cryptography inside built software: which algorithms a program, jar,
.NET assembly, package or container image asks for, with their modes, key sizes
and curves, who asks for them, and which certificates and keys lie among the
files. It writes a cryptography bill of materials (CBOM) in CycloneDX 1.7, or
SARIF 2.1.0.

```
oyzu-cbom scan app.jar > cbom.json
oyzu-cbom scan --format sarif --output crypto.sarif ./server image.tar
```

It needs no account, network, source code or build tool. It only reads what it
is given and never runs any of it.

## What it can and can't read

[COVERAGE.md](COVERAGE.md) is written by the tests, from real artifacts with
cryptography planted in them. It names every miss.

What can't be read is said each time, on standard error and in the document:
finding nothing in a file that wasn't read must never look like finding nothing.
In CycloneDX the artifact is then in a `compositions` entry with the aggregate
`incomplete` or `unknown`, and each part that wasn't read is a property
`oyzu-cbom:not-read`.

## How sure a finding is

Each occurrence says how it was seen, first in its `additionalContext`:

| Word | Meaning |
| --- | --- |
| `own-call` | The program's own code asks for it. |
| `dependency-call` | Code of a dependency in the artifact asks for it. |
| `source` | A checkout has it, whether or not it ships. |
| `linked` | The linker kept it, which it only does for code that can be reached. |
| `certificate` | A certificate or key uses it. |
| `library-name` | It is there, and nothing shows that it is used. |

In a container image, the layer follows: `own-call from main, in layer 2 of 5 (base
image), replaced in layer 4`. Such a file is still in the image that ships, and
nobody who runs it sees it. The artifact has one `oyzu-cbom:layer` property for each
layer, with its digest, if the layer really has it, and the kind of instruction that
made it. Of a command only its first word is told, and no address of a download, since
passwords end up there.

In CycloneDX an artifact *depends on* what it uses, and *provides* what is only
there. It never says whether an algorithm is good or bad: that is for the reader.

## Building it

With Rust 1.99 or later:

```
cargo build --release
cargo test
```

`tests/corpus/build.sh` makes the planted artifacts anew. The private keys among
them were made for these tests and are used nowhere else.
[docs/design.md](docs/design.md) describes how it works, and
[docs/source.md](docs/source.md) how source will be joined to what ships.

All dependencies are under licences that allow any use:
[docs/dependencies.md](docs/dependencies.md) lists them.
