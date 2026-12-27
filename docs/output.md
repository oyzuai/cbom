# Reading the output

When standard output is a terminal, `oyzu-cbom scan ARTIFACT` shows a short text report.
Use `--format text` to get it anywhere. Output sent to a pipe, redirected to a file,
or saved with `--output` defaults to CycloneDX 1.7. `--format cyclonedx` and
`--format sarif` request the full CycloneDX or SARIF 2.1.0 document in a terminal too.

## Reading the text report

For each artifact, the first line says how much was read. Each reason that kept
parts from being read appears once with its count. A TLS certificate or host name
check that is off comes next. Algorithms are grouped by kind. The evidence describes
the first listed place, and the count includes every place the detector recorded.
Protocols, certificate end dates and key kinds follow. A private key is listed by
its kind alone.

The report shows up to eight unread reasons and five findings per kind. Long lines
and lists show how much was omitted. Names are escaped for a plain 80-column
display. Windows consoles use plain text. Set `NO_COLOR` to disable styling in
other terminals.

This example scans a shell script containing one hash command. The script is only read.

```sh
printf '#!/bin/sh\nsha256sum input.txt\n' > demo.sh
NO_COLOR=1 oyzu-cbom scan --format text demo.sh
```

```text
demo.sh: read completely
Hashes
  SHA-256 | used by its own code | 1 place
    First: demo.sh:2

For the full CycloneDX document, run the scan with --format cyclonedx.
```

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

## What wasn't read

Finding nothing in a file that wasn't read must never look like finding nothing. Unread
parts appear first in the text report, and on standard error when writing a document.
The exceptions we know of are in [COVERAGE.md](../COVERAGE.md). In CycloneDX the artifact
is then in a `compositions` entry with the aggregate `incomplete` or `unknown`, and each
part that wasn't read is a property `oyzu-cbom:not-read`.

What was looked for at all is one property `oyzu-cbom:covers` for each kind, such as `java`
or `certificates`.

A scan ends with 0 even if it could read nothing. In a script, look at `compositions` to
know whether everything was read.
