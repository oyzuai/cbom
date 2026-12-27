# Reading the output

oyzu-cbom writes CycloneDX 1.7 by default, and SARIF 2.1.0 with `--format sarif`. This page
explains what it adds to them.

## Comparing scans

```sh
oyzu-cbom scan --output old.cdx.json app-1.2.jar
oyzu-cbom scan --output new.cdx.json app-1.3.jar
oyzu-cbom diff old.cdx.json new.cdx.json --format markdown
oyzu-cbom scan --baseline old.cdx.json --format sarif app-1.3.jar
```

`diff` defaults to text. It also writes JSON, Markdown or SARIF with `--format`.
`scan --baseline` compares a fresh scan with an earlier oyzu-cbom CycloneDX file.
It keeps the usual CycloneDX default and also accepts the comparison formats.

A finding keeps its identity when the asset name, artifact, caller and symbol
stay the same. Line numbers and artifact hashes are ignored. Versioned packages
and scripts with build hashes in their names can still match. A second call or
a call in another file can be a new place of the same finding.

Diff reports gaps before changes. `Gone` requires a record that the new scan
read the old location. A missing file or artifact is reported as `Not read this
time`. A different scanner version, ambiguous paths, or a listing that only
contains a sample of occurrences can leave changes uncertain. For older bills,
coverage of a whole standalone file can prove that the file was read. A bill
from another tool only supports asset-name matches, with unmatched names listed
on each side. JSON puts these warnings in `warnings` and gives each reported
place a `state` in `changes`.

With a baseline, SARIF uses `baselineState` of `new`, `updated`, and `unchanged`
for new findings, new places of known findings, and stayed places. SARIF from
`diff` also uses `absent` for gone places. Uncertain comparisons have no
`baselineState`. CycloneDX uses `oyzu-cbom:baseline-state` on each asset to link
a state to its occurrence by `bom-ref`, and puts comparison warnings in metadata.

Findings and incomplete comparisons leave the exit status at zero. An unreadable
or invalid input document is an error. The reader accepts CycloneDX JSON files
up to 32 MiB and also limits nesting, the number of JSON items and comparison work.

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

Finding nothing in a file that wasn't read must never look like finding nothing. So what
can't be read is said each time, on standard error and in the document. The exceptions we
know of are in [COVERAGE.md](../COVERAGE.md). In CycloneDX the
artifact is then in a `compositions` entry with the aggregate `incomplete` or `unknown`, and
each part that wasn't read is a property `oyzu-cbom:not-read`.

What was looked for at all is one property `oyzu-cbom:covers` for each kind, such as `java`
or `certificates`.

A scan ends with 0 even if it could read nothing. In a script, look at `compositions` to
know whether everything was read.
