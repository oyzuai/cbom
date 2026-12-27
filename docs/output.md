# Reading the output

oyzu-cbom writes CycloneDX 1.7 by default, and SARIF 2.1.0 with `--format sarif`. This page
explains what it adds to them.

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

## Password stretching

Each `oyzu-cbom:password-stretching` property is a JSON string with an
`occurrence` index into the asset's zero-based `evidence.occurrences` array
and a `parameters` object. SARIF puts that object in the result's
`password_stretching` property. The numbers describe that occurrence.
`memory-kib` is in KiB. A parameter chosen by the program at runtime is
`chosen when it runs`. An omitted argument with a library default is
`default applies` when the library version is unknown. A documented numeric default has
`default` and `source` members.

Stored password settings can also carry a scheme and the numbers written in
its header. BCrypt's `cost` is the written logarithmic cost. Argon2 records
its version, KiB, passes and lanes. SHA-crypt records `iterations`.

When every recorded occurrence has the same explicit parameter set, it also
appears in `algorithmProperties.parameterSetIdentifier`, unless the
algorithm already has a parameter set identifier.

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
