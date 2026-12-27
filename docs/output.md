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

## Keys and certificates

A key entry with a known public half has a `bom-ref` of
`crypto:key:<type>:<digest>`. The digest is SHA-256 of its public
SubjectPublicKeyInfo in DER. Private and public entries have different types.
Copies of a key of the same type share one entry, including when they are in
different image layers. CycloneDX 1.7 writes the digest in
`relatedCryptoMaterialProperties.fingerprint`. A certificate and a private
key each link to the corresponding public key in `relatedCryptographicAssets`.
A public key may be present only through one of those links. The certificate
still has its own `bom-ref` and certificate fingerprint.

Keys without a readable public half have a `bom-ref` scoped to their artifact
and place. For private keys the `oyzu-cbom:public-half` property says `not in
the file`. An artifact with a private key and its matching certificate has an
`oyzu-cbom:key-and-certificate` property with the public digest. An artifact that
is one file has its SHA-256, unless it holds a private or symmetric key, or may
hold one that could not be read. Archives, programs and image layers always
have theirs, since it is what bills are joined by.

SARIF records the public digest as `fingerprints.spkiSha256` and uses it in the
key's `primaryLocationLineHash`, so moving the key keeps its identity. A
private key result with a matching certificate in the artifact has the
`matching_certificate_in_artifact` property.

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
