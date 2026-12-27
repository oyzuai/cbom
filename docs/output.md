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

## Algorithm strength and identifiers

CycloneDX puts published strengths in `algorithmProperties` and a matching object
identifier in `cryptoProperties.oid`. SARIF puts the two strengths in the rule's
`properties`. Results still have level `note`.

`classicalSecurityLevel` is measured in bits. For hashes it means collision resistance.
For AES it describes key search against the underlying cipher. The field is absent
when the needed size or a published value is unavailable. For example, a DSA or
finite-field DH modulus alone does not specify the subgroup size used in NIST's table.
[NIST SP 800-57 Part 1, Tables 2 and 3](https://doi.org/10.6028/NIST.SP.800-57pt1r5).

`nistQuantumSecurityLevel` is the published NIST category or reference level. RSA,
DSA, finite-field DH and elliptic-curve algorithms get `0` even if the size is
unknown. A post-quantum family name alone leaves the category open when the standard
assigns it by parameter set. [NIST call for proposals, §4.A.5](https://csrc.nist.gov/CSRC/media/Projects/Post-Quantum-Cryptography/documents/call-for-proposals-final-dec-2016.pdf).

An OID is written when the finding selects the registered variant. AES-GCM without
a key size has no OID. A named EC domain parameter can have a curve OID. For an
ECDSA finding, the curve alone does not identify a signature scheme with its hash.
These fields record published facts about the finding. They leave the choice of
algorithms to the reader.
[NIST algorithm registry](https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration),
[SEC 2, §A.2](https://www.secg.org/sec2-v2.pdf), [RFC 5480, §2](https://www.rfc-editor.org/rfc/rfc5480.html#section-2).

For example, these are the `cryptoProperties` of an AES-128-GCM finding.

```json
{
  "assetType": "algorithm",
  "algorithmProperties": {
    "algorithmFamily": "AES",
    "primitive": "ae",
    "parameterSetIdentifier": "128",
    "mode": "gcm",
    "classicalSecurityLevel": 128,
    "nistQuantumSecurityLevel": 1
  },
  "oid": "2.16.840.1.101.3.4.1.6"
}
```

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
