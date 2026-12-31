# Reading the output

When standard output is a terminal, `oyzu-cbom scan ARTIFACT` shows a short text report.
Use `--format text` to get it anywhere. Output sent to a pipe, redirected to a file,
or saved with `--output` defaults to CycloneDX 1.7. `--format cyclonedx` and
`--format sarif` request the full CycloneDX or SARIF 2.1.0 document in a terminal too.

## Upgrading from 0.2.0

Check `oyzu-cbom --version` on your workstation and in CI. Use 0.3.0 for
the new commands on this page. Scripts that redirect a scan still get
CycloneDX 1.7. Keep that format for a baseline. Plain `scan --format json`
returns a short page of findings instead of a bill.

If you have the old build, scan it again with the same scanner you use for
the new build. Save that bill separately so you can keep the original for
your records. This keeps newly recognized calls from looking like a change
to the application. If you only have the old bill, read the
[comparison warnings](#comparing-scans) before treating a finding as gone.

For tools that process bills, check two changes in particular.

- [Facts at each occurrence](#facts-at-an-occurrence) can change the serial
  number and which places appear in a long list. Compare findings with
  `diff` instead of comparing document bytes.
- [Paths into archives](#paths-into-archives) still use `!/`. A literal
  directory called `app!` now appears as `app!~/` below the artifact root.

## Validate a CycloneDX file offline

```sh
oyzu-cbom validate report.cdx.json
oyzu-cbom validate report.cdx.json --format json
```

The command selects the bundled 1.6 or 1.7 JSON schema by `specVersion`.
It never follows a URL supplied by the document. Exit 0 means the file passed.
Exit 1 means invalid input or a limit prevented validation. Exit 2 means
incorrect command options. JSON output has a `valid` boolean and an `errors`
array. Each error includes a JSON Pointer in `path` (a single slash for the
document itself) and a `message`. Diagnostics omit the offending value.

Schema validation checks document structure. It cannot confirm that the
reported cryptography is present in software or that signatures are authentic.

## Portable PDB source locations

Pass a symbol file or package as an input alongside the assembly, in either order.

```sh
oyzu-cbom scan app.dll app.pdb
oyzu-cbom scan app.dll symbols.snupkg
```

The reader also checks embedded Portable PDBs. It matches the build identifier
before adding a source file name and line to a managed call. A missing or
mismatched file leaves the method location unchanged. The scanner never opens
a path from a debug record or automatically adds a sibling of a file argument.
When a separate symbol file is supplied, the scan skips layer cache reuse.
A damaged or oversized embedded symbol payload leaves the assembly findings
intact and reports the unreadable symbols. A different build identifier
simply leaves the method location unchanged.

HTML, CSV and Markdown retain the assembly location alongside the source file
and line. The source name omits directory components. Hidden sequence points
keep the method location. The older Windows PDB format is reported as unread.

## Paths into archives

Below the artifact root, a recorded path uses `!/` to enter an archive. For example,
`app/code.zip!/task.py` names an entry in `code.zip`. The same file name
under a literal directory called `code.zip!` appears as
`app/code.zip!~/task.py`. A directory ending in `!` followed by any number
of tildes gains one tilde before the slash. This also applies to directory
names inside archives. The artifact root, file names and
ordinary directory names are unchanged.

This spelling distinguishes inventory locations. To recover a literal
directory name in that form, remove one trailing tilde. Reports made before
this distinction can show fewer places or different paths for such inputs.
SARIF uses the same inventory spelling relative to the working directory
when possible, with URI escaping. For the affected directory names, the
result is a logical location and may not open a file directly. Terminal
summaries can shorten long locations.

## Spreadsheets and Markdown

```sh
oyzu-cbom scan --format csv --output inventory.csv ./server
oyzu-cbom scan --format markdown --output inventory.md ./server
```

Artifact summaries and unread parts come before the findings. Each recorded
place gets a row with the asset name, location, line, caller and evidence.
When a finding has no direct line, the Line column uses the line from its
source mapping. The Location column still includes the original artifact.
The UTF-8 CSV quotes every cell, prefixes possible spreadsheet formulas with
an apostrophe and stops with an error above 64 MiB. The Markdown table fits
in 64 KiB and counts the omitted rows by kind. With `--baseline`, Markdown
continues to show the comparison. CSV and HTML reject `--baseline`.
CSV, HTML and plain scan Markdown request all recorded occurrences, including
when scanning an artifact without a source checkout.

## CycloneDX 1.6

```sh
oyzu-cbom scan --spec-version 1.6 --output inventory.cdx.json ./server
```

The version option selects CycloneDX even in a terminal. It also applies to
the CycloneDX file in `--format reports`. The default is 1.7. Both versions
use the same component references, dependencies and evidence. Version 1.6
uses `curve` for the elliptic curve and retains unsupported fields as JSON
text in component properties named `oyzu-cbom:cdx-1.7:<field>`. These include
algorithm families, TLS groups, fingerprints and related asset references.
An unsupported primitive or protocol is marked `other` with its original name
in a property. Use 1.7 for complete native fields in rules and comparisons.

Tests use the [official 1.6 schema](https://github.com/CycloneDX/specification/blob/1.6/schema/bom-1.6.schema.json).
Import into Dependency-Track has not been verified.

## Sharing a report offline

```sh
oyzu-cbom scan --format html --output inventory.html tests/corpus/built/planted.iso
```

Open the file in a browser. It contains the styles, logo and filters. It makes
no network requests. Coverage comes first, including what the scanner could
not read and why. A file digest appears only when the scanner can report it.
Folders have no digest and one that could identify a private key is withheld.

Findings list the recorded locations for each artifact. Filter by name, whose
code uses it or how it was identified, and security level. The levels are the
same classical strengths in bits and NIST post-quantum categories as in the
CycloneDX document. Unspecified means the scanner has no level for that entry.
Without JavaScript, or on paper, the report shows every recorded row.
Check the paths and names before sharing them. For reports larger than 64 MiB,
scan the artifacts separately or use CycloneDX.

## Reading the text report

For each artifact, the first line says how much was read. Each reason that kept
parts from being read appears once with its count. Reasons and notes wrap with a
hanging indent. For a long entry the path is shortened first, with a limit of 600
display characters per reason or note. A TLS certificate or host name check that
is off comes next.

Algorithms are grouped by kind. Calls in the artifact's own code or its dependencies,
and choices in settings, come first. Within each group, MD2, MD4, MD5, SHA-1, DES,
3DES, RC2, RC4, ECB modes, and RSA and DSA below 2048 bits appear before the other
names. Ties are ordered by name. The evidence describes the first listed place,
and the count includes every place the detector recorded.

Protocols show the versions the artifact names. Certificates show their end dates
and locations. Keys show their kinds, how many different ones there are of each,
and the location of one. Private keys come first. A scan with `--source` also
lists findings with source places that the comparison could not find in what ships.

The report gives details for up to five findings per kind and lists up to 100 more
names for algorithms, protocols, and keys. Long lines and lists show how much was
omitted. Names are escaped for an 80-column display. Windows consoles use plain
text. Set `NO_COLOR` to disable styling in other terminals.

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

A scan of a script that uses more than five hashes continues the section with a
line such as `Also there: SHA-384, SHA-512`.

In display text, including CycloneDX occurrence descriptions and SARIF
messages, invisible characters appear as numeric escapes. Literal backslashes
are doubled so a file named `\u{1b}` displays as `\\u{1b}`, distinct from
an escape character. SARIF also escapes punctuation for its message syntax.
CycloneDX locations and occurrence references retain the original strings.
SARIF uses URI encoding for paths relative to the scan directory when possible.

In a paged `scan --format json` inventory, `location` and `line` refer to the
scanned file. When a reader maps a compiled call to source, the optional
`source_location` field holds the file name and any mapped line, for example
`Hash.cs:4`. JSON decoding restores the original characters in these fields
and in `caller`. A row marked `shortened` has at least one string shortened to
fit the 384-byte field limit.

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
stay the same. Line numbers and artifact hashes are ignored. Single artifacts of
the same kind match across renames. The comparison ignores versions in package
names and wheel metadata directories, script build hashes, and container layer
digests. A public key that a certificate or a private key has is compared with that.
If two single artifacts have different names, not only other versions, the answer says so.
A second call or a call in another file can be a new place of the same finding.

Text and Markdown begin with what can't be compared and a count of each kind of change,
and only count what stayed. JSON lists every place. A complete list of unread paths can prove a
finding is gone when it has neither the file nor a parent directory or archive.
If the scan cannot tell whether the file still exists, the answer says
`Gone, or its file is`. A path that the new scan lists as unread is reported as
`Not read this time`. When both scans read it in part, the answer says
`Can't tell: read in part both times`. A different scanner version, unclear
paths, or a limited list of unread paths or occurrences can leave changes
uncertain. Older bills can still identify matching calls. Their coverage of a
whole standalone file can prove that the file was read. A bill
from another tool only supports asset-name matches, with unmatched names listed
on each side. JSON puts these warnings in `warnings` and gives each reported
place a `state` in `changes`.

With a baseline, SARIF uses `baselineState` of `new`, `updated`, and `unchanged`
for new findings, new places of known findings, and stayed places. SARIF from
`diff` also uses `absent` for gone places. Uncertain comparisons have no
`baselineState`. Chrome P-256 plan summaries explain why they lack a baseline
state. They count distinct CA keys and certificates per file, while CycloneDX
records plan roles on certificate assets. CycloneDX uses
`oyzu-cbom:baseline-state` on each asset to link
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
there. The reader or the [rules you give it](rules.md) decide what to allow.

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

## Libraries that supply algorithms

When the scanner can identify a cryptography library, CycloneDX gives it a
`library` component. The artifact's `dependsOn` includes that library and the
library's `provides` points to the reported algorithms. The existing artifact
edges and occurrence evidence still tell whether the program uses an
algorithm or only carries it.

```json
{
  "components": [
    {
      "type": "library",
      "bom-ref": "library:1:1",
      "name": "crypto-js",
      "version": "4.2.0",
      "purl": "pkg:npm/crypto-js@4.2.0",
      "properties": [
        {"name": "oyzu-cbom:version-from", "value": "app.zip!/node_modules/crypto-js/package.json"}
      ]
    }
  ],
  "dependencies": [
    {"ref": "artifact:1:app.zip", "dependsOn": ["crypto:algorithm:sha-256", "library:1:1"]},
    {"ref": "library:1:1", "provides": ["crypto:algorithm:sha-256"]}
  ]
}
```

Package metadata is a claim made by the artifact. The
`oyzu-cbom:version-from` property names the manifest, executable, or other
file that supplies it. Separate installed versions can supply separate
findings. Package URLs identify a concrete version in a known package
ecosystem. An assembly version, an OpenSSL version text, and a dependency
requirement by themselves leave the package URL absent.

A known crypto dependency declared by the project or a workspace member can
also appear as a library. The `oyzu-cbom:declared-as` property preserves the
requirement, including ranges and tags. When the source reader completed its
read and saw no import of the library, the component can carry
`oyzu-cbom:usage` set to `declared-no-use-seen`. An import counts even when it
produces no algorithm finding. A declaration alone has a dependency edge
and supplies no algorithm.
When assembly metadata supplies the only .NET version, look for
`oyzu-cbom:assembly-version`.
Use an SBOM for the full package inventory.

## Chrome's P-256 plan

Chrome plans to stop trusting ECDSA P-256 CA keys on March 15, 2027, in chains that end
in the Chrome Root Store. Locally trusted private CAs are outside the plan.

CycloneDX puts `oyzu-cbom:chrome-p256-plan` on each relevant certificate component.
It also gives the date in `oyzu-cbom:chrome-p256-plan-date` and links to Google's post,
read December 27, 2026. A certificate can have more than one role.

| Value | What the scan found |
| --- | --- |
| `authority` | A CA certificate with a P-256 public key. |
| `issued-by-authority` | An issuer with a P-256 key matched by its name and key identifier in the scanned artifact. |
| `may-be-issued-by-authority` | There is no matching P-256 issuer key. The ECDSA signature is short enough for P-256. It could also be from secp256k1, brainpoolP256 or a smaller curve. |
| `server-key` | A possible TLS server certificate with a P-256 key. This corresponds to Google's separate server-key migration advice. |

SARIF uses the `chrome-p256-plan` rule at level `note`. Each file gets one note with
counts by role. Cross-signed copies of the same CA key count once in a file.
Extended key usage restricted to code signing, email, or another purpose is left out.

The scan cannot tell whether a chain ends in the Chrome Root Store, which certificate
a server sends, or whether a file is used. [Chrome's March 2027 plan](chrome-p256.md)
shows how to run the scan.

## Algorithm strength and identifiers

CycloneDX puts published strengths in `algorithmProperties` and a matching object
identifier in `cryptoProperties.oid`. SARIF puts the two strengths in the rule's
`properties`. Results normally have level `note`. A scan with `--rules` can
raise a result to `error` when that result breaks a rule.

`classicalSecurityLevel` is measured in bits. For hashes it means collision resistance.
For AES it describes key search against the underlying cipher. The field is absent
when the needed size or a published value is unavailable. For example, a DSA or
finite-field DH modulus alone does not specify the subgroup size used in NIST's table.
An explicitly configured FFDHE group identifies the full parameter set. Its level
uses the upper end of NIST's supported range. RSA uses NIST's estimates for the
identified modulus. [NIST SP 800-56A Rev. 3, Table 26](https://doi.org/10.6028/NIST.SP.800-56Ar3)
and [NIST SP 800-56B Rev. 2, Table 2](https://doi.org/10.6028/NIST.SP.800-56Br2).

DES has a 56-bit key. Triple DES has no classical level with either keying option.
Both options are below the first NIST quantum category.
[FIPS 46-3, §3 and p. 16](https://csrc.nist.gov/CSRC/media/Publications/fips/46/3/archive/1999-10-25/documents/fips46-3.pdf) and
[NIST SP 800-57 Part 1, Tables 2 and 3](https://doi.org/10.6028/NIST.SP.800-57pt1r5).

`nistQuantumSecurityLevel` is the published NIST category or reference level. RSA,
DSA, finite-field DH and elliptic-curve algorithms get `0` even if the size is
unknown. A published bound below the AES-128 key-search benchmark also gets `0`.
SHA-1, for example, has a quantum level of `0` and its classical level is absent
because NIST gives an upper bound for collisions. A post-quantum family name alone
leaves the category open when the standard assigns it by parameter set.
[NIST call for proposals, §4.A.5](https://csrc.nist.gov/CSRC/media/Projects/Post-Quantum-Cryptography/documents/call-for-proposals-final-dec-2016.pdf)
and [FIPS 202, Table 4](https://doi.org/10.6028/NIST.FIPS.202).

Some findings have no published value at the precision shown.

| Finding | Why a level is absent |
| --- | --- |
| 3DES | It encrypts blocks of 64 bits. The published strength holds only for a limited number of blocks under one key, which the finding lacks. The quantum level is `0`. [NIST SP 800-67 Rev. 2, §3.3](https://doi.org/10.6028/NIST.SP.800-67r2). |
| RC2 | The finding lacks the effective key length. An explicitly named 40-bit variant gives a quantum level of `0`. [RFC 2268, §2](https://www.rfc-editor.org/rfc/rfc2268.html#section-2) and [RFC 2246, Appendix C](https://www.rfc-editor.org/rfc/rfc2246.html#appendix-C). |
| RC4 | The generic finding gives no comparable strength in bits. An explicitly named 40-bit variant gives a quantum level of `0`. [RFC 7465, §1](https://www.rfc-editor.org/rfc/rfc7465.html#section-1) and [RFC 2246, Appendix C](https://www.rfc-editor.org/rfc/rfc2246.html#appendix-C). |
| SHAKE128 or SHAKE256 | Collision strength depends on the requested output length, which the finding lacks. [FIPS 202, Table 4](https://doi.org/10.6028/NIST.FIPS.202). |
| BLAKE2b or BLAKE2s without a digest size | The registered variants have different strengths. A finding of BLAKE2b-256, for example, has a classical level of 128 and its own OID. [RFC 7693, §4](https://www.rfc-editor.org/rfc/rfc7693.html#section-4). |
| ChaCha20 | The RFC gives a classical strength of 256 bits. It assigns no NIST quantum category. [RFC 8439, §4](https://www.rfc-editor.org/rfc/rfc8439.html#section-4). |

An OID is written when the finding selects the registered variant. AES-GCM without
a key size and AES-CFB with an unspecified feedback width have no OID.
A named EC domain parameter can have a curve OID. For an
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

The CycloneDX serial number includes the published levels and OIDs. A different
value changes the serial number used by BOM-Link.

## Facts at an occurrence

`algorithmProperties.cryptoFunctions` describes the asset as a whole.
`oyzu-cbom:occurrence-use` is a JSON string with an `occurrence` index into
the asset's zero-based `evidence.occurrences` array and a `uses` array.
The array describes the use at that place, such as `["signature"]` on the
digest that a signature uses. An empty array leaves the use open, even
if the asset has aggregate functions. A separate digest call is kept
separate when the same digest also appears in a signature.

For a TLS setting, `tls-groups-complete` records that the reader knows
the full list of allowed groups at that occurrence. `tls-classical-groups`
means the list is classical-only and `tls-other-groups` means it includes
other groups. The allowed groups also appear in the TLS asset's properties.

`oyzu-cbom:occurrence-ships` and `oyzu-cbom:occurrence-certificate-check` use
the same index and a `value` string. `oyzu-cbom:occurrence-versions` uses that
index and a `versions` object. A complete list uses `list`. Partial facts can
combine a `named` array of explicit allowances with `min` or `max` bounds.
An observed setting with an unread protocol adds `"open":true`, optionally
with named allowances. A partial result with explicit exclusions uses
`named` and `excluded` arrays. A saved `{"conflict":true}` leaves version answers open.
The aggregate `oyzu-cbom:version-allowed` properties summarize version names found across
places. SARIF includes an occurrence's version object in the result's
`tls_versions` property. A scan writes occurrence facts whether or not it
evaluates rules.

When a scan records configured groups, `oyzu-cbom:not-read-detail` carries
the coverage note, its count, and its original example as separate fields
in a JSON string. The display note stays in `oyzu-cbom:not-read`.

Compared with v0.2.0, occurrence facts also appear in a scan that runs without
rules. When the list reaches its display limit, the report gives preference to
signature evidence and distinct certificate-check settings and shipping answers.
This can change which places appear in `evidence.occurrences` and the CycloneDX
serial number. Enabling rules does not change the CycloneDX document for the same
scan.

`oyzu-cbom:retained-evidence` summarizes algorithm and protocol observations
that the scan retained beyond the display limit. Its value is a JSON string with
a common path `prefix` and a `places` object. Each key in `places` encodes a JSON
object with the remaining path and the known facts, such as use, versions or
certificate checking. The value counts observations that share those facts.
`check` evaluates these summaries alongside the displayed occurrences. If the
scanner could not retain every observation, the report records the resulting gap
in coverage.

## What TLS and SSH offer by default

The `oyzu-cbom:offers-by-default` property gives the upstream groups for one
library version at one location. Its value is a JSON object. The
`version-from` field names the file that supplied the version, and `source`
links to the maker's release documentation or source. When the table
distinguishes them, `provider` or `role` identifies which list applies.
The TLS record says whether that offer includes `X25519MLKEM768`.

For an unchecked patch, `checked-release` identifies the older release of
the same line that supplies the list. `program-choices` names Go functions
that may set their own groups for some connections. `possible-program-choices`
names functions where the reader saw only part of the assignment.
`program-choices-omitted` counts additional functions outside the display limit.
Wide Go struct copies can carry a group list into a `tls.Config` without
a recognizable slice write.
OpenSSH settings such as `KexAlgorithms` in `/etc/ssh/ssh_config` can change its offer.

The `oyzu-cbom:key-exchange-default` property covers other cases, including
unknown releases, feature-dependent orders and libraries supplied by the
machine. These properties describe a library's offer. The peer and any
distribution or runtime policy determine what gets used.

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

Finding nothing in a file that wasn't read must never look like finding nothing. Unread
parts appear first in the text report, and on standard error when writing a document.
The exceptions we know of are in [COVERAGE.md](../COVERAGE.md). In CycloneDX the artifact
is then in a `compositions` entry with the aggregate `incomplete` or `unknown`, and each
part that wasn't read is a property `oyzu-cbom:not-read`.

What was looked for at all is one property `oyzu-cbom:covers` for each kind, such as `java`
or `certificates`.

A scan without rules ends with 0 even if it could read nothing. In a script, look at
`compositions` to know whether everything was read. With [rules](rules.md), `scan` and
`check` return 3 for a broken rule or 4 when strict mode finds an unknown or unread part.
Input and output errors return 1, and command-line errors return 2.

## Joining inventories

```sh
oyzu-cbom merge application.cdx.json server.cdx.json agent.cdx.json --output release.cdx.json
```

Merge reads local CycloneDX JSON bills and writes one 1.7 document. It needs no network.
It accepts 1.5, 1.6 and 1.7 input. Use documents approved for sharing. Merge keeps supplied
SBOM fields such as licenses, descriptions and properties. It does not redact their contents.

Each file has its own reference namespace. Exact package URLs and matching digest
algorithms and values identify packages. A shared name or local reference does not.
Algorithms must have the same name and crypto properties, including the primitive.
Library dependency and provision links follow the joined components. Their evidence,
occurrences and incomplete compositions stay in the result. Signed bills and
conflicting component types, package URLs or shared digest values give an error.

An SBOM with a primary component takes precedence for descriptive fields. A digest
of the input document breaks ties so file order has no effect. Additional primary
components appear in the component list. A repeated identical 1.7 document
contributes once. A merge creates a new serial number for the combined bill.

The limits are 64 files, 32 MiB per file, 64 MiB in all and 64 JSON nesting levels.
Items and repeated work are bounded separately. Older versions' fields are carried
through where compatible. The reader does not translate every legacy extension.
