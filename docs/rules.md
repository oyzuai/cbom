# Rules that can fail a build

Pass `--rules` to check a saved CycloneDX JSON CBOM or to scan and check in one command.

```sh
oyzu-cbom check cbom.cdx.json --rules broken-today
oyzu-cbom scan dist/server --rules broken-today --output cbom.cdx.json
oyzu-cbom scan dist/server --rules rules.jsonl --format sarif --output cbom.sarif
```

![A scan writes the CBOM. The gate compares observations with explicitly named rules and reports broken, kept or unknown alongside unread parts.](rules.svg)

With a named set, the report lists broken rules and places where it couldn't tell. It
always states how many parts were unread. `check` writes the report to standard output.
`scan` writes it to standard error and writes its usual output separately. Use
`--format json` on either command for the rules report on standard output, or at
`--output` on `scan`. JSON includes each rule's counts and up to five example places
each for broken and unknown answers, an unread count and examples, and the exit status.
When a visible finding breaks a rule, a SARIF scan gives that finding level `error`.
The CBOM bytes are independent of the rules.

| Exit | Meaning |
| --- | --- |
| 0 | No rule was broken in what was read. Without strict mode, unread and unknown parts are still reported. |
| 1 | An input could not be read, a rules file or CBOM was invalid, the work limit was reached, or an output could not be written. |
| 2 | The command line was invalid. |
| 3 | At least one rule was broken. This takes precedence over exit 4. |
| 4 | Strict mode found an unknown answer or an unread part. |

## Write a rule

Use one JSON object per nonblank line. The example fails on an MD5 call in the
project's own code. Omit the first line to report unknown answers without failing.

```jsonl
{"unsure":"fail"}
{"id":"own-md5","because":"Our build excludes MD5 calls in its own code.","algorithm":"MD5","evidence":"own-call"}
```

`id` is unique and `because` explains the decision. Use at least one of the following
conditions. All conditions on a line must match for that rule to break.

| Field | Condition that breaks the rule |
| --- | --- |
| `algorithm` | The scanner's canonical algorithm name. A base name includes its sized and mode variants. `RSA` includes RSA signing and encryption variants. |
| `family` | The named CycloneDX family, for example `AES` or `FFDH`. |
| `min_bits` | The numeric size is lower than this many bits. Named `ffdhe` groups carry their modulus size. |
| `min_level` | The recorded classical security level is lower than this many bits. |
| `mode`, `curve` | The recorded mode or curve has this name, for example `cbc` or `P-256`. |
| `protocol_version` | TLS names or allows this SSL, TLS or DTLS version, for example `TLS 1.0`. |
| `use` | The recorded use is `signature`, `key-exchange`, `hash`, `cipher` or `password`. |
| `evidence` | The evidence is `own-call`, `dependency-call`, `source`, `config`, `linked`, `certificate` or `library-name`. |
| `ships` | The source join reports `yes`, `dependency` or `not-found`. |
| `certificate_check` | TLS checking is `on`, `off` or `hostname-off`. The `off` rule also catches disabled hostname checks. |
| `path` | The location starts with this literal path, on a path or archive boundary. Include the artifact name, such as `server.jar!/org/example`. |

An absent field used by a rule gives an unknown answer if the other conditions still
could match. Older or third-party CBOMs may have fewer fields. A digest alone does
not show whether it supplies a signature. Built-in rules count a relevant
`library-name` finding as unknown because presence alone gives no use evidence.
Custom rules can select those findings explicitly. A saved CBOM may combine several
locations under one asset. A combined observation gives an unknown answer when a
rule needs a connection between a location and a field the CBOM reports only for the
asset. A saved CBOM with no coverage information has an unread part.

Unknown rule fields or values, contradictory conditions, duplicate IDs and files
without rules are errors with a line number. A rules file is limited to 256 KiB,
128 rules and 4096 bytes per nonblank line. A saved CBOM is limited to 16 MiB,
64 JSON levels and bounded evaluation work.

## The broken-today set

These are build rules for the listed observations. Where a standard addresses a
narrower use, the rule can still flag the algorithm throughout the inventory.

| Rule | What breaks it | Reference |
| --- | --- | --- |
| `md5-signature` | MD5 in a signature | [RFC 6151 `2](https://www.rfc-editor.org/rfc/rfc6151.html#section-2) |
| `sha1-signature` | SHA-1 in a signature, including legacy verification | [NIST SP 800-131A Rev. 2 `9](https://doi.org/10.6028/NIST.SP.800-131Ar2) |
| `rc4` | RC4 | [RFC 7465 `2](https://www.rfc-editor.org/rfc/rfc7465.html#section-2) |
| `des` | DES | [FIPS 46-3, withdrawn in 2005](https://csrc.nist.gov/pubs/fips/46-3/final) |
| `3des` | 3DES, including legacy decryption | [NIST SP 800-131A Rev. 2 `2](https://doi.org/10.6028/NIST.SP.800-131Ar2) |
| `short-rsa` | RSA modulus under 2048 bits | [NIST SP 800-131A Rev. 2 ``3, 6](https://doi.org/10.6028/NIST.SP.800-131Ar2) |
| `short-dh` | Finite-field DH modulus under 2048 bits | [RFC 9325 `4.5](https://www.rfc-editor.org/rfc/rfc9325.html#section-4.5) |
| `ssl2` | SSL 2.0 | [RFC 6176 `3](https://www.rfc-editor.org/rfc/rfc6176.html#section-3) |
| `ssl3` | SSL 3.0 | [RFC 7568 `3](https://www.rfc-editor.org/rfc/rfc7568.html#section-3) |
| `tls10` | TLS 1.0 | [RFC 8996 `4](https://www.rfc-editor.org/rfc/rfc8996.html#section-4) |
| `tls11` | TLS 1.1 | [RFC 8996 `5](https://www.rfc-editor.org/rfc/rfc8996.html#section-5) |
| `certificate-check` | TLS certificate or hostname verification disabled | [RFC 9525 ``1.2, 6](https://www.rfc-editor.org/rfc/rfc9525.html#section-6) |

## Keep the rules under the CI owner's control

A pull request can change the rules file that judges it. Use a trusted copy from
the base branch in CI and keep that copy outside what the scanner reads. For example,
with the trusted `origin/main` ref already fetched:

```sh
git show origin/main:ci/rules.jsonl > "$RUNNER_TEMP/cbom-rules.jsonl"
oyzu-cbom check cbom.cdx.json --rules "$RUNNER_TEMP/cbom-rules.jsonl"
```

The GitHub action takes the same path as its `rules` input. It publishes the two
reports before returning the gate's exit code. The CLI takes rules only from an
explicit `--rules` argument.
