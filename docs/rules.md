# Rules that can fail a build

Pass `--rules` to check a saved CycloneDX JSON CBOM or to scan and check in one command.

```sh
oyzu-cbom check cbom.cdx.json --rules broken-today
oyzu-cbom scan dist/server --rules broken-today --output cbom.cdx.json
oyzu-cbom scan dist/server --rules rules.jsonl --format sarif --output cbom.sarif
oyzu-cbom check cbom.cdx.json --rules nist-ir-8547 --as-of 2036-01-01
oyzu-cbom check --show nist-ir-8547 > nist-rules.jsonl
```

![A scan writes the CBOM. The gate compares observations with explicitly named rules and reports broken, kept, scheduled and unknown alongside unread parts.](rules.svg)

With a named set, the report lists broken rules and places where it couldn't tell. It
always states how many parts were unread. `check` writes the report to standard output.
`scan` writes it to standard error and writes its usual output separately. Use
`--format json` on either command for the rules report on standard output, or at
`--output` on `scan`. JSON includes each rule's counts and up to five example places
each for broken, scheduled and unknown answers, an unread count and examples, and
the exit status.
When a visible finding breaks a rule, a SARIF scan gives that finding level `error`.
Its top-level `properties["oyzu-cbom:rules"]` includes the rules report.
The CBOM bytes are independent of the rules and evaluation date. `check --show NAME`
prints the built-in file as-is. Pass the copied file to `--rules` to get the same
report or to edit the policy.

| Exit | Meaning |
| --- | --- |
| 0 | No rule was broken in what was read. Without strict mode, unread and unknown parts are still reported. |
| 1 | An input could not be read, a rules file or CBOM was invalid, the work limit was reached, or an output could not be written. |
| 2 | The command line was invalid. |
| 3 | At least one rule was broken. This takes precedence over exit 4. |
| 4 | Strict mode found an unknown answer for a rule in force or an unread part. |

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
| `at_least_level` | The recorded classical security level reaches the lower bound of the transition table. A lower or missing level leaves that transition unknown. |
| `mode`, `curve` | The recorded mode or curve has this name, for example `cbc` or `P-256`. |
| `protocol_version` | The occurrence explicitly allows this SSL, TLS or DTLS version, for example `TLS 1.0`. |
| `tls_classical_groups` | Set to `true` to match an explicit TLS group list in which every choice is identified as classical and in scope. |
| `use` | The occurrence has this use: `signature`, `key-exchange`, `hash`, `cipher` or `password`. Use `sign` or `encrypt` when the direction matters. |
| `evidence` | The evidence is `own-call`, `dependency-call`, `source`, `config`, `linked`, `certificate` or `library-name`. |
| `ships` | The source join reports `yes`, `dependency` or `not-found`. |
| `declared_non_security` | `true` selects calls where the author explicitly passed `usedforsecurity=False`. `false` selects places without that declaration, including older reports. |
| `certificate_check` | TLS checking is `on`, `off` or `hostname-off`. The `off` rule also catches disabled hostname checks. |
| `path` | The location starts with this literal path, on a path or archive boundary. Include the artifact name, such as `server.jar!/org/example`. |

To flag MD5 calls in your code unless the author made this declaration, use

```jsonl
{"id":"review-md5","because":"Review MD5 calls without a declaration.","algorithm":"MD5","evidence":"own-call","declared_non_security":false}
```

The declaration is the author's statement. It cannot establish how a digest
is ultimately used. Built-in rules ignore it. The CycloneDX property
`oyzu-cbom:occurrence-usedforsecurity` carries the zero-based occurrence
index and `value: false`. SARIF records `usedforsecurity: false` on that result.
A changed declaration appears as one gone and one new place in `diff`.

For other fields, an absent field used by a rule gives an unknown answer if the other conditions still
could match. Older or third-party CBOMs may have fewer fields. A digest alone does
not show whether it supplies a signature. For `use: password`, a known password
scheme or explicit password use is evidence. Iteration counts alone leave the
use open. Built-in rules count a relevant
`library-name` finding as unknown because presence alone gives no use evidence.
Custom rules can select those findings explicitly. Both commands evaluate the same
CycloneDX view. Older CBOMs and kept layers can lack occurrence facts. An
asset-wide function or certificate setting cannot identify the place that uses it
when several places share the asset. An algorithm name outside the catalog leaves
algorithm rules open unless the spelling has an unambiguous mapping. A bare
password-encryption scheme may also leave its constituent algorithms open.

A TLS version rule judges each setting the scanner finds. The answer describes
the setting before the library, runtime policy, and listener selection determine
what a server can negotiate. Each version at that setting has one of three answers.

- **Allowed** when the setting names it in a list, forces it, or includes it
  in a range. A readable minimum and maximum allow every version between them.
  A single bound allows its endpoint. Both `MinProtocol = TLSv1` and `MaxProtocol = TLSv1` break a rule
  against TLS 1.0.
- **Excluded** when it is outside a complete list, removed from a list, below
  a minimum, or above a maximum. Only an exclusion gives a kept result.
- **Open** when the setting establishes neither answer. A single bound leaves
  its unbounded side open. Unreadable or contradictory bounds leave versions open
  except where the setting explicitly allows them.

Bounds can be paired when the reader can establish that they belong to the
same object on the same path, or to the same configuration section. If
different settings share a report location, explicit allowances survive and
the other versions stay open. Defaults and aggregate version summaries from
older scans also leave unspecified versions open. If the report limits how many
locations it prints, it keeps an example of each allowed version and reports
omitted locations and absent coverage alongside the gate.

Python's version-specific `ssl` protocol arguments and OpenSSL's version-specific
TLS methods select a single version. A complete array passed to Java's
`setEnabledProtocols` or `SSLParameters.setProtocols` gives the whole list.
In Apache, `SSLProtocol` and `SSLProxyProtocol` start with an empty list. A bare
name replaces it. A `+` adds a version and a `-` removes one. Positive `all` adds
the library's set, so versions it might contain stay open. Apache settings
can replace earlier settings for the same configuration. nginx accumulates
protocol lists of the same kind within a block.
A .NET setter or `SslStream` authentication overload with a known protocol mask
gives the whole list. A zero mask leaves the choice to the operating system.
[Python ssl](https://docs.python.org/3.11/library/ssl.html#ssl.PROTOCOL_TLSv1),
[CPython context wrappers](https://github.com/python/cpython/blob/v3.11.11/Lib/ssl.py#L728-L780),
[OpenSSL methods](https://docs.openssl.org/3.5/man3/SSL_CTX_new/),
[Version-specific SSL and DTLS methods](https://docs.openssl.org/1.0.2/man3/SSL_CTX_new/),
[Java SSLSocket](https://docs.oracle.com/en/java/javase/25/docs/api/java.base/javax/net/ssl/SSLSocket.html#setEnabledProtocols(java.lang.String%5B%5D)),
[Java SSLParameters](https://docs.oracle.com/en/java/javase/25/docs/api/java.base/javax/net/ssl/SSLParameters.html#setProtocols(java.lang.String%5B%5D)),
[Apache directive](https://httpd.apache.org/docs/2.4/mod/mod_ssl.html#sslprotocol),
[Apache parser](https://github.com/apache/httpd/blob/2.4.66/modules/ssl/ssl_engine_config.c#L1346-L1418),
[nginx TLS directives](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_protocols),
[HAProxy option parser](https://github.com/haproxy/haproxy/blob/v3.0.0/src/cfgparse-ssl.c#L920-L975),
[.NET protocol flags](https://learn.microsoft.com/en-us/dotnet/api/system.security.authentication.sslprotocols),
[`SslStream` protocol overloads](https://learn.microsoft.com/en-us/dotnet/api/system.net.security.sslstream).

Certificate evidence identifies the digest, while a signing or encryption
rule needs the operation attributable to one place.

The signature rows inventory self-signed roots too. This records what the
certificate says about its signature even when a client uses that certificate as a
trust anchor. To limit a build rule to application files, make your own copy of the
rule and set `path` to the application subtree, such as `server.jar!/org/example`.

Unknown rule fields or values, contradictory conditions, duplicate IDs and files
without rules are errors with a line number. A rules file is limited to 256 KiB,
128 rules and 4096 bytes per nonblank line. Both `check` and `scan --rules` accept
up to 256 MiB, 64 JSON levels and two million structural tokens in a CBOM. Above
any of those limits the command returns an input error (exit 1). A scan without
rules can export a CBOM larger than the rules evaluator accepts. The scan walk
allows a million files per artifact, paths up to 4096 bytes and multiple artifacts
per command.

Evaluation allows 128 times the sum of the byte limit and 256 work units per
structural token. The reader checks size, structure and depth before allocating
the JSON tree. Budget roughly 2 GiB of process memory for a limit-sized saved
CBOM on a 64-bit host, including the input buffer, decoded strings, JSON nodes and
occurrence indexes. A live scan also holds its scan inventories.

## Choose an evaluation date

Use `--as-of YYYY-MM-DD` or `--as-of today` with `--rules`. The latter
reads the UTC date once. Every report gives the evaluation date and its
source. JSON and SARIF spell these fields `as_of` and `as_of_source`.

`disallowed_from` is the first day the rule can fail a build. An earlier
match counts as scheduled, with up to five example places. Scheduled
matches never change the exit code, including with `--strict`. An unknown
answer stays unknown. Strict mode can fail on unknown answers from rules
in force and on unread parts. A 3DES encryption rule can use
`two_key_disallowed_from` for an earlier two-key cutoff.

`deprecated_from` can record an advisory date before `disallowed_from`.
Deprecation changes the report. Only disallowance changes the gate. JSON includes the dates and the
`deprecated` and `active` flags for the corresponding milestones.

With no `--as-of`, the set uses the `baseline` in its options line, or the
tool's fixed December 28, 2026 date if the file omits it. Undated rows always
apply. Without `--as-of`, the built-in `nist-ir-8547` rows for 2036 never
fail a build.

```jsonl
{"baseline":"2026-12-28","unsure":"allow","library_evidence":"unknown"}
{"id":"new-policy","because":"Our build retires RC4 in 2027.","algorithm":"RC4","disallowed_from":"2027-01-01"}
```

Put optional settings together on one line. `library_evidence: "unknown"` uses
the same treatment of library presence as the built-in sets. Without that
setting a custom rule can select library presence. `report_tls_groups: true`
lists the first 64 distinct recorded TLS group names retained by the gate and
marks when more were omitted.

## The broken-today set

These are build rules for the listed observations. Where a standard addresses a
narrower use, the rule can still flag the algorithm throughout the inventory.

| Rule | What breaks it | What the rule can't see | Reference |
| --- | --- | --- | --- |
| `md5-signature` | MD5 in a signature | A digest with no recorded destination could still feed a signature elsewhere. | [RFC 6151 section 2](https://www.rfc-editor.org/rfc/rfc6151.html#section-2) |
| `sha1-signature` | SHA-1 in a signature, including legacy verification | A digest with no recorded destination could still feed a signature elsewhere. | [NIST SP 800-131A Rev. 2 section 9](https://doi.org/10.6028/NIST.SP.800-131Ar2) |
| `rc4` | RC4 | Library presence alone does not show which code uses it. | [RFC 7465 section 2](https://www.rfc-editor.org/rfc/rfc7465.html#section-2) |
| `des` | DES | Library presence alone does not show which code uses it. | [FIPS 46-3, withdrawn in 2005](https://csrc.nist.gov/pubs/fips/46-3/final) |
| `3des` | 3DES, including legacy decryption | Library presence alone does not show which code uses it. | [NIST SP 800-131A Rev. 2 section 2](https://doi.org/10.6028/NIST.SP.800-131Ar2) |
| `short-rsa` | RSA modulus under 2048 bits | An RSA call without a known modulus size leaves the answer open. | [NIST SP 800-131A Rev. 2 sections 3 and 6](https://doi.org/10.6028/NIST.SP.800-131Ar2) |
| `short-dh` | Finite-field DH modulus under 2048 bits | A DH call without a known modulus size or named group leaves the answer open. | [RFC 9325 section 4.5](https://www.rfc-editor.org/rfc/rfc9325.html#section-4.5) |
| `ssl2` | SSL 2.0 | An unspecified TLS version leaves support for SSL 2.0 open. | [RFC 6176 section 3](https://www.rfc-editor.org/rfc/rfc6176.html#section-3) |
| `ssl3` | SSL 3.0 | An unspecified TLS version leaves support for SSL 3.0 open. | [RFC 7568 section 3](https://www.rfc-editor.org/rfc/rfc7568.html#section-3) |
| `tls10` | TLS 1.0 | An unspecified TLS version leaves support for TLS 1.0 open. | [RFC 8996 section 4](https://www.rfc-editor.org/rfc/rfc8996.html#section-4) |
| `tls11` | TLS 1.1 | An unspecified TLS version leaves support for TLS 1.1 open. | [RFC 8996 section 5](https://www.rfc-editor.org/rfc/rfc8996.html#section-5) |
| `certificate-check` | TLS certificate or hostname verification disabled | A TLS call without a recorded check setting leaves verification open. | [RFC 9525 sections 1.2 and 6](https://www.rfc-editor.org/rfc/rfc9525.html#section-6) |

## The nist-ir-8547 set

The baseline is December 28, 2026. The set covers the general transition in
[NIST IR 8547, final October 2026](https://doi.org/10.6028/NIST.IR.8547), and
the cipher and hash uses listed in
[SP 800-131A Revision 2, March 2019](https://doi.org/10.6028/NIST.SP.800-131Ar2).
[Revision 3 is an initial public draft](https://csrc.nist.gov/pubs/sp/800/131/a/r3/ipd)
and supplies no gate rows.

The set reads “after 2030” and “after 2035” as January 1, 2031 and
January 1, 2036. RSA, EC, ECDSA, ECDH and finite-field observations below
112 bits are outside Tables 2 and 4 and count as unknown for the transition.
SP 800-131A Rev. 2 Tables 2, 4 and 5 cover separate requirements according
to use. For example, Table 2 treats signature generation and legacy
verification differently. A key inventory alone cannot resolve those cases.
The set also leaves DSA and the present approval status of curves such as
X25519 or secp256k1 outside its claims.

| Rule | Observed use and dates | What the rule can't see | Reference |
| --- | --- | --- | --- |
| `rsa-transition` | RSA at 112 or more bits of classical strength. Deprecation from 2031, disallowance from 2036. | A finding without a modulus strength leaves the answer open. | [IR 8547, October 2026, Tables 2 and 4](https://doi.org/10.6028/NIST.IR.8547) |
| `ec-transition` | Generic EC keys at 112 or more bits, whether used for signing or agreement. Deprecation from 2031, disallowance from 2036. | The key alone cannot give its role. ECDSA and ECDH findings have their own rows. | [IR 8547, October 2026, Tables 2 and 4](https://doi.org/10.6028/NIST.IR.8547) |
| `ecdsa-transition` | ECDSA at 112 or more bits. Deprecation from 2031, disallowance from 2036. This includes ECDSA with P-256. | An unspecified curve can leave its strength unknown. | [IR 8547, October 2026, Table 2](https://doi.org/10.6028/NIST.IR.8547) |
| `eddsa-transition` | EdDSA at 128 or more bits. Deprecation from 2031, disallowance from 2036. | A generic EdDSA finding can lack a parameter set and strength. | [IR 8547, October 2026, Table 2](https://doi.org/10.6028/NIST.IR.8547) |
| `ffdh-transition` | Standalone finite-field key agreement at 112 or more bits. Deprecation from 2031, disallowance from 2036. | The CBOM may lack the group or strength. The scanner has no separate finite-field MQV identifier. | [IR 8547, October 2026, Table 4](https://doi.org/10.6028/NIST.IR.8547) |
| `ecdh-transition` | Standalone elliptic-curve key agreement at 112 or more bits. Deprecation from 2031, disallowance from 2036. | The CBOM cannot show the group negotiated or the security properties of a hybrid combiner. The scanner has no separate elliptic-curve MQV identifier. | [IR 8547, October 2026, Table 4 and section 3.2.1](https://doi.org/10.6028/NIST.IR.8547) |
| `tls-key-exchange-transition` | A complete explicit TLS group list with only recognized classical groups in scope. Deprecation from 2031, disallowance from 2036. | A mixed list or an unresolved member leaves the answer open, as do defaults and lists supplied at runtime. | [IR 8547, October 2026, Table 4 and section 4.2](https://doi.org/10.6028/NIST.IR.8547) |
| `tdea-encryption` | Two-key TDEA encryption from January 1, 2016, and three-key TDEA encryption from January 1, 2024. | Many findings lack the direction or keying variant. The inventory also cannot identify exceptions in other NIST guidance. | [SP 800-131A Rev. 1, November 2015, Table 1](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-131Ar1.pdf) and [Rev. 2, March 2019, Table 1](https://doi.org/10.6028/NIST.SP.800-131Ar2) |
| `sha1-generation` | SHA-1 signature generation. | A digest, a stored signature, or an asset-wide operation over several places leaves generation open. The inventory cannot identify protocol-specific exceptions. | [SP 800-131A Rev. 2, March 2019, Table 8](https://doi.org/10.6028/NIST.SP.800-131Ar2) |

A named hybrid such as `X25519MLKEM768` combines X25519 and ML-KEM-768.
The gate evaluates TLS offers per setting. A classical-only list breaks
the TLS transition rule from its disallowance date. A list with only
recognized hybrids or ML-KEM keeps it. Mixed offers leave the choice
unknown, even if the CBOM lists each group as a separate finding. When
those findings cannot be joined to the setting by occurrence, the
answer explains that the association is unknown. An independent
program call still gets its own answer.
A recorded complete list applies only at its own setting. When
completeness is unknown, the gate needs coverage for the setting and
considers notes that could refer to it. A list read only in part leaves the answer unknown.
A single located note applies at its own place. A note with several
occurrences may have a wider scope than its example.
An ECDH or FFDH rule with `at_least_level` evaluates standalone
exchanges. A TLS list rule in force can answer for the same setting.
Other family filters match the recorded algorithm family.

A kept result for a hybrid-only or ML-KEM-only offer and a mixed-offer
explanation require a CBOM with the explicit offered groups and their
setting locations. An occurrence that records only a complete classical
list can still break the TLS transition rule. An occurrence that lacks
both kinds of evidence leaves the list unknown.

The three recognized TLS hybrids have equivalent compact and expanded
spellings, for example `X25519MLKEM768` and `X25519 + ML-KEM-768`.
In an SSH list, a standalone
`curve25519-sha256` entry is evaluated separately from the classical
component of a hybrid on the same line.
An SSH finding without an identified key-exchange list leaves the
key-agreement rules open. A complete global `KexAlgorithms` list also
answers for the other settings in that file. A list inside a `Host` or
`Match` block cannot answer for other blocks. A complete
`ssh -o KexAlgorithms=…` list answers for that call, including its cipher
and MAC options. A list that changes the defaults or contains an
unresolved name leaves the key-exchange choice open.

For standalone exchange rules, SSH uses the first applicable list.
Includes or conditional settings can leave precedence open.
The reader tracks the destination and any SSH jump connection separately.

A generic HPKE finding leaves the ECDH choice open. A recorded
post-quantum or hybrid choice is outside the standalone ECDH rule.
Public-key transition rows leave key derivation, message authentication
and hashes outside their scope. Digest rules still evaluate each hash
and its recorded use.

For a numbered DH modulus, the transition threshold uses the FFC column of
[SP 800-57 Part 1 Rev. 5, May 2020, Table 2](https://doi.org/10.6028/NIST.SP.800-57pt1r5).
A size between its published rows takes the lower estimate. An unspecified
subgroup can lower the actual strength, so a bare modulus still has no
classical strength in the CBOM itself. A `min_level` rule uses the recorded
strength. Named `ffdhe` groups use
[SP 800-56A Rev. 3, April 2018, Appendix D, Table 26](https://doi.org/10.6028/NIST.SP.800-56Ar3).

IR 8547 section 4 describes earlier deadlines under EO 14412 and OMB M-26-15.
High-value assets and high-impact federal systems need to transition key
establishment by December 31, 2030 and signatures by December 31, 2031.
Federal TLS 1.3 support is due by January 2, 2030. The CBOM cannot identify
those system categories. Use `check --show nist-ir-8547` to copy the set
and edit the dates for a specific deployment.

IR 8547 section 4.1.3 also discusses 112-bit symmetric standards going away
in 2030. The set has no general row for that statement. IR 8547 Table 8,
note 4 discusses the SHA-1 retirement in FIPS-validated modules after 2030.
The CBOM does not identify when a finding falls under that module policy.

## Keep the rules under the CI owner's control

A pull request can change the rules file that judges it. Use a trusted copy from
the base branch in CI and keep that copy outside what the scanner reads. For example,
with the trusted `origin/main` ref already fetched:

```sh
git show origin/main:ci/rules.jsonl > "$RUNNER_TEMP/cbom-rules.jsonl"
oyzu-cbom check cbom.cdx.json --rules "$RUNNER_TEMP/cbom-rules.jsonl"
```

The GitHub action takes the same path or a built-in set as its `rules` input.
Set the input `as-of` to a date or `today`. Without it, the built-in
2036 rows never fail a build. The action publishes both reports before
returning the gate's exit code. If evaluation fails, SARIF keeps the scan
findings and records a failed invocation. The CLI takes rules only from an
explicit `--rules` argument.
