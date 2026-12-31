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
| `protocol_version` | The occurrence explicitly allows this SSL, TLS or DTLS version, for example `TLS 1.0`. |
| `use` | The occurrence has this use: `signature`, `key-exchange`, `hash`, `cipher` or `password`. |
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

## Keep the rules under the CI owner's control

A pull request can change the rules file that judges it. Use a trusted copy from
the base branch in CI and keep that copy outside what the scanner reads. For example,
with the trusted `origin/main` ref already fetched:

```sh
git show origin/main:ci/rules.jsonl > "$RUNNER_TEMP/cbom-rules.jsonl"
oyzu-cbom check cbom.cdx.json --rules "$RUNNER_TEMP/cbom-rules.jsonl"
```

The GitHub action takes the same path as its `rules` input. It publishes the two
reports before returning the gate's exit code. If evaluation fails, SARIF keeps
the scan findings and records a failed invocation. The CLI takes rules only from
an explicit `--rules` argument.
