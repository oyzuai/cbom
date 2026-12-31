<!-- 0.3.0 -->
You can now compare two builds, check the result against your own rules and
share a report that opens offline in a browser.

### What changed between builds?

Scan both builds with the same version of oyzu-cbom. Keep the first bill
as a baseline and compare each new build against it.

```sh
oyzu-cbom scan --output old.cdx.json app-1.2.jar
oyzu-cbom scan --baseline old.cdx.json --format text app-1.3.jar
```

Already have both bills? Use `oyzu-cbom diff old.cdx.json new.cdx.json`.
The [comparison](https://github.com/oyzuai/cbom/blob/v0.3.0/docs/output.md#comparing-scans)
distinguishes new findings from new uses of a known algorithm. If part of the
new build couldn't be read, check the warnings before assuming a call is gone.

### Decide what fails a build

```sh
oyzu-cbom scan --format reports --output reports --rules broken-today ./server
```

Give this command a new folder name. It writes CycloneDX and SARIF there
even when a rule fails (exit 3). A plain scan still only reports findings.
You can also run `check` on a saved bill. Choose
[the built-in rules or your own](https://github.com/oyzuai/cbom/blob/v0.3.0/docs/rules.md).
For the `nist-ir-8547` transition rules, use `--as-of YYYY-MM-DD` or
`--as-of today` (UTC) to override the fixed evaluation date.

### More ways to use a bill

- Open a [filterable HTML report](https://github.com/oyzuai/cbom/blob/v0.3.0/docs/output.md#sharing-a-report-offline),
  export CSV or Markdown, or read a small page at a time with `scan --format json`.
- Write CycloneDX 1.6 with `--spec-version 1.6`. The default remains 1.7.
  Use `validate` to check either version against its bundled JSON schema,
  or `merge` to combine software and cryptography bills offline.
- Compare a checkout in pre-commit or retain both reports in
  [GitLab CI](https://github.com/oyzuai/cbom/blob/v0.3.0/docs/integrations.md).
  The GitHub action also accepts `rules` and `as-of`.

### What else it reads

- Scala, Groovy and Clojure source and JVM classes, Dart and Swift source,
  Visual Basic and ASP.NET pages, and selected calls in Zig, Julia and Solidity.
  A matching Portable PDB can add a source line to a .NET finding.
- .NET Native AOT and GraalVM programs, Linux kernel modules, more C and C++
  TLS clients and Rust TLS settings.
- DNSSEC, Wi-Fi and VPN settings, named cloud TLS policies, OpenPGP public keys,
  and Authenticode signers and timestamps. Signature metadata doesn't establish trust.
- Password hashing parameters from more frameworks, and more library versions
  from lock files. Where available, upstream defaults are listed separately
  from choices observed in the program.

### Fewer false positives

When scanning CycloneDX or SPDX inventories, oyzu-cbom now recognizes
[artifact checksums](https://github.com/oyzuai/cbom/blob/v0.3.0/docs/settings.md)
so their hash names don't count as application settings.

In native programs that contain SHA-512, a distant BLAKE2b label no longer
turns shared constants into a BLAKE2b finding.

### Upgrading from 0.2.0

Redirected scans still write CycloneDX 1.7. New evidence can change the
serial number and the places a bill lists. Paths now distinguish a literal
directory ending in `!` from an archive boundary. If you keep a baseline,
[rescan the old build](https://github.com/oyzuai/cbom/blob/v0.3.0/docs/output.md#upgrading-from-020)
before attributing differences to a code change.
