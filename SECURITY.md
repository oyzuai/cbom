# Security

## Report a vulnerability

Please [report it privately](https://github.com/oyzuai/cbom/security/advisories/new) through
GitHub, and not in a public issue. Only you and the maintainers can see the report.

Send us the file or server reply that causes it, or how to make one, and the version or commit you used. If
an AI helped you find it, reproduce it first and [tell us](AI_POLICY.md).

We'll confirm that we have your report, keep you up to date in it, and name you in the
advisory if you like. Please give us time to release a fix before you publish anything.

## What counts

People run oyzu-cbom on files and use `server` with TLS peers they may not trust.
These are vulnerabilities:

- a file that makes it write or run something
- a file that makes it crash, hang, or use far more memory than its limits
- a file that puts something harmful into the output, for a terminal or for a program that
  reads it
- a server reply that breaks an address or work limit, crashes the command, or puts
  something harmful into its output
- a file scan or comparison that makes a network request
- a way to change what we release, or what the GitHub action downloads

Cryptography that it doesn't find is usually a bug and can go into a
[public issue](https://github.com/oyzuai/cbom/issues/new/choose). Report it privately if
someone could use it to hide something on purpose, for example with a damaged file that is
passed over without a "not read" line.

## Which versions get fixes

The newest release. Until the first one is out, that is the `main` branch.
