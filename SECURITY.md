# Reporting a hole

oyzu-cbom reads files that nobody vouches for, so these matter most:

- a file that makes it crash, hang, or take far more memory than its limits
- a file that makes it write or run something
- a file with cryptography in it that is said to be read completely, with nothing found

Please [report the first two privately](https://github.com/oyzuai/cbom/security/advisories/new),
with the file or how to make it. The third is a bug like any other: open an
[issue](https://github.com/oyzuai/cbom/issues/new), unless you know of someone who hides
something that way. What is known already is in [COVERAGE.md](COVERAGE.md).

Fixes go into the newest release.
