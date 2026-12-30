# What comes next

These are selected open tasks as of 30 December 2026, in the order of
[the backlog](https://github.com/oyzuai/cbom/issues/255). Some issues have
merged changes. The list names the work or verification still needed.
[Coverage](../COVERAGE.md) describes current support. The
[comparison](comparison.md) records measurements from 27 December 2026.

## Next up

- [Follow C and C++ TLS clients through wrappers and indirect includes · #40](https://github.com/oyzuai/cbom/issues/40)
- [Account for OpenSSL clients that leave certificate checks at their defaults · #46](https://github.com/oyzuai/cbom/issues/46)
- [Resolve multi-argument wolfSSL LMS choices in compiled code · #222](https://github.com/oyzuai/cbom/issues/222)
- [Check CycloneDX 1.6 import in a running Dependency-Track instance · #225](https://github.com/oyzuai/cbom/issues/225)

## Then

- [Check both signers and timestamps on dual-signed Windows programs and installers · #82](https://github.com/oyzuai/cbom/issues/82)
- [Follow certificate checks through variables and helpers in Java and Kotlin · #111](https://github.com/oyzuai/cbom/issues/111)
- [Distinguish random values used for secrets in C and C++ · #228](https://github.com/oyzuai/cbom/issues/228)
- [Match more reviewed library releases to observed versions · #233](https://github.com/oyzuai/cbom/issues/233)
- [Check the GitLab template with CI Lint and a real pipeline · #239](https://github.com/oyzuai/cbom/issues/239)
- [Recognize ambiguous C calls beyond the macro patterns already covered · #83](https://github.com/oyzuai/cbom/issues/83)
- [Import saved TLS and SSH reports with their provenance · #241](https://github.com/oyzuai/cbom/issues/241)
- [Check DEFAULT and LEGACY policies on UBI 9, UBI 10 and Fedora images · #257](https://github.com/oyzuai/cbom/issues/257)

## Later

- [Distinguish more algorithms in stripped native programs · #249](https://github.com/oyzuai/cbom/issues/249)
- [Identify documented public example keys and cite their sources · #251](https://github.com/oyzuai/cbom/issues/251)
- [Compare policy findings from real Windows registry hives and exports · #252](https://github.com/oyzuai/cbom/issues/252)
- [Check caller names across readers and report formats · #59](https://github.com/oyzuai/cbom/issues/59)
- [Preserve mapped paths in JSON and distinguish literal escapes in reports · #112](https://github.com/oyzuai/cbom/issues/112)

For measured limits, see the [native selector counts](native-parameters.md)
and [library coverage](../watch/INTERFACES.md).

## Which reader to add next

The [29 December 2026 study](https://github.com/oyzuai/cbom/issues/250)
ranked **Solidity** first because the scanner reported a complete read of
a contract while missing two digest calls. **Julia** came second because
the SHA import was easy to identify and the scanner already reported
the file as unread.

Both initial readers have merged. A source scan on
30 December 2026 at `5705fa98` gave these results on the original files.

- [Solidity #314](https://github.com/oyzuai/cbom/issues/314) was completed
  in [#316](https://github.com/oyzuai/cbom/pull/316). The
  [Solidity reader](source.md#solidity-contracts) found Keccak-256 on
  lines 74 and 75. Imports and inheritance left the contract partly read.
- [Julia #315](https://github.com/oyzuai/cbom/issues/315) was completed
  in [#317](https://github.com/oyzuai/cbom/pull/317). The
  [Julia reader](source.md#how-julia-source-is-read) recognizes direct SHA
  calls. The sample still reports unread because an earlier unrelated
  import stops the scan. An import alone cannot establish which digest is used.

**Haskell** is the next unstarted reader in the original ranking below.
The table preserves the initial estimates and the reasons for the order.

The [sample and method](language-sample/README.md) cover ten code searches and
[twelve scans](language-sample/scans.tsv), one per language or format. Counts are
distinct repositories with a matching reference among the first 100 files.
They do not measure adoption. Imports alone do not establish use. A dash
means the available data did not support a project count.

| Language or format | Projects | Name sought | First increment and reason for its position |
| --- | ---: | --- | --- |
| Solidity | 81 | `keccak256` | Small. Resolve built-ins and shadowing to close a silent gap. |
| Julia | 93 | `using SHA` | Small. Start with qualified names and explicit imports in one standard library. |
| Haskell | 69 | `Crypto.Hash` | Medium. Reuse digest names after resolving qualified imports and types. |
| D | 47 | `std.digest.sha` | Medium. Standard imports narrow the scope. Templates add work. |
| R | 25 | `openssl` | Medium. Start with namespace calls. Local bindings can hide functions. |
| OCaml | 24 | `Mirage_crypto.Hash` | Medium. Direct module paths come before functor applications. |
| Nim | 19 | `nimcrypto` | Medium. Normalize identifiers and resolve imports before handling macros. |
| Crystal | 18 | `require "openssl"` | Medium. Check Ruby reader patterns against Crystal syntax before reuse. |
| Ada | 15 | `GNAT.SHA256` | Medium. Fold case and resolve package renames. |
| COBOL | 5 | `SHA256` | Large. Fixed and free layouts and external routines need distinct handling. |
| ONNX | — | Model metadata | Large. Reuse bounded field parsing once there is evidence of a cryptographic operation. |
| pickle | — | Serialized references | Large. A static opcode reader needs stack and memo limits. Never unpickle the sample. |
