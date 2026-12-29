# How oyzu-cbom compares

There are many good tools that list the cryptography in software. This page says what we
measured, what we only read about, and where another tool is the better choice.

We make `oyzu-cbom`, so check us. Every number below can be [run again](#do-it-again), and
every tool got the helpers that its own documentation names. If we treated a tool unfairly,
[please tell us](https://github.com/oyzuai/cbom/issues). All of it was measured on
December 27, 2026, with the versions [listed below](#the-tools).

## The short version

- **You want to know what is in a finished product.** `oyzu-cbom` found the most in our ten
  products. `qnsqy-cbom` comes next.
- **You want the most out of source code.** OQS Scanner finds more than we do when all of its
  helpers are installed, and also reports more that isn't on the test's list. `oyzu-cbom` finds the most
  of the tools that work alone.
- **You want to know which libraries could do cryptography, used or not.** `qnsqy-cbom`.
- **You want one document with all of your dependencies too.** `cdxgen`, which makes a full SBOM.
- **You want to check a CBOM against rules.** Use [oyzu-cbom](rules.md) or CBOMkit.
  CBOMkit also looks for passwords and tokens.
- **You want to test live servers.** `oyzu-cbom server` samples TLS at the addresses you
  name, reports early selections and cleartext certificates, and stops before authentication.
  OQS Scanner, KVANT and pqaudit test more. File scans stay offline.

## Finished products

Ten releases that `oyzu-cbom` had never been tried on, as people download them. The numbers
count algorithms that the makers' own source asks for. This is our first look, with nothing
fixed after it.

<!-- PRODUCTS -->
| Tool | age | rustic | minisign | dropbear | cryptolib | KeePass | kdbxweb | pyzipper | Aegis | filebrowser | All | Other names |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| *Really there* | 12 | 4 | 3 | 12 | 7 | 11 | 6 | 4 | 10 | 7 | 76 |  |
| [oyzu-cbom](https://github.com/oyzuai/cbom) | 12 | 4 | 1 | 1 | 7 | 11 | 4 | 4 | 8 | 7 | **59** | 43 |
| [qnsqy-cbom](https://github.com/quantumsequrity/qnsqy-cbom) | 12 | 1 | 1 | 2 | 5 | 7 | 4 | 4 | 8 | 7 | **51** | 33 |
| [OQS Scanner](https://github.com/jimbo111/open-quantum-secure) | 6 | 1 | 0 | 2 | 6 | 6 | 5 | 3 | 0 | 5 | **34** | 31 |
| [pqscan](https://github.com/opsilux/pqscan) | 8 | 2 | 1 | 9 | 3 | 2 | 0 | 0 | 3 | 4 | **32** | 40 |
| [OQS Scanner, without helpers](https://github.com/jimbo111/open-quantum-secure) | 6 | 1 | 0 | 2 | 6 | 6 | 0 | 0 | 0 | 4 | **25** | 29 |
| [Mondoo xgrep](https://www.npmjs.com/package/@mondoohq/xgrep) | 8 | 0 | 0 | 0 | 0 | 0 | 4 | 2 | 0 | 7 | **21** | 9 |
| [CryptoScan](https://github.com/csnp/cryptoscan) | 0 | 0 | 0 | 0 | 0 | 0 | 5 | 3 | 0 | 3 | **11** | 4 |
| [pqaudit](https://github.com/techwithshadab/pqaudit) | 0 | 0 | 0 | 0 | 0 | 0 | 4 | 3 | 0 | 1 | **8** | 6 |
| [CBOMkit](https://github.com/cbomkit/cbomkit) | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 3 | 0 | 3 | **7** | 3 |
| [cdxgen](https://github.com/cdxgen/cdxgen) | 0 | 0 | 0 | 0 | 0 | 0 | 4 | 0 | 0 | 3 | **7** | 2 |
| [KVANT](https://github.com/ferlosec/kvant-scanner) | 1 | 1 | 0 | 0 | 0 | 0 | 4 | 0 | 0 | 1 | **7** | 6 |
| [Gerion CBOM](https://github.com/gerion-appsec/gerion-cbom) | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 3 | 0 | 3 | **6** | 3 |
| [CBOM-Lens](https://github.com/OmniTrustILM/cbom-lens) | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 3 | **4** | 3 |
| [ciphersift](https://github.com/SEG-UNIBE/ciphersift) | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 4 | 0 | 0 | **4** | 0 |
| [keylens cbom](https://github.com/keylens/cbom) | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 4 | 0 | 0 | **4** | 0 |
| [Torvon](https://github.com/TorvonHQ/torvon) | 0 | 0 | 0 | 0 | 0 | 0 | 4 | 0 | 0 | 0 | **4** | 0 |
| [CBOMkit-theia](https://github.com/cbomkit/cbomkit-theia) | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 3 | **3** | 2 |
| [qScan](https://github.com/quantakrypto/pqc-tools) | 0 | 0 | 0 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | **3** | 0 |
| [pqproof](https://github.com/g1mn/pqproof) | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 1 | **2** | 0 |
| [PQCensus](https://github.com/XiantingWu/PQCensus) | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | **1** | 0 |
| [cbom-generator](https://github.com/CipherIQ/cbom-generator) | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | **0** | 2 |
| [SQAN](https://github.com/Quattro-Labs/sqan) | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | **0** | 4 |
<!-- /PRODUCTS -->

Many of these tools are made for source code and don't claim to read finished programs. They
are here because you may wonder, not because they failed at their job.

The last column counts the algorithms that a tool names and that aren't in our answers. We have
the most of those, 43. We looked at where our tool says each one comes from:

- 38 belong to a library inside of the product, such as the TLS of Go in filebrowser or Bouncy
  Castle in cryptolib, or to a part of another algorithm. We didn't check each of those by hand.
- 2 are a false alarm of ours. In Aegis, `oyzu-cbom` reads "EC" in a barcode reader as elliptic
  curves, which counts for ECDH and ECDSA.
- 1 is missing in our answers: KeePass does use TLS. We left the answers as they were.
- 1 is the RSA key that signed Aegis.
- 1 comes from how we count: cryptolib makes an elliptic curve key for ECDSA, and "EC"
  counts for ECDH too.

We didn't look into those of the other tools, so don't read them as mistakes.

What `oyzu-cbom` missed:

<!-- MISSES -->
- age: nothing
- rustic: nothing
- minisign: BLAKE2, scrypt
- dropbear: AES, ChaCha20, ECDH, ECDSA, Ed25519, HMAC, Poly1305, RSA, SHA-1, SHA-256, X25519
- cryptolib: nothing
- KeePass: nothing
- kdbxweb: ChaCha20, Salsa20
- pyzipper: nothing
- Aegis: Salsa20, scrypt
- filebrowser: nothing
<!-- /MISSES -->

`dropbear` shows a real gap: it asks for its cryptography in a separate library of the
system, and there `pqscan` finds most of it and we find almost nothing.

The products:

<!-- WHAT -->
- **age** 1.4.0: a Go program for Linux, with its helpers
- **rustic** 0.12.0: a Rust program for Linux. Its answers are those of its own library, rustic_core 0.14.0
- **minisign** 0.12: a small C program for Linux, with its cryptography built in
- **dropbear** 2022.83-4: an SSH server and client in C, as Ubuntu packs it. It asks a library outside of the package, libtomcrypt, for most of its cryptography
- **cryptolib** 2.2.0: the Java library of Cryptomator, a jar with parts of Bouncy Castle inside
- **KeePass** 2.62: a C# program for Windows
- **kdbxweb** 2.1.1: a JavaScript package from npm, minified
- **pyzipper** 0.4.0: a Python package from PyPI, which is its source
- **Aegis** 3.4.3: an Android app
- **filebrowser** 2.63.23: a container image with a Go program on Alpine Linux
<!-- /WHAT -->

## Source code

[Proofstein](https://github.com/proofstein/proofstein) is a public test of 17 small programs in
12 languages, with 393 uses of cryptography planted in them. We didn't make it, and
`oyzu-cbom` had never seen it. Its scorer asks for the right algorithm at the right place.
It is maintained by Ottenheimer GmbH, who also make a scanner, `pqprobe`. They report that it
finds all 393. We couldn't get it to try it ourselves, so it isn't in the table.

<!-- PROGRAMS -->
| Tool | Found, of 393 | Share | Reports with a match | Reports of an algorithm that isn't on the test's list |
| --- | ---: | ---: | ---: | ---: |
| [OQS Scanner](https://github.com/jimbo111/open-quantum-secure) | 312 | 79% | 35% | 69 |
| [oyzu-cbom](https://github.com/oyzuai/cbom) | 250 | 64% | 74% | 0 |
| [qnsqy-cbom](https://github.com/quantumsequrity/qnsqy-cbom) | 221 | 56% | 82% | 0 |
| [pqproof](https://github.com/g1mn/pqproof) | 201 | 51% | 62% | 48 |
| [CryptoScan](https://github.com/csnp/cryptoscan) | 196 | 50% | 38% | 47 |
| [pqaudit](https://github.com/techwithshadab/pqaudit) | 185 | 47% | 83% | 0 |
| [Mondoo xgrep](https://www.npmjs.com/package/@mondoohq/xgrep) | 172 | 44% | 63% | 1 |
| [KVANT](https://github.com/ferlosec/kvant-scanner) | 116 | 30% | 78% | 1 |
| [SQAN](https://github.com/Quattro-Labs/sqan) | 114 | 29% | 44% | 4 |
| [cdxgen](https://github.com/cdxgen/cdxgen) | 113 | 29% | 61% | 0 |
| [OQS Scanner, without helpers](https://github.com/jimbo111/open-quantum-secure) | 99 | 25% | 94% | 1 |
| [Gerion CBOM](https://github.com/gerion-appsec/gerion-cbom) | 93 | 24% | 75% | 0 |
| [CBOMkit](https://github.com/cbomkit/cbomkit) | 74 | 19% | 80% | 9 |
| [ciphersift](https://github.com/SEG-UNIBE/ciphersift) | 58 | 15% | 60% | 0 |
| [CBOMkit-theia](https://github.com/cbomkit/cbomkit-theia) | 50 | 13% | 87% | 0 |
| [CBOM-Lens](https://github.com/OmniTrustILM/cbom-lens) | 49 | 12% | 88% | 0 |
| [pqscan](https://github.com/opsilux/pqscan) | 49 | 12% | 63% | 0 |
| [keylens cbom](https://github.com/keylens/cbom) | 40 | 10% | 20% | 2 |
| [qScan](https://github.com/quantakrypto/pqc-tools) | 40 | 10% | 27% | 6 |
| [Torvon](https://github.com/TorvonHQ/torvon) | 36 | 9% | 55% | 0 |
| [cbom-generator](https://github.com/CipherIQ/cbom-generator) | 31 | 8% | 66% | 0 |
<!-- /PROGRAMS -->

"Reports with a match" is the share of what a tool lists that fits a planted use. The rest
isn't always wrong. The last column counts reports of an algorithm that isn't on Proofstein's list
for that program. Proofstein holds those against a tool, but says itself that its list doesn't
name everything.

OQS Scanner works mostly through its helpers. Alone it reads settings and key files, and names
very little that isn't on the list. With its helpers it finds the most of all, and most of those
other reports come with them.

By kind of use, as a share of what is really there:

<!-- LAYERS -->
| Tool | Direct calls | Renamed imports | Wrappers | Settings | Unused dependencies | Keys and certificates |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| *Really there* | 157 | 29 | 19 | 118 | 20 | 50 |
| [OQS Scanner](https://github.com/jimbo111/open-quantum-secure) | 75% | 76% | 5% | 95% | 50% | 98% |
| [oyzu-cbom](https://github.com/oyzuai/cbom) | 68% | 83% | 5% | 59% | 0% | 98% |
| [qnsqy-cbom](https://github.com/quantumsequrity/qnsqy-cbom) | 73% | 72% | 5% | 14% | 90% | 100% |
| [pqproof](https://github.com/g1mn/pqproof) | 50% | 14% | 0% | 51% | 50% | 98% |
| [CryptoScan](https://github.com/csnp/cryptoscan) | 52% | 69% | 5% | 76% | 5% | 4% |
| [pqaudit](https://github.com/techwithshadab/pqaudit) | 75% | 62% | 5% | 4% | 0% | 86% |
| [Mondoo xgrep](https://www.npmjs.com/package/@mondoohq/xgrep) | 61% | 48% | 26% | 8% | 0% | 96% |
| [KVANT](https://github.com/ferlosec/kvant-scanner) | 39% | 14% | 0% | 3% | 0% | 94% |
| [SQAN](https://github.com/Quattro-Labs/sqan) | 32% | 3% | 5% | 18% | 0% | 82% |
| [cdxgen](https://github.com/cdxgen/cdxgen) | 26% | 28% | 5% | 8% | 20% | 100% |
| [OQS Scanner, without helpers](https://github.com/jimbo111/open-quantum-secure) | 0% | 0% | 0% | 42% | 0% | 98% |
| [Gerion CBOM](https://github.com/gerion-appsec/gerion-cbom) | 21% | 21% | 0% | 3% | 0% | 100% |
| [CBOMkit](https://github.com/cbomkit/cbomkit) | 14% | 10% | 0% | 0% | 0% | 98% |
| [ciphersift](https://github.com/SEG-UNIBE/ciphersift) | 24% | 28% | 21% | 0% | 40% | 0% |
| [CBOMkit-theia](https://github.com/cbomkit/cbomkit-theia) | 0% | 0% | 0% | 0% | 0% | 100% |
| [CBOM-Lens](https://github.com/OmniTrustILM/cbom-lens) | 0% | 0% | 0% | 0% | 0% | 98% |
| [pqscan](https://github.com/opsilux/pqscan) | 0% | 0% | 0% | 0% | 0% | 98% |
| [keylens cbom](https://github.com/keylens/cbom) | 22% | 10% | 5% | 0% | 10% | 0% |
| [qScan](https://github.com/quantakrypto/pqc-tools) | 21% | 3% | 0% | 2% | 0% | 8% |
| [Torvon](https://github.com/TorvonHQ/torvon) | 19% | 7% | 0% | 0% | 20% | 0% |
| [cbom-generator](https://github.com/CipherIQ/cbom-generator) | 0% | 0% | 0% | 0% | 0% | 62% |
<!-- /LAYERS -->

By language:

<!-- LANGUAGES -->
| Tool | C | C++ | C# | Go | Java | JS | Kotlin | PHP | Python | Ruby | Rust | Zig |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| *Really there* | 67 | 23 | 25 | 44 | 25 | 48 | 23 | 25 | 47 | 26 | 18 | 22 |
| [OQS Scanner](https://github.com/jimbo111/open-quantum-secure) | 64% | 83% | 84% | 86% | 84% | 85% | 74% | 72% | 79% | 85% | 94% | 82% |
| [oyzu-cbom](https://github.com/oyzuai/cbom) | 34% | 30% | 84% | 82% | 64% | 83% | 70% | 80% | 81% | 77% | 56% | 14% |
| [qnsqy-cbom](https://github.com/quantumsequrity/qnsqy-cbom) | 52% | 48% | 60% | 68% | 72% | 67% | 48% | 52% | 62% | 42% | 61% | 23% |
| [pqproof](https://github.com/g1mn/pqproof) | 39% | 43% | 48% | 55% | 72% | 69% | 43% | 40% | 55% | 58% | 56% | 32% |
| [CryptoScan](https://github.com/csnp/cryptoscan) | 39% | 48% | 64% | 52% | 64% | 52% | 52% | 32% | 51% | 54% | 56% | 50% |
| [pqaudit](https://github.com/techwithshadab/pqaudit) | 43% | 39% | 60% | 45% | 48% | 58% | 61% | 52% | 43% | 54% | 44% | 14% |
| [Mondoo xgrep](https://www.npmjs.com/package/@mondoohq/xgrep) | 43% | 26% | 40% | 68% | 44% | 54% | 35% | 40% | 45% | 38% | 44% | 14% |
| [KVANT](https://github.com/ferlosec/kvant-scanner) | 21% | 17% | 32% | 39% | 36% | 48% | 30% | 28% | 23% | 35% | 22% | 14% |
| [SQAN](https://github.com/Quattro-Labs/sqan) | 24% | 22% | 32% | 25% | 24% | 40% | 26% | 36% | 34% | 27% | 39% | 18% |
| [cdxgen](https://github.com/cdxgen/cdxgen) | 24% | 30% | 16% | 52% | 36% | 52% | 13% | 12% | 26% | 19% | 17% | 14% |
| [OQS Scanner, without helpers](https://github.com/jimbo111/open-quantum-secure) | 13% | 13% | 24% | 32% | 16% | 33% | 35% | 24% | 30% | 35% | 39% | 14% |
| [Gerion CBOM](https://github.com/gerion-appsec/gerion-cbom) | 13% | 13% | 12% | 16% | 52% | 15% | 57% | 16% | 51% | 15% | 17% | 14% |
| [CBOMkit](https://github.com/cbomkit/cbomkit) | 13% | 13% | 48% | 14% | 56% | 12% | 13% | 12% | 19% | 12% | 17% | 14% |
| [ciphersift](https://github.com/SEG-UNIBE/ciphersift) | 0% | 0% | 0% | 55% | 48% | 0% | 4% | 0% | 45% | 0% | 0% | 0% |
| [CBOMkit-theia](https://github.com/cbomkit/cbomkit-theia) | 13% | 13% | 12% | 14% | 8% | 12% | 13% | 12% | 13% | 12% | 17% | 14% |
| [CBOM-Lens](https://github.com/OmniTrustILM/cbom-lens) | 13% | 13% | 12% | 14% | 4% | 12% | 13% | 12% | 13% | 12% | 17% | 14% |
| [pqscan](https://github.com/opsilux/pqscan) | 13% | 13% | 12% | 14% | 4% | 12% | 13% | 12% | 13% | 12% | 17% | 14% |
| [keylens cbom](https://github.com/keylens/cbom) | 1% | 4% | 12% | 34% | 44% | 2% | 0% | 0% | 17% | 0% | 0% | 0% |
| [qScan](https://github.com/quantakrypto/pqc-tools) | 4% | 4% | 24% | 25% | 12% | 17% | 4% | 8% | 4% | 4% | 11% | 0% |
| [Torvon](https://github.com/TorvonHQ/torvon) | 0% | 0% | 24% | 0% | 44% | 40% | 0% | 0% | 0% | 0% | 0% | 0% |
| [cbom-generator](https://github.com/CipherIQ/cbom-generator) | 7% | 4% | 8% | 9% | 4% | 8% | 9% | 8% | 9% | 8% | 11% | 9% |
<!-- /LANGUAGES -->

Our weak spots are C, C++ and Zig, settings of programs in C, C++, Rust and Zig,
functions that wrap a cryptographic call, and libraries that are declared but never used. The
last one is partly a choice: we list what is used or shipped.

We also have an older test, twelve real Java and Python projects, in the
[scoreboard](../SCOREBOARD.md).

## What others do and we don't

From their own documentation, read on December 27, 2026:

- [CBOMkit](https://github.com/cbomkit/cbomkit) checks a CBOM against policies, finds passwords and
  API tokens, and shows results in a web interface.
- [cdxgen](https://github.com/cdxgen/cdxgen) makes a full SBOM and can follow a running program.
- [OQS Scanner](https://github.com/jimbo111/open-quantum-secure),
  [KVANT](https://github.com/ferlosec/kvant-scanner) and
  [pqaudit](https://github.com/techwithshadab/pqaudit) test live TLS and SSH servers.
- [qnsqy-cbom](https://github.com/quantumsequrity/qnsqy-cbom) turns a CBOM into a plan of what to change
  first, and judges CBOMs of other tools.
- [cbom-generator](https://github.com/CipherIQ/cbom-generator) looks at the services of a whole
  Linux system.

## Commercial products

We have not tested these. The table repeats what each maker says on the linked page, read on
December 27, 2026. A product may do more than that page says.

| Product | What it looks at, by its own words |
| --- | --- |
| [Binarly Transparency Platform](https://docs.binarly.io/user-guides/export/cbom.md) | Scanned binary images. Algorithms, protocols, certificates, keys and libraries, with their place |
| [ReversingLabs Spectra Assure](https://reversinglabs.com/cbom-for-pqc-readiness) | The compiled binary, without source. Algorithms, certificates, keys and protocols |
| [JFrog Advanced Security](https://docs.jfrog.com/security/docs/cbom-export) | Certificates, keys, tokens and passwords that its secrets scan finds |
| [OPSWAT MetaDefender Core 5.24.1](https://www.opswat.com/docs/mdcore/v5.24.1/software-bill-of-materials/cbom) | Source in Python, C, C++, Java and Go, dependency files, settings, keys, Terraform, CloudFormation, and the signing certificates of Windows programs |
| [SonarQube Cloud](https://docs.sonarsource.com/sonarqube-cloud/advanced-security/cryptographic-posture) | Main source code in Java, Kotlin, C#, VB.NET, Go, PHP, Python, JavaScript, TypeScript, C and C++. In beta |
| [Keyfactor AgileSec](https://keyfactor.com/products/cryptographic-discovery-inventory/) | Systems, networks, cloud, code repositories, and binaries without source. Imports CBOMs |
| [SandboxAQ AQtive Guard](https://www.aqtiveguard.com/) | Code, running programs and the network |
| [Encryption Consulting CBOM Secure](https://www.encryptionconsulting.com/cryptographic-discovery-inventory/cbom-generation/) | Cloud, hardware, network, files, databases and code, with more than 20 sensors |

If you need a view of running systems, networks and cloud accounts, look here. `oyzu-cbom`
reads files and asks individual TLS servers when you name them.

## The rest of the field

It moves fast. The University of Bern keeps a
[list of CBOM tools](https://github.com/SEG-UNIBE/BF-CBOM/blob/main/docs/pilot-2026-10-08/cbom_producers.csv).
On October 6, 2026 it had 176 candidates. 78 of them make a CBOM without running the program,
and 61 of those first came out in 2026. We picked the ones we could run without an account.
SCANOSS crypto-finder, for example, needs an API key for its rules, so it isn't here.

## The tools

<!-- TOOLS -->
- [oyzu-cbom](https://github.com/oyzuai/cbom) 0.1.0 (Apache-2.0). The release for Linux. Our own.
- [CBOMkit](https://github.com/cbomkit/cbomkit) 3.0.0-beta.3 (Apache-2.0). The release for Linux. Its commands for source, folders and images, counted together.
- [CBOMkit-theia](https://github.com/cbomkit/cbomkit-theia) 1.3.0 (Apache-2.0). The release for Linux. It says itself that it does not read source code.
- [cdxgen](https://github.com/cdxgen/cdxgen) 13.12.0 (Apache-2.0). From npm. Its command `cbom`. Its helper `atom` stopped with an error in our container when it was started through its Node.js wrapper, so `ATOM_CMD` pointed at the same program inside of the npm package.
- [CryptoScan](https://github.com/csnp/cryptoscan) 1.5.0 (Apache-2.0). The release for Linux. With `--include-quantum-safe`, without which it leaves out AES and SHA-2.
- [qnsqy-cbom](https://github.com/quantumsequrity/qnsqy-cbom) 0.1.0 (Apache-2.0). The release for Linux.
- [pqproof](https://github.com/g1mn/pqproof) 0.17.0 (MIT). From PyPI.
- [pqaudit](https://github.com/techwithshadab/pqaudit) 1.1.0 (Apache-2.0). From PyPI. With `--no-env`, so that it leaves out the machine it runs on.
- [Mondoo xgrep](https://www.npmjs.com/package/@mondoohq/xgrep) 0.152.0 (free to use, not open source). From npm.
- [OQS Scanner](https://github.com/jimbo111/open-quantum-secure) 2.2.1 (MIT). The release for Linux, with all of the helpers that it uses when they are there: ast-grep 0.51.4, cipherscope 0.3.0, CryptoScan 1.5.0, cryptodeps 1.3.1, cdxgen 10.10.7, syft 1.21.0 and CBOMkit-theia 1.3.0. Semgrep is left out, since it only runs when asked for by name.
- [OQS Scanner, without helpers](https://github.com/jimbo111/open-quantum-secure) 2.2.1 (MIT). The same program with none of its helpers, to show what it finds by itself.
- [KVANT](https://github.com/ferlosec/kvant-scanner) 0.1.0 (MIT). From PyPI.
- [SQAN](https://github.com/Quattro-Labs/sqan) 0.5.0 (PolyForm Shield, not open source). From PyPI. Its commands for source and for infrastructure code, counted together.
- [Gerion CBOM](https://github.com/gerion-appsec/gerion-cbom) 0.10.0 (AGPL-3.0). From PyPI.
- [ciphersift](https://github.com/SEG-UNIBE/ciphersift) 1.2.0 (Apache-2.0). Built from its tag with JDK 25, and started with `java -jar`. It reads Java, Python and Go.
- [keylens cbom](https://github.com/keylens/cbom) at commit 8d75d87 (MPL-2.0). Built from source without `--locked`, since its lock file was out of date. Its program is called `cbom`, like the one of cdxgen, so we renamed it.
- [Torvon](https://github.com/TorvonHQ/torvon) 0.1.3 (Apache-2.0). The release for Linux.
- [qScan](https://github.com/quantakrypto/pqc-tools) 0.12.0 (Apache-2.0). From npm.
- [CBOM-Lens](https://github.com/OmniTrustILM/cbom-lens) 1.2.0 (Apache-2.0). The release for Linux. With its filesystem scan and its reading of TLS settings on.
- [pqscan](https://github.com/opsilux/pqscan) 0.17.2, at commit bedb1f9 (Apache-2.0). Installed from source. It is made for finished programs and firmware, not for source code.
- [cbom-generator](https://github.com/CipherIQ/cbom-generator) 1.9.3 (GPL-3.0). The release for Linux, with its plugins and its registry for Ubuntu. It is made to look at whole Linux systems.
- [PQCensus](https://github.com/XiantingWu/PQCensus) 0.1.0, at commit 535d56f (Apache-2.0). Installed from source. Its documents name no places, so the test programs could not be scored.
<!-- /TOOLS -->

## How it is counted

- **Finished products.** We wrote down the answers before we ran any tool. They are in
  `comparison/products.json`, each with a file of the source and a text in it to look up. We made
  them ourselves, so look for mistakes there first. An algorithm counts once per product,
  whatever its mode or key size, and every common spelling counts. After the first count we
  corrected two patterns that gave tools credit for what they hadn't named. That took one from
  CBOM-Lens and changed no other result in the column "All". Archives were unpacked. A jar,
  an Android app and a container image stayed whole for tools that can open an image, and the
  others got the image's files.
- **Source code.** The scorer is Proofstein's, at commit `1a2987c`. We changed one thing, for
  everyone: a place written as `file.c:12` is read as file and line. Without that, qScan would
  get nothing. PQCensus names no places and can't be scored this way.
- **Settings.** Each tool ran with its defaults, except for what the list above says and
  what was needed to write a CBOM. The exact commands are in `comparison/tools.json`.
- **Accuracy of other details**, such as key sizes, isn't measured, and neither is speed.

## Do it again

It needs Linux on x86-64, Python 3.12 or newer, git, `dpkg-deb`, `crane`, and the tools on your
`PATH`. The scorer needs what Proofstein's `requirements.txt` lists.

```
python3 comparison/compare.py fetch /tmp/compare
python3 comparison/compare.py run /tmp/compare oyzu-cbom qnsqy-cbom cdxgen
python3 comparison/compare.py score /tmp/compare
python3 comparison/compare.py write
```

`fetch` checks the digest of each product and that every answer is in its source. `score`
only counts tools that you ran. None of the products is started, but the tools are, so use a
machine that you can throw away.
