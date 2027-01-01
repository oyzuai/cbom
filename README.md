<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/oyzu-full-logo-reverse.svg">
    <img src="docs/brand/oyzu-full-logo-color.svg" width="200" alt="oyzu">
  </picture>
</p>

<h1 align="center">oyzu-cbom</h1>

<p align="center"><b>Find the cryptography in the software you ship.</b></p>

<p align="center">
  <a href="https://github.com/oyzuai/cbom/actions/workflows/checks.yml?query=branch%3Amain"><img alt="Checks" src="https://github.com/oyzuai/cbom/actions/workflows/checks.yml/badge.svg?branch=main"></a>
  <a href="https://github.com/oyzuai/cbom/releases/latest"><img alt="Release" src="https://img.shields.io/github/v/release/oyzuai/cbom"></a>
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/github/license/oyzuai/cbom"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#what-it-reads">What it reads</a> ·
  <a href="#in-ci">In CI</a> ·
  <a href="#how-it-compares">How it compares</a> ·
  <a href="#documentation">Documentation</a>
</p>

oyzu-cbom scans a program, jar, package, mobile app or container image and lists the
cryptography in it: algorithms, modes, key sizes, curves, protocols, certificates and keys,
each with the place that uses it. The result is a cryptography bill of materials (CBOM) in
[CycloneDX](https://cyclonedx.org/capabilities/cbom/) 1.7, or SARIF for code scanning.

You need that list to plan a move to post-quantum algorithms, to show an auditor what a
product uses, or to find the dependency that still calls MD5.

- **It reads what you ship.** Compiled programs, minified bundles and image layers, down to
  the jar inside the war inside the container. Point it at the source too, and it tells you
  which finds end up in the build.
- **It shows who is asking.** Your code, a dependency, a config file, or a library that
  is there and that nothing seems to use: every find says which, and where.
- **It works anywhere.** One program with no account, no network access and no build step. It
  never runs what it scans.
- **It tells you what it couldn't read.** Parts it couldn't open or make sense of are listed
  next to the finds, and [COVERAGE.md](COVERAGE.md) names the gaps we know of.

## Why we care

We live in an unprecedented time, and security is everything. We all share the
responsibility to make our software safer, and the first step is knowing what cryptography
your app actually supports.

For coding agents, the [inventory skill](skills/oyzu-cbom/SKILL.md) covers
release verification, short scan pages, evidence, rules and comparisons.

## Quick start

[Release v0.3.0](https://github.com/oyzuai/cbom/releases/tag/v0.3.0) adds
[comparisons, rules and reports](release/notes.md). If you saved a bill with
v0.2.0, see [how to update your baseline](docs/output.md#upgrading-from-020).

On Linux or macOS, choose your platform and run these commands in a new
directory. The [GitHub CLI](https://cli.github.com) checks the signature
before you install the program.

```sh
name=oyzu-cbom-0.3.0-x86_64-linux    # or aarch64-linux, x86_64-macos, aarch64-macos
curl -fLO "https://github.com/oyzuai/cbom/releases/download/v0.3.0/$name.tar.gz" && \
  gh attestation verify "$name.tar.gz" --repo oyzuai/cbom \
    --signer-workflow oyzuai/cbom/.github/workflows/release.yml --source-ref refs/heads/main && \
  tar -xzf "$name.tar.gz" && \
  sudo mkdir -p /usr/local/bin && sudo install "$name/oyzu-cbom" /usr/local/bin/
```

On Windows, download the zip for your processor from the
[release page](https://github.com/oyzuai/cbom/releases/tag/v0.3.0).
[Verify the download](release/README.md#verify-a-download) using the zip
filename, then extract `oyzu-cbom.exe` and put it on your PATH.

To build from source with Rust 1.99.1, run the following command.

```sh
cargo install --locked --git https://github.com/oyzuai/cbom --tag v0.3.0 oyzu-cbom
```

For a first scan, download JSch, a Java SSH library, from Maven Central.

```console
$ curl -fLO https://repo1.maven.org/maven2/com/github/mwiede/jsch/2.28.10/jsch-2.28.10.jar
$ oyzu-cbom scan jsch-2.28.10.jar > cbom.json
jsch-2.28.10.jar: read in part, 52 findings
  not read: jsch-2.28.10.jar!/META-INF/LICENSE.jBCrypt.txt: is text that names cryptography, and what it sets is not read yet
  ...
```

The scan found 52 kinds of cryptography. The warnings show which parts of the
jar it couldn't read. To see a few findings and where they came from, use `jq`.

```console
$ jq -r '.components[]
    | select(.cryptoProperties)
    | select(.name | test("MD5|RC4|3DES-CBC|X25519|ML-KEM"))
    | [.name, .evidence.occurrences[0].additionalContext]
    | @tsv' cbom.json | expand -t 12
3DES-CBC    own-call from com.jcraft.jsch.jce.TripleDESCBC.init
HMAC-MD5    own-call from com.jcraft.jsch.jce.HMACMD5.<init>
MD5         own-call from com.jcraft.jsch.jce.MD5.init
ML-KEM      own-call from com.jcraft.jsch.jce.MLKEM.init
ML-KEM-1024 own-call from com.jcraft.jsch.jce.MLKEM1024
ML-KEM-768  own-call from com.jcraft.jsch.jce.MLKEM768
RC4         own-call from com.jcraft.jsch.jce.ARCFOUR.init
X25519      own-call from com.jcraft.jsch.DH25519.<init>
```

More ways to run it:

```sh
oyzu-cbom scan ./server                              # a compiled program
docker save my-app:latest -o image.tar
oyzu-cbom scan image.tar                             # a container image, layer by layer
oyzu-cbom scan --source . ./server                   # a build, and the source it came from
oyzu-cbom scan --source .                            # only the source
oyzu-cbom scan --format sarif --output crypto.sarif ./server
```

### Compare builds and share a report

With 0.3.0, save a bill for the last build and use it as a baseline for the next one.

```sh
oyzu-cbom scan --output old.cdx.json app-1.2.jar
oyzu-cbom scan --baseline old.cdx.json --format text app-1.3.jar
oyzu-cbom scan --format html --output inventory.html app-1.3.jar
```

The [comparison](docs/output.md#comparing-scans) shows what appeared, what
disappeared and what the scanner couldn't compare. Open `inventory.html`
offline to filter the new build's findings by name, evidence or security level.
Check file and package names before sharing a report.

## What it reads

Scan a build with `oyzu-cbom scan app.jar`. To see which source findings match
the build, run `oyzu-cbom scan --source ./checkout app.jar`.
[Source matching](docs/source.md) can also identify dependencies and report
when it can't tell whether a call ships.

| Input | Examples of what v0.3.0 reads |
| --- | --- |
| **Native programs** | Go, Rust, C, C++, Swift and Objective-C programs and libraries, Zig function names in Linux binaries, Linux kernel modules |
| **Compiled applications** | JVM classes from Java, Kotlin, Scala, Groovy and Clojure, .NET and .NET Framework assemblies, WebAssembly, Erlang and Elixir BEAM modules. A matching [Portable PDB](docs/output.md#portable-pdb-source-locations) can add a file and line to a .NET call. |
| **Source code** | Go, Rust, C, C++, Swift, Dart, the JVM languages above, C#, F#, Visual Basic, ASP.NET pages, Erlang and Elixir. The reader also recognizes selected Zig calls, Julia SHA functions and Solidity digest calls. |
| **Scripts and bundles** | JavaScript and TypeScript including minified bundles, Electron, Bun, Deno, Python, PHP, Ruby, Perl, Lua, shell, PowerShell and SQL |
| **Packages and installers** | JAR, WAR, NuGet, npm, wheel, gem, crate, Composer, deb, RPM, Alpine APK, Arch, AppImage, Snap, Flatpak, DMG, PKG, MSI and MSIX |
| **Apps and images** | Android (APK, AAB, AAR), iOS (IPA), Flutter and Mac apps, browser and editor extensions, AWS Lambda ZIPs, Docker and OCI archives, ISO, qcow2, VMDK and UEFI firmware |
| **[Server and network settings](docs/settings.md)** | nginx, Apache, HAProxy, Envoy, OpenSSL, OpenSSH, Tomcat, IIS, DNSSEC, Wi-Fi, OpenVPN, WireGuard and Kerberos |
| **Infrastructure** | Named cloud TLS policies, Kubernetes, Helm, Terraform, CloudFormation, Bicep, Pulumi, Ansible, Puppet, Chef and Dockerfiles |
| **Certificates, keys and signatures** | PEM, DER, PKCS#12, JKS, OpenSSH, PuTTY, OpenPGP public keys and signatures. For Authenticode, the scanner lists signer algorithms and the algorithms used for RFC 3161 timestamp signatures and message imprints. It doesn't verify trust. |

**Check partial scans.** Stripped binaries can lose function names. For .NET
Native AOT and GraalVM Native Image, the reader can find evidence in the
runtime but can't follow application calls. In C++ source it recognizes
direct Qt calls such as `QSslSocket::connectToHostEncrypted` but can miss
calls through wrappers. [COVERAGE.md](COVERAGE.md) shows what the tests
found and missed in each sample, with [known limits](COVERAGE.md#known-limits).

In CycloneDX and SPDX 2.x inventories written in JSON or YAML, a
[recognized artifact checksum](docs/settings.md#files-of-other-programs)
doesn't count as an application setting. The scanner still reads other
settings in the same file.

## In CI

This shows the cryptography in a repository under *Security › Code scanning* on GitHub:

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v6
  - uses: oyzuai/cbom@v0.3.0
    with:
      code-scanning: true
```

It runs on Linux, macOS and Windows. Add `artifact: dist/server` to scan what the job has
built. The CBOM is written to `cbom.cdx.json`.

By itself oyzu-cbom only reports, so a scan that finds MD5 still exits with 0.
With the 0.3.0 CLI, check a saved bill against
[your own rules or a built-in set](docs/rules.md). A broken rule gives exit 3.

```sh
oyzu-cbom scan ./server > cbom.json
oyzu-cbom check cbom.json --rules broken-today
```

The CBOM also goes into [Dependency-Track](https://dependencytrack.org) 5.1.
[docs/tools.md](docs/tools.md) has the details for both.

## How it compares

See the [0.3.0 scorecard](docs/comparison-0.3.0.md) for the results on ten finished
products and 17 source projects, including missed uses, run times and memory.

The chart below is from a separate test of seven Java and Python projects, last updated
December 27, 2026. It shows oyzu-cbom at [`cb05b07`](https://github.com/oyzuai/cbom/commit/cb05b0716c6247eeb56355b42ab93ff301dd27a5).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/scoreboard-dark.svg">
  <img src="docs/scoreboard-light.svg" width="720" alt="Algorithms found in seven Java and Python projects, of 58 that are there: oyzu-cbom 51, CBOMkit 20, cdxgen 16">
</picture>

We picked seven projects that oyzu-cbom had never been tried on, listed their cryptography
by reading the source, and ran the tools. The chart keeps our first results, before we fixed
anything we had missed. We ran cdxgen again with 13.12.0. [SCOREBOARD.md](SCOREBOARD.md)
shows every miss, how to run it again, and where each algorithm is in the source.

CBOMkit and cdxgen are good at things that oyzu-cbom doesn't do.
[CBOMkit](https://github.com/cbomkit/cbomkit) checks a CBOM against your policies and finds
passwords and API tokens. [cdxgen](https://github.com/cdxgen/cdxgen) lists all of your
dependencies in an SBOM, and works best on a full checkout that it can build.

The [first comparison with 20 other tools](docs/comparison.md) keeps the results for
oyzu-cbom 0.1.0. It also describes when another tool may be a better fit.

## Documentation

| Page | What is in it |
| --- | --- |
| [Reading the output](docs/output.md) | How to read, validate and merge bills, or export HTML, CSV and Markdown |
| [Comparing builds](docs/output.md#comparing-scans) | How to set a baseline and interpret changes |
| [Rules](docs/rules.md) | Which findings fail a build and how to set the evaluation date |
| [Coverage](COVERAGE.md) | What is found in each kind of artifact, and where the gaps are |
| [How it compares](docs/comparison.md) | What 21 tools find in the same programs, and which one fits your need |
| [How it works](docs/design.md) | How artifacts are unpacked and read, and the limits that keep it safe |
| [Settings and scripts](docs/settings.md) | How configuration files are read |
| [Source and builds](docs/source.md) | How source is matched to what ships |
| [GitHub and Dependency-Track](docs/tools.md) | Where the results can go |
| [Pre-commit and GitLab](docs/integrations.md) | Show new findings and keep reports when a rule fails |
| [Staying current](docs/staying-current.md) | How new releases of crypto libraries are followed |
| [Building it](docs/building.md) | Programs for every system, and the test artifacts |

## Help and contributing

Did it miss something, or report something that isn't there?
[Open an issue](https://github.com/oyzuai/cbom/issues/new/choose) with the smallest file that
shows it. That is the most useful thing you can send us, and questions are welcome there too.

[CONTRIBUTING.md](CONTRIBUTING.md) gets you from a clone to a pull request. AI tools are fine
to use here if you understand and stand behind every line: the [AI policy](AI_POLICY.md) has
the rules. Please report security problems [privately](SECURITY.md).

## License

[Apache License 2.0](LICENSE). The oyzu name and logo aren't part of it.
[docs/dependencies.md](docs/dependencies.md) lists the libraries that are built in, with
their licenses.
