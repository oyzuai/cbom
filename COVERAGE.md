# What this tool can find

This file is written by the tests (`UPDATE_COVERAGE=1 cargo test --test corpus`).
Each row is a real artifact in `tests/corpus/built`, with cryptography planted in
it on purpose. A cell says how much of it is found with everything that was
planted: the algorithm, its mode, its key size or curve, and whose code uses it.
A dash means that nothing of the kind was planted, so nothing is known about it.

A sample is not every program. A row says that this kind of artifact is read, and
the lists under the table say what is known to go wrong.

| Stack | Artifact | Read | Encryption | Hashes and MACs | Signatures and their keys | Key exchange | Password and key derivation | TLS and SSH | Certificates | Private keys |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Go | Program for Linux on x86-64 | Yes | 5 of 5 | 5 of 5 | 5 of 6, 1 in part | 2 of 2 | 5 of 5 | – | – | – |
| Go | Program for Linux on ARM | Yes | 5 of 5 | 5 of 5 | 5 of 6, 1 in part | 2 of 2 | 5 of 5 | – | – | – |
| Go | Program that loads at any address (PIE) | Yes | 5 of 5 | 5 of 5 | 5 of 6, 1 in part | 2 of 2 | 5 of 5 | – | – | – |
| Go | Program for macOS on ARM | Yes | 5 of 5 | 5 of 5 | 5 of 6, 1 in part | 2 of 2 | 5 of 5 | – | – | – |
| Go | Program for Windows on x86-64 | Yes | 5 of 5 | 5 of 5 | 5 of 6, 1 in part | 2 of 2 | 5 of 5 | – | – | – |
| Go | TLS server | Yes | – | – | – | – | – | 1 of 1 | – | – |
| Go | Program without cryptography | Yes | – | – | – | – | – | – | – | – |
| Java | Jar | In part, and it says so | 6 of 6 | 7 of 7 | 6 of 6 | 1 of 1 | 1 of 1 | 1 of 1 | – | – |
| Java | Jar with its libraries merged in (shaded) | In part, and it says so | 6 of 6 | 7 of 8, 1 in part | 6 of 6 | 1 of 1 | 1 of 1 | 1 of 1 | – | – |
| Java | Jar with jars inside (Spring Boot) | In part, and it says so | 6 of 6 | 8 of 8 | 6 of 6 | 1 of 1 | 1 of 1 | 1 of 1 | – | – |
| Java | War | In part, and it says so | 6 of 6 | 8 of 8 | 6 of 6 | 1 of 1 | 1 of 1 | 1 of 1 | – | – |
| Java | Jar that keeps names in arrays | In part, and it says so | – | 6 of 6 | – | – | – | – | – | – |
| Java | Jar that puts names together | Yes | 3 of 3 | 2 of 2 | – | 1 of 1 | – | – | – | – |
| Java | Jar that puts names together, for Java 8 | Yes | 3 of 3 | 2 of 2 | – | 1 of 1 | – | – | – | – |
| Java | Jar without cryptography | Yes | – | – | – | – | – | – | – | – |
| .NET | Assembly | Yes | 7 of 7 | 4 of 4 | 3 of 3 | 1 of 1 | 2 of 2 | 1 of 1 | – | – |
| .NET | NuGet package | Yes | 7 of 7 | 4 of 4 | 3 of 3 | 1 of 1 | 2 of 2 | 1 of 1 | – | – |
| .NET | Single-file program | Yes | 7 of 7 | 4 of 4 | 3 of 3 | 1 of 1 | 2 of 2 | 1 of 1 | – | – |
| .NET | Assembly without cryptography | Yes | – | – | – | – | – | – | – | – |
| .NET Framework | Program for .NET Framework 2.0 | Yes | 6 of 6 | 7 of 7 | 3 of 3 | – | 2 of 2 | – | – | – |
| .NET Framework | Program for .NET Framework 4.8 | Yes | 6 of 6 | 8 of 8 | 4 of 4 | – | 2 of 2 | – | – | – |
| .NET Framework | Library in Visual Basic, with a cipher of its own | In part, and it says so | 2 of 2 | 1 of 1 | – | – | – | – | – | – |
| Certificates and keys | PEM, DER, OpenSSH, PKCS#12 and JKS files | In part, and it says so | – | – | – | – | – | – | 5 of 6 | 4 of 6, 1 in part |
| Container image | Go program, jar and certificate in gzip and zstd layers | In part, and it says so | 11 of 11 | 12 of 12 | 11 of 12, 1 in part | 3 of 3 | 6 of 6 | 1 of 1 | 1 of 1 | – |
| Node.js | npm package | Yes | 4 of 4 | 5 of 5 | 5 of 5 | 2 of 2 | 4 of 4 | 1 of 1 | – | – |
| Node.js | Program with its `node_modules` | Yes | 4 of 4 | 6 of 6 | 5 of 5 | 2 of 2 | 4 of 4 | 1 of 1 | – | – |
| Node.js | Bundle made by esbuild, minified | Yes | 4 of 4 | 5 of 6, 1 in part | 5 of 5 | 2 of 2 | 4 of 4 | 1 of 1 | – | – |
| Node.js | Bundle made by webpack, minified | Yes | 4 of 4 | 5 of 6, 1 in part | 5 of 5 | 2 of 2 | 4 of 4 | 1 of 1 | – | – |
| Node.js | TypeScript for browsers | Yes | 1 of 1 | 2 of 2 | 1 of 1 | – | 1 of 1 | – | – | – |
| Node.js | Bundle for browsers, minified | Yes | 1 of 1 | 2 of 2 | 1 of 1 | – | 1 of 1 | – | – | – |
| Node.js | Web page with a script | Yes | – | 1 of 1 | – | – | – | – | – | – |
| Node.js | Minified bundle with its source map | Yes | 1 of 1 | 2 of 2 | – | – | 1 of 1 | – | – | – |
| Node.js | Checkout of the source of that bundle | Yes | 1 of 1 | 2 of 2 | 1 of 1 | – | 1 of 1 | – | – | – |
| Node.js | npm package without cryptography | Yes | – | – | – | – | – | – | – | – |
| Python | Wheel | **No**, and it says so | – | 0 of 1 | – | – | – | – | – | – |
| Rust | Program for Linux on x86-64 | In part, and it says so | 3 of 3 | 4 of 6, 2 in part | 4 of 4 | 2 of 2 | 2 of 3 | – | – | – |
| Rust | Program for macOS on ARM | In part, and it says so | 2 of 3, 1 in part | 5 of 6, 1 in part | 4 of 4 | 2 of 2 | 2 of 3 | – | – | – |
| Rust | Program for Linux on ARM, without its names | In part, and it says so | 0 of 3, 3 in part | 0 of 6, 6 in part | 0 of 4, 4 in part | 0 of 2, 1 in part | 0 of 3, 2 in part | – | – | – |
| Rust | Program for Windows, without its names | In part, and it says so | 0 of 3, 3 in part | 0 of 6, 6 in part | 0 of 4, 4 in part | 0 of 2, 1 in part | 0 of 3, 1 in part | – | – | – |
| Rust | Program made as small as it can be, without its names | In part, and it says so | 0 of 3, 3 in part | 0 of 6, 6 in part | 0 of 4, 4 in part | 0 of 2, 1 in part | 0 of 3, 3 in part | – | – | – |
| Rust | Program that uses ring and rustls | In part, and it says so | 1 of 1 | 1 of 1 | 1 of 1 | – | – | 1 of 1 | – | – |
| Rust | Program without cryptography | In part, and it says so | – | – | – | – | – | – | – | – |
| C and C++ | Program for Linux that uses OpenSSL | **No**, and it says so | – | 0 of 1 | – | – | – | – | – | – |
| Helm and Kubernetes | Chart made by `helm package` | In part, and it says so | 5 of 5 | 3 of 3 | 3 of 3 | 2 of 2 | 1 of 1 | 1 of 1 | – | – |
| Helm and Kubernetes | Manifests, with a certificate in a Secret | Yes | 3 of 3 | 3 of 3 | 4 of 4 | 1 of 1 | – | 1 of 1 | 1 of 1 | 1 of 1 |
| Terraform | Plan as JSON | In part, and it says so | 2 of 2 | – | 3 of 3 | – | – | 1 of 1 | – | – |
| Terraform | Module | In part, and it says so | 2 of 2 | 1 of 1 | 4 of 4 | – | – | 1 of 1 | – | – |
| Dockerfiles | Dockerfile | In part, and it says so | 1 of 1 | 1 of 1 | 1 of 1 | 1 of 1 | – | 1 of 1 | – | – |
| Server settings | nginx | In part, and it says so | 4 of 4 | 3 of 3 | 1 of 1 | 1 of 1 | – | 1 of 1 | – | – |
| Server settings | OpenSSL | Yes | 4 of 4 | 4 of 4 | 5 of 5 | 1 of 1 | – | 1 of 1 | – | – |
| Server settings | OpenSSH | In part, and it says so | 2 of 2 | 4 of 4 | 3 of 3 | 3 of 3 | – | 1 of 1 | – | – |
| Shell | Script for Bash | In part, and it says so | 3 of 3 | 3 of 3 | 3 of 3 | – | 1 of 1 | 2 of 2 | – | – |
| SQL | Script for PostgreSQL | In part, and it says so | 1 of 1 | 4 of 4 | – | – | 2 of 2 | – | – | – |

## Not found

- CN=ec.example in store.p12. It is behind a password.
  In: Certificates and keys (PEM, DER, OpenSSH, PKCS#12 and JKS files).
- EC-P-256 private key in store.p12. It is behind a password.
  In: Certificates and keys (PEM, DER, OpenSSH, PKCS#12 and JKS files).
- MD5. Python is not read yet.
  In: Python (Wheel).
- PBKDF2. It was built into the code that uses it, and its name is gone.
  In: Rust (Program for Linux on x86-64); Rust (Program for macOS on ARM).
- HKDF. Nothing that is left tells it.
  In: Rust (Program for Linux on ARM, without its names); Rust (Program for Windows, without its names).
- X25519. Nothing that is left tells whether Curve25519 is used for this too, and the answer says so.
  In: Rust (Program for Linux on ARM, without its names); Rust (Program for Windows, without its names); Rust (Program made as small as it can be, without its names).
- PBKDF2. Nothing that is left tells it.
  In: Rust (Program for Windows, without its names).
- MD5. Native code is not read yet.
  In: C and C++ (Program for Linux that uses OpenSSL).

## Found in part

- ML-DSA-65 is reported as ML-DSA. The size is not told.
  In: Go (Program for Linux on x86-64); Go (Program for Linux on ARM); Go (Program that loads at any address (PIE)); Go (Program for macOS on ARM); Go (Program for Windows on x86-64).
- SHA-384 is reported as SHA-384. A library's call is taken for the program's own.
  In: Java (Jar with its libraries merged in (shaded)).
- RSA-3072 private key in locked.key is reported as Encrypted private key. What is behind a password can't be told.
  In: Certificates and keys (PEM, DER, OpenSSH, PKCS#12 and JKS files).
- ML-DSA-65 in server is reported as ML-DSA. The size is not told.
  In: Container image (Go program, jar and certificate in gzip and zstd layers).
- SHA3-256 is reported as SHA3-256. A library's call is taken for the program's own.
  In: Node.js (Bundle made by esbuild, minified); Node.js (Bundle made by webpack, minified).
- HMAC-SHA-256 is reported as HMAC. Which size of it, or which digest it is used with, was built into its caller.
  In: Rust (Program for Linux on x86-64).
- SHA3-256 is reported as SHA-3. Which size of it, or which digest it is used with, was built into its caller.
  In: Rust (Program for Linux on x86-64); Rust (Program for macOS on ARM).
- AES-GCM-256 is reported as AES-GCM. Which size of it, or which digest it is used with, was built into its caller.
  In: Rust (Program for macOS on ARM).
- 3DES-CBC is reported as DES. Only that it is there, and not in which size or mode, since no names are left.
  In: Rust (Program for Linux on ARM, without its names); Rust (Program for Windows, without its names); Rust (Program made as small as it can be, without its names).
- AES-GCM-256 is reported as AES. Only that it is there, and not in which size or mode, since no names are left.
  In: Rust (Program for Linux on ARM, without its names); Rust (Program for Windows, without its names); Rust (Program made as small as it can be, without its names).
- Argon2 is reported as Argon2. Only that it is there, since no names are left to say who uses it.
  In: Rust (Program for Linux on ARM, without its names); Rust (Program for Windows, without its names); Rust (Program made as small as it can be, without its names).
- BLAKE3 is reported as BLAKE3. Only that it is there, since no names are left to say who uses it.
  In: Rust (Program for Linux on ARM, without its names); Rust (Program for Windows, without its names); Rust (Program made as small as it can be, without its names).
- ChaCha20-Poly1305 is reported as ChaCha. Only that it is there, and not in which size or mode, since no names are left.
  In: Rust (Program for Linux on ARM, without its names).
- ECDSA-P-256 is reported as ECDSA. Only that it is there, and not in which size or mode, since no names are left.
  In: Rust (Program for Linux on ARM, without its names); Rust (Program for Windows, without its names); Rust (Program made as small as it can be, without its names).
- Ed25519 is reported as Ed25519. Only that it is there, since no names are left to say who uses it.
  In: Rust (Program for Linux on ARM, without its names); Rust (Program for Windows, without its names); Rust (Program made as small as it can be, without its names).
- HMAC-SHA-256 is reported as HMAC. Only that it is there, and not in which size or mode, since no names are left.
  In: Rust (Program for Linux on ARM, without its names); Rust (Program for Windows, without its names); Rust (Program made as small as it can be, without its names).
- MD5 is reported as MD5. Only that it is there, since no names are left to say who uses it.
  In: Rust (Program for Linux on ARM, without its names); Rust (Program for Windows, without its names); Rust (Program made as small as it can be, without its names).
- ML-KEM-768 is reported as ML-KEM. Only that it is there, and not in which size or mode, since no names are left.
  In: Rust (Program for Linux on ARM, without its names); Rust (Program for Windows, without its names); Rust (Program made as small as it can be, without its names).
- PBKDF2 is reported as PBKDF2. Only that it is there, since no names are left to say who uses it.
  In: Rust (Program for Linux on ARM, without its names); Rust (Program made as small as it can be, without its names).
- RSA-2048 is reported as RSASSA-PSS. Only that it is there, and not in which size or mode, since no names are left.
  In: Rust (Program for Linux on ARM, without its names); Rust (Program for Windows, without its names); Rust (Program made as small as it can be, without its names).
- RSASSA-PSS is reported as RSASSA-PSS. Only that it is there, since no names are left to say who uses it.
  In: Rust (Program for Linux on ARM, without its names); Rust (Program for Windows, without its names); Rust (Program made as small as it can be, without its names).
- SHA-1 is reported as SHA-1. Only that it is there, since no names are left to say who uses it.
  In: Rust (Program for Linux on ARM, without its names); Rust (Program for Windows, without its names); Rust (Program made as small as it can be, without its names).
- SHA-256 is reported as SHA-256. Only that it is there, since no names are left to say who uses it.
  In: Rust (Program for Linux on ARM, without its names); Rust (Program for Windows, without its names); Rust (Program made as small as it can be, without its names).
- SHA3-256 is reported as SHA-3. Only that it is there, and not in which size or mode, since no names are left.
  In: Rust (Program for Linux on ARM, without its names); Rust (Program for Windows, without its names); Rust (Program made as small as it can be, without its names).
- ChaCha20-Poly1305 is reported as ChaCha20-Poly1305. Only that it is there, since no names are left to say who uses it.
  In: Rust (Program for Windows, without its names); Rust (Program made as small as it can be, without its names).
- HKDF is reported as HKDF. Only that it is there, since no names are left to say who uses it.
  In: Rust (Program made as small as it can be, without its names).

## False alarms

None in these artifacts. Algorithms that are only present, such as those that
Go's TLS brings with it, are marked as `linked` or `library-name`, and they are
not counted as used.

## What is still to come

Everything that this tool is meant to read. *Started* means that a row in the
table at the top shows some of it, and for source, that a program was planted
both as written and as built. What isn't there yet is reported as not
read. How source is joined to what ships is in [docs/source.md](docs/source.md).

### Languages

| What | Shipped as | Artifact | Source |
| --- | --- | --- | --- |
| Go | Programs | **Started** | **Started** |
| Java | Classes, jar, war, ear | **Started** | Not yet |
| Kotlin, Scala, Groovy, Clojure | The same as Java's, but not tested | Not yet | Not yet |
| C#, F#, Visual Basic | Assemblies, NuGet packages, single-file programs | **Started** | Not yet |
| Classic .NET Framework (C#, Visual Basic, ASP.NET) | Assemblies, programs, web.config | **Started** | Not yet |
| .NET and Java compiled ahead (Native AOT, GraalVM) | Native programs | Not yet | – |
| JavaScript, TypeScript | npm packages, bundles, Electron, Deno and Bun programs | **Started** | **Started** |
| Python | Wheels, sdists, zipapps, PyInstaller programs | Not yet | Not yet |
| Rust | Programs, libraries, crates | **Started** | Not yet |
| C, C++ | Programs, libraries, archives | Not yet | Not yet |
| Swift, Objective-C | Programs, libraries, frameworks | Not yet | Not yet |
| Zig | Programs, libraries | Not yet | Not yet |
| PHP | Composer packages, phar | Not yet | Not yet |
| Ruby | Gems | Not yet | Not yet |
| Dart, Flutter | Compiled apps, snapshots | Not yet | Not yet |
| Elixir, Erlang | BEAM files, releases, Hex packages | Not yet | Not yet |
| Haskell, OCaml, Nim, Crystal, D, Ada | Native programs | Not yet | Not yet |
| Perl, Lua, R, Julia | Packages | Not yet | Not yet |
| WebAssembly | Modules and components | Not yet | – |
| Solidity | Contracts | Not yet | Not yet |
| COBOL | Programs | Not yet | Not yet |
| Shell | – | – | **Started** |
| PowerShell, batch files | – | – | Not yet |
| SQL | – | – | **Started** |

### Packages and apps

| What | Shipped as | Artifact | Source |
| --- | --- | --- | --- |
| Container images | Docker and OCI archives | **Started** | – |
| Linux packages | deb, rpm, apk, Arch | Not yet | – |
| Linux apps | AppImage, Snap, Flatpak | Not yet | – |
| Windows apps | exe installers, msi, msix, drivers | Not yet | – |
| Mac apps | app, dmg, pkg | Not yet | – |
| Android apps | apk, aab, aar | Not yet | – |
| iOS apps | ipa, xcframework | Not yet | – |
| Browser and editor extensions | crx, xpi, vsix | Not yet | – |
| Serverless functions | zip, layers | Not yet | – |
| Disk images and firmware | iso, squashfs, qcow2, UEFI | Not yet | – |
| Models and notebooks | ONNX, pickle, ipynb | Not yet | – |

### Settings and keys

| What | Shipped as | Artifact | Source |
| --- | --- | --- | --- |
| Certificates and keys | PEM, DER, OpenSSH, PKCS#12, JKS | **Started** | – |
| Helm charts, Kubernetes | Charts, manifests | **Started** | **Started** |
| Terraform, OpenTofu | Plans, modules | **Started** | **Started** |
| Pulumi, CloudFormation, Bicep | Templates | Not yet | Not yet |
| Ansible, Chef, Puppet | – | – | Not yet |
| Dockerfiles | – | – | **Started** |
| Build and CI files | – | – | Not yet |
| Settings of nginx, OpenSSL and SSH | Files | **Started** | **Started** |
| Settings of Apache, HAProxy, Envoy, Java and IIS | Files | Not yet | Not yet |

## Known limits

These go beyond single artifacts, and the answer doesn't name them each time.

- Files packed inside a program, such as Go's `embed` or assemblies in the
  resources of a .NET assembly, are not opened. A zip in one is reported.
- A tar that ends exactly between two of its files looks like a whole one,
  since some programs write them without an end.
- Libraries that a program loads when it runs, and that are not in the
  artifact, are not looked for.
- JavaScript is followed inside each file. A name that one file hands to
  another is reported as chosen when the program runs, and an address that
  begins with `https:` is not reported as a use of TLS.
- JavaScript that a page or program puts into a `Blob` to run it as a worker is
  not read.
- An algorithm that a program has its own code for, instead of asking a known
  library for it, is not recognised.
- A name that Java code puts into a field by reflection, by the field's name,
  is not seen.
- A name that others give to a public method of a Java library is not known, and
  only the names that are given inside the artifact are listed.
- A program put behind the end of a picture is taken for a part of the picture.
- The small program that starts a .NET one is known by what it says of itself.
  Whether its own native code was changed is not looked at.
