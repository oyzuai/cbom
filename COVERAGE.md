# What this tool can find

This file is written by the tests (`UPDATE_COVERAGE=1 cargo test --test corpus`).
Each row is a real artifact in `tests/corpus/built`, with cryptography planted in
it on purpose. A cell says how much of it is found with everything that was
planted: the algorithm, its mode, its key size or curve, and whose code uses it.
A dash means that nothing of the kind was planted, so nothing is known about it.

A sample is not every program. A row says that this kind of artifact is read, and
the lists under the table say what is known to go wrong.

| Stack | Artifact | Read | Encryption | Hashes and MACs | Signatures and their keys | Key exchange | Password and key derivation | TLS and SSH | Certificates | Private and secret keys | Generators used for secrets |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| F# | Source of the portable PDB hash fixture | In part, and it says so | – | 1 of 1 | – | – | – | – | – | – | – |
| Solidity | Contract with built-in digests | Yes | – | 3 of 3 | – | – | – | – | – | – | – |
| Zig | Source with standard library aliases | Yes | 1 of 1 | 1 of 1 | 1 of 1 | 1 of 1 | 1 of 1 | – | – | – | – |
| Zig | Zig 0.17.1 Linux executable with function names | In part, and it says so | 1 of 1 | 1 of 1 | 1 of 1 | 1 of 1 | 1 of 1 | – | – | – | – |
| DNSSEC | Zone | Yes | – | 4 of 4 | 4 of 4 | – | – | 1 of 1 | – | – | – |
| DNSSEC | Unsigned zone | Yes | – | – | – | – | – | – | – | – | – |
| DNSSEC | BIND key | Yes | – | 1 of 1 | – | – | – | – | – | 1 of 1 | – |
| DNSSEC | BIND without keys | Yes | – | – | – | – | – | – | – | – | – |
| Linux kernel cryptography | x86-64 ELF module with direct allocator relocations | In part, and it says so | 1 of 1 | 1 of 1 | – | – | – | – | – | – | – |
| Linux kernel cryptography | C, C++, Rust, Go and Python sources using AF_ALG | Yes | 4 of 4 | 2 of 2 | – | – | – | – | – | – | – |
| Linux kernel cryptography | Sources using ordinary socket addresses | Yes | – | – | – | – | – | – | – | – | – |
| Rust | Source with password stretching calls and parameter constructors | Yes | – | 1 of 1 | – | – | 4 of 4 | – | – | – | – |
| Rust | Source with an unrelated numeric return | Yes | – | – | – | – | – | – | – | – | – |
| Ruby | Source with OpenSSL KDF arguments and bcrypt cost | Yes | – | 1 of 1 | – | – | 4 of 4 | – | – | – | – |
| Ruby | Source with an unrelated function | Yes | – | – | – | – | – | – | – | – | – |
| PHP | Source with bcrypt and Argon2 work options | Yes | – | – | – | – | 2 of 2 | – | – | – | – |
| PHP | Source with an unrelated function | Yes | – | – | – | – | – | – | – | – | – |
| Server settings | Stored password schemes with synthetic fields made from made-up words | Yes | – | 1 of 1 | – | – | 2 of 2 | – | – | – | – |
| Server settings | Password file with a locked account | Yes | – | – | – | – | – | – | – | – | – |
| C and C++ | Source calling OpenSSL PBKDF2 | Yes | – | 1 of 1 | – | – | 1 of 1 | – | – | – | – |
| C and C++ | Source with an unrelated numeric return | Yes | – | – | – | – | – | – | – | – | – |
| Go | Source with PBKDF2, scrypt, Argon2 and bcrypt arguments | Yes | – | 1 of 1 | – | – | 4 of 4 | – | – | – | – |
| Go | Source with an unrelated number | Yes | – | – | – | – | – | – | – | – | – |
| C# | Source with PBKDF2 constructors | Yes | – | – | – | – | 1 of 1 | – | – | – | – |
| C# | Source with an unrelated numeric return | Yes | – | – | – | – | – | – | – | – | – |
| Ruby | Argon2 gem options and calibrated or explicit scrypt work | Yes | – | – | – | – | 2 of 2 | – | – | – | – |
| Node.js | Noble PBKDF2, scrypt and Argon2 calls with work options | Yes | – | 2 of 2 | – | – | 3 of 3 | – | – | – | – |
| Java settings | Tomcat credentials configuration with a PBKDF2 algorithm and iterations | Yes | – | – | – | – | 1 of 1 | – | – | – | – |
| Framework password hashing in .NET | Identity options and BCrypt.Net work factors in C# | Yes | – | – | – | – | 2 of 2 | – | – | – | – |
| Bouncy Castle password hashing | JVM password generators and Argon2 builder methods in source | Yes | – | – | – | – | 3 of 3 | – | – | – | – |
| Spring password encoders | Spring password encoders and a SecretKeyFactory field | Yes | – | 1 of 1 | – | – | 7 of 7 | – | – | – | – |
| Spring password encoders | Spring password encoders invoked from Kotlin | Yes | – | – | – | – | 2 of 2 | – | – | – | – |
| Spring password encoders | Published Spring Security 6.4.2 factory class invoking named presets | In part, and it says so | – | – | – | – | 5 of 5 | – | – | – | – |
| Java | Locally declared lookalikes of password hashing types | Yes | – | – | – | – | – | – | – | – | – |
| Java | Source with PBKDF2 key specifications | Yes | – | 1 of 1 | – | – | 1 of 1 | – | – | – | – |
| Java | Classes with PBKDF2 key specifications | Yes | – | 1 of 1 | – | – | 1 of 1 | – | – | – | – |
| .NET | Assembly with PBKDF2 constructors | Yes | – | – | – | – | 1 of 1 | – | – | – | – |
| Java | Source with unrelated calls taking numbers | Yes | – | – | – | – | – | – | – | – | – |
| Node.js | Source with PBKDF2 iterations and scrypt and Argon2 options | Yes | – | 1 of 1 | – | – | 3 of 3 | – | – | – | – |
| Node.js | Source with unrelated calls taking numbers | Yes | – | – | – | – | – | – | – | – | – |
| Python | Source with PBKDF2 iterations and scrypt parameters | Yes | – | 1 of 1 | – | – | 2 of 2 | – | – | – | – |
| Python | Source with unrelated calls taking numbers | Yes | – | – | – | – | – | – | – | – | – |
| Browser and editor extensions | CRX2, RSA/SHA-1 header and minified Web Crypto without a source map | Yes | – | 2 of 2 | 2 of 2 | – | – | – | – | – | – |
| Browser and editor extensions | CRX3, RSA/SHA-256 and P-256/SHA-256 proofs and minified Web Crypto | Yes | – | 3 of 3 | 4 of 4 | – | – | – | – | – | – |
| Browser and editor extensions | Unsigned CRX3 fixture with a clean payload | In part, and it says so | – | – | – | – | – | – | – | – | – |
| Browser and editor extensions | Firefox XPI, PKCS #7 and COSE in META-INF and minified Web Crypto | Yes | – | 4 of 4 | 5 of 5 | – | – | – | 2 of 2 | – | – |
| Browser and editor extensions | Unsigned Firefox XPI without cryptography | Yes | – | – | – | – | – | – | – | – | – |
| Browser and editor extensions | VS Code VSIX, .signature.p7s and minified Web Crypto | Yes | – | 3 of 3 | 2 of 2 | – | – | – | 1 of 1 | – | – |
| Browser and editor extensions | Unsigned VS Code VSIX without cryptography | Yes | – | – | – | – | – | – | – | – | – |
| Serverless functions | AWS Lambda deployment ZIP with a Node.js handler | Yes | – | 1 of 1 | – | – | – | – | – | – | – |
| Serverless functions | AWS Lambda deployment ZIP without cryptography | Yes | – | – | – | – | – | – | – | – | – |
| Serverless functions | AWS Lambda layer ZIP with a module under python/ | Yes | – | 1 of 1 | – | – | – | – | – | – | – |
| Serverless functions | AWS Lambda layer ZIP without cryptography | Yes | – | – | – | – | – | – | – | – | – |
| Go | Program for Linux on x86-64 | Yes | 5 of 5 | 5 of 5 | 5 of 6, 1 in part | 2 of 2 | 5 of 5 | – | – | – | – |
| Go | Program for Linux on ARM | Yes | 5 of 5 | 5 of 5 | 5 of 6, 1 in part | 2 of 2 | 5 of 5 | – | – | – | – |
| Go | Program that loads at any address (PIE) | Yes | 5 of 5 | 5 of 5 | 5 of 6, 1 in part | 2 of 2 | 5 of 5 | – | – | – | – |
| Go | Program for macOS on ARM | Yes | 5 of 5 | 5 of 5 | 5 of 6, 1 in part | 2 of 2 | 5 of 5 | – | – | – | – |
| Go | Program for Windows on x86-64 | Yes | 5 of 5 | 5 of 5 | 5 of 6, 1 in part | 2 of 2 | 5 of 5 | – | – | – | – |
| Go | TLS server with Go 1.27.5 build information | Yes | – | – | – | – | – | 1 of 1 | – | – | – |
| Go | TLS client | In part, and it says so | – | – | – | – | – | 1 of 1 | – | – | – |
| Go | TLS client for Linux on ARM | In part, and it says so | – | – | – | – | – | 1 of 1 | – | – | – |
| Go | Program without cryptography | Yes | – | – | – | – | – | – | – | – | – |
| Go | Source with digest wrappers | Yes | – | 4 of 4 | – | – | – | – | – | – | – |
| Go | Source with ordinary wrappers | Yes | – | – | – | – | – | – | – | – | – |
| Java | Jar that starts other programs | Yes | 1 of 1 | 6 of 6 | 1 of 1 | – | 1 of 1 | – | – | – | – |
| Java | Jar with algorithms of its own | Yes | 2 of 2 | 5 of 5 | 1 of 1 | 1 of 1 | 3 of 3 | – | – | – | – |
| Java | Jar that puts its commands together in several methods | In part, and it says so | – | 1 of 1 | – | – | – | – | – | – | – |
| C# | Aliased, static-imported and qualified calls of external libraries | In part, and it says so | – | – | – | – | 1 of 1 | – | – | – | – |
| Third-party .NET cryptography calls | Compiler-built assembly calling the BCrypt package | Yes | – | – | – | – | 1 of 1 | – | – | – | – |
| C# | A checkout calls its own type in a cryptography-named namespace | Yes | – | – | – | – | – | – | – | – | – |
| Newer algorithms in Java and Kotlin | Java factories and Bouncy Castle parameter constants | Yes | – | – | 3 of 3 | 2 of 2 | – | – | – | – | – |
| Newer algorithms in Java and Kotlin | Aliased factory and Bouncy Castle and AndroidX parameter constants | Yes | 1 of 1 | – | 1 of 1 | 1 of 1 | – | – | – | – | – |
| Newer algorithms in Java and Kotlin | Unrelated local factories and constants | Yes | – | – | – | – | – | – | – | – | – |
| Java | Source with password, SSH and unlisted library imports | In part, and it says so | – | 1 of 1 | – | – | 1 of 1 | 1 of 1 | – | – | – |
| Kotlin | Source with password, sodium and unlisted library imports | In part, and it says so | – | 1 of 1 | – | – | 1 of 1 | – | – | – | – |
| Java | Calls of password and SSH libraries that are elsewhere | Yes | – | 1 of 1 | – | – | 1 of 1 | 1 of 1 | – | – | – |
| Kotlin | Calls of password and sodium libraries that are elsewhere | Yes | – | 1 of 1 | – | – | 1 of 1 | – | – | – | – |
| Java | Source with Tink parameters and a Bouncy Castle parser | In part, and it says so | 2 of 2 | 1 of 1 | – | – | – | – | – | – | – |
| Java | Tink parameters and a Bouncy Castle parser that are elsewhere | In part, and it says so | 2 of 2 | 1 of 1 | – | – | – | – | – | – | – |
| Java | Java and Kotlin source with a class from the same project | Yes | – | – | – | – | – | – | – | – | – |
| Java | Jar that leaves it to libraries beside it | In part, and it says so | 1 of 1 | 8 of 8 | 1 of 1 | – | – | – | – | – | – |
| Java | TLS client | In part, and it says so | – | – | – | – | – | 1 of 1 | – | – | – |
| Java | Jar | In part, and it says so | 6 of 6 | 7 of 7 | 6 of 6 | 1 of 1 | 1 of 1 | 1 of 1 | – | – | – |
| Java | Jar with its libraries merged in (shaded) | In part, and it says so | 6 of 6 | 7 of 8, 1 in part | 6 of 6 | 1 of 1 | 1 of 1 | 1 of 1 | – | – | – |
| Java | Jar with jars inside (Spring Boot) | In part, and it says so | 6 of 6 | 8 of 8 | 6 of 6 | 1 of 1 | 1 of 1 | 1 of 1 | – | – | – |
| Java | War | In part, and it says so | 6 of 6 | 8 of 8 | 6 of 6 | 1 of 1 | 1 of 1 | 1 of 1 | – | – | – |
| Java | Jar that keeps names in arrays | In part, and it says so | – | 6 of 6 | – | – | – | – | – | – | – |
| Java | Jar that puts names together | Yes | 3 of 3 | 2 of 2 | – | 1 of 1 | – | – | – | – | – |
| Java | Jar that puts names together, for Java 8 | Yes | 3 of 3 | 2 of 2 | – | 1 of 1 | – | – | – | – | – |
| Java | Jar without cryptography | Yes | – | – | – | – | – | – | – | – | – |
| Clojure | Jar with Clojure source only | Yes | – | 1 of 1 | – | – | – | – | – | – | – |
| Groovy | Groovy 2.5.23 JCA factory | In part, and it says so | 0 of 1 | – | – | – | – | – | – | – | – |
| Groovy | Groovy 2.5.23 curve constructor | In part, and it says so | – | – | 0 of 1 | – | – | – | – | – | – |
| Groovy | Groovy 2.5.23 digest extension | In part, and it says so | – | 0 of 1 | – | – | – | – | – | – | – |
| Groovy | Groovy 2.5.23 interpolated cipher name | In part, and it says so | 0 of 1 | – | – | – | – | – | – | – | – |
| Groovy | Groovy 2.5.23 TLS protocol property | In part, and it says so | – | – | – | – | – | 1 of 1 | – | – | – |
| Groovy | Groovy 2.5.23 nested classes, which the compiler gives forwarding methods | Yes | – | – | – | – | – | – | – | – | – |
| Groovy | Clean Groovy 2.5.23 jar | Yes | – | – | – | – | – | – | – | – | – |
| Groovy | Groovy 2.5.23 URL text property | In part, and it says so | – | – | – | – | – | 0 of 1 | – | – | – |
| Groovy | Groovy 3.0.22 JCA factory | In part, and it says so | 0 of 1 | – | – | – | – | – | – | – | – |
| Groovy | Groovy 3.0.22 curve constructor | In part, and it says so | – | – | 0 of 1 | – | – | – | – | – | – |
| Groovy | Groovy 3.0.22 digest extension | In part, and it says so | – | 0 of 1 | – | – | – | – | – | – | – |
| Groovy | Groovy 3.0.22 interpolated cipher name | In part, and it says so | 0 of 1 | – | – | – | – | – | – | – | – |
| Groovy | Groovy 3.0.22 TLS protocol property | In part, and it says so | – | – | – | – | – | 1 of 1 | – | – | – |
| Groovy | Groovy 3.0.22 nested classes, which the compiler gives forwarding methods | Yes | – | – | – | – | – | – | – | – | – |
| Groovy | Clean Groovy 3.0.22 jar | Yes | – | – | – | – | – | – | – | – | – |
| Groovy | Groovy 4.0.24 JCA factory | Yes | 1 of 1 | – | – | – | – | – | – | – | – |
| Groovy | Groovy 4.0.24 curve constructor | Yes | – | – | 1 of 1 | – | – | – | – | – | – |
| Groovy | Groovy 4.0.24 digest extension | Yes | – | 1 of 1 | – | – | – | – | – | – | – |
| Groovy | Groovy 4.0.24 interpolated cipher name | Yes | 1 of 1 | – | – | – | – | – | – | – | – |
| Groovy | Groovy 4.0.24 TLS protocol property | In part, and it says so | – | – | – | – | – | 1 of 1 | – | – | – |
| Groovy | Groovy 4.0.24 nested classes, which the compiler gives forwarding methods | Yes | – | – | – | – | – | – | – | – | – |
| Groovy | Clean Groovy 4.0.24 jar | Yes | – | – | – | – | – | – | – | – | – |
| Groovy | Groovy 4.0.24 chained message digest | Yes | – | 1 of 1 | – | – | – | – | – | – | – |
| Groovy | Groovy 4.0.24 computed method name | In part, and it says so | 0 of 1 | – | – | – | – | – | – | – | – |
| Groovy | Groovy 4.0.24 method pointer | In part, and it says so | 0 of 1 | – | – | – | – | – | – | – | – |
| Groovy | Groovy 4.0.24 closure delegation | In part, and it says so | 0 of 1 | – | – | – | – | – | – | – | – |
| Groovy | Groovy 4.0.24 untyped protocol property | In part, and it says so | – | – | – | – | – | 0 of 1 | – | – | – |
| Groovy | Groovy 4.0.24 URL text property | Yes | – | – | – | – | – | 1 of 1 | – | – | – |
| Groovy | Groovy 4.0.24 text converted to a URL | Yes | – | – | – | – | – | 1 of 1 | – | – | – |
| Groovy | Groovy 4.0.24 command extension | Yes | – | 1 of 1 | – | – | – | – | – | – | – |
| Groovy | Groovy 3.0.22 JCA factory with invokedynamic | Yes | 1 of 1 | – | – | – | – | – | – | – | – |
| Groovy | Groovy 4 ordinary dynamic calls | In part, and it says so | – | – | – | – | – | – | – | – | – |
| Clojure | Clojure 1.12.0 JCA factory | Yes | 1 of 1 | – | – | – | – | – | – | – | – |
| Clojure | Clojure 1.12.0 JCA factory reached through a Var | In part, and it says so | 0 of 1 | – | – | – | – | – | – | – | – |
| Clojure | Clojure 1.12.0 constructor with a runtime curve | In part, and it says so | – | – | – | – | – | – | – | – | – |
| Clojure | Clojure 1.12.0 reflective instance method | In part, and it says so | – | – | – | – | – | 0 of 1 | – | – | – |
| Clojure | Clojure 1.12.0 reflective field assignment | In part, and it says so | – | – | – | – | – | – | – | – | – |
| Clojure | Clojure 1.12.0 reflective factory with an unknown receiver | In part, and it says so | 0 of 1 | – | – | – | – | – | – | – | – |
| Clojure | Clojure 1.12.0 clean reflective getter | Yes | – | – | – | – | – | – | – | – | – |
| Scala | Scala 2.13.15 JCA factory | Yes | 1 of 1 | – | – | – | – | – | – | – | – |
| Scala | Scala 2.13.15 interpolated cipher name | In part, and it says so | 0 of 1 | – | – | – | – | – | – | – | – |
| Scala | Scala 2.13.15 mapped JCA factory | In part, and it says so | 0 of 1 | – | – | – | – | – | – | – | – |
| Scala | Scala 2.13.15 lazy value | Yes | 1 of 1 | – | – | – | – | – | – | – | – |
| Scala | Scala 2.13.15 structural method lookup | In part, and it says so | – | – | – | – | – | 0 of 1 | – | – | – |
| Scala | Scala 2.13.15 clean compiled class | Yes | – | – | – | – | – | – | – | – | – |
| .NET | Assembly | In part, and it says so | 7 of 7 | 4 of 4 | 3 of 3 | 1 of 1 | 2 of 2 | 1 of 1 | – | – | – |
| .NET | NuGet package | In part, and it says so | 7 of 7 | 4 of 4 | 3 of 3 | 1 of 1 | 2 of 2 | 1 of 1 | – | – | – |
| .NET | Single-file program | In part, and it says so | 7 of 7 | 4 of 4 | 3 of 3 | 1 of 1 | 2 of 2 | 1 of 1 | – | – | – |
| .NET | Assembly without cryptography | Yes | – | – | – | – | – | – | – | – | – |
| .NET | Assembly with algorithms of its own | Yes | 2 of 2 | 5 of 5 | 1 of 1 | 1 of 1 | 3 of 3 | – | – | – | – |
| .NET | Assembly that starts other programs | Yes | 1 of 1 | 11 of 11 | 1 of 1 | – | 1 of 1 | – | – | – | – |
| .NET | Assembly that hands on what starts a program | In part, and it says so | – | 4 of 4 | – | – | – | – | – | – | – |
| .NET Framework | Program for .NET Framework 2.0 | Yes | 6 of 6 | 7 of 7 | 3 of 3 | – | 2 of 2 | – | – | – | – |
| .NET Framework | Program for .NET Framework 4.8 | Yes | 6 of 6 | 8 of 8 | 4 of 4 | – | 2 of 2 | – | – | – | – |
| .NET | TLS client | In part, and it says so | – | – | – | – | – | 1 of 1 | – | – | – |
| Visual Basic and ASP.NET pages | Visual Basic project, Web Forms and Razor source | Yes | 2 of 2 | 9 of 9 | – | – | – | – | – | – | – |
| Visual Basic and ASP.NET pages | Visual Basic project, Web Forms and Razor without cryptography | Yes | – | – | – | – | – | – | – | – | – |
| ASP.NET Web Forms | Precompiled pages, controls and handlers for .NET Framework 4.8.1 | Yes | – | 3 of 3 | – | – | – | – | – | – | – |
| .NET Framework | Library in Visual Basic, with a cipher of its own | In part, and it says so | 2 of 2 | 1 of 1 | – | – | – | – | – | – | – |
| Certificates and keys | Repeated and distinct keys, a matching certificate, and public-only exports | Yes | – | – | – | – | – | – | 1 of 1 | 11 of 11 | – |
| Certificates and keys | ZIP without keys or certificates | Yes | – | – | – | – | – | – | – | – | – |
| Certificates and keys | Curl CA Extract certificate and sshj's PuTTYgen test key | Yes | – | – | – | – | – | – | 1 of 1 | 1 of 1 | – |
| Chrome P-256 plan | X.509 DER certificates | Yes | – | – | – | – | – | – | 12 of 12 | – | – |
| Certificates and keys | PEM, DER, OpenSSH, PKCS#12 and JKS files | In part, and it says so | – | – | – | – | – | – | 5 of 6 | 4 of 6, 1 in part | – |
| Container image | Go program, jar and certificate in gzip and zstd layers | In part, and it says so | 11 of 11 | 12 of 12 | 11 of 12, 1 in part | 3 of 3 | 6 of 6 | 1 of 1 | 1 of 1 | – | – |
| Container image | C programs in a base image and in a layer on it | In part, and it says so | 2 of 2 | 4 of 5, 1 in part | 2 of 2 | 1 of 1 | 0 of 1, 1 in part | 1 of 1 | – | – | – |
| Linux packages | deb | In part, and it says so | 13 of 13 | 11 of 11 | 9 of 9 | 2 of 2 | 3 of 3 | 2 of 2 | 1 of 1 | – | – |
| Linux packages | rpm | In part, and it says so | 13 of 13 | 11 of 11 | 9 of 9 | 2 of 2 | 3 of 3 | 2 of 2 | 1 of 1 | – | – |
| Linux packages | rpm compressed with bzip2 | In part, and it says so | 13 of 13 | 11 of 11 | 9 of 9 | 2 of 2 | 3 of 3 | 2 of 2 | 1 of 1 | – | – |
| Linux packages | apk | In part, and it says so | 13 of 13 | 11 of 11 | 9 of 9 | 2 of 2 | 3 of 3 | 2 of 2 | 1 of 1 | – | – |
| Linux packages | Arch package | In part, and it says so | 13 of 13 | 11 of 11 | 9 of 9 | 2 of 2 | 3 of 3 | 2 of 2 | 1 of 1 | – | – |
| Linux apps | AppImage | In part, and it says so | 13 of 13 | 11 of 11 | 9 of 9 | 2 of 2 | 3 of 3 | 2 of 2 | 1 of 1 | – | – |
| Linux apps | Snap | In part, and it says so | 13 of 13 | 11 of 11 | 9 of 9 | 2 of 2 | 3 of 3 | 2 of 2 | 1 of 1 | – | – |
| Linux apps | Flatpak in one file | In part, and it says so | 13 of 13 | 11 of 11 | 9 of 9 | 2 of 2 | 3 of 3 | 2 of 2 | 1 of 1 | – | – |
| Windows apps | msi, with a script in its tables | In part, and it says so | 13 of 13 | 11 of 11 | 9 of 9 | 2 of 2 | 3 of 3 | 2 of 2 | 1 of 1 | – | – |
| Windows apps | Installer made by NSIS | In part, and it says so | 13 of 13 | 11 of 11 | 9 of 9 | 2 of 2 | 3 of 3 | 2 of 2 | 1 of 1 | – | – |
| Windows apps | Program that unpacks itself (7-Zip) | In part, and it says so | 13 of 13 | 11 of 11 | 9 of 9 | 2 of 2 | 3 of 3 | 2 of 2 | 1 of 1 | – | – |
| Windows apps | Program with cabinets in it and behind it | In part, and it says so | 13 of 13 | 11 of 11 | 9 of 9 | 2 of 2 | 3 of 3 | 2 of 2 | 1 of 1 | – | – |
| Mac | pkg, with an install script and its signature | In part, and it says so | 13 of 13 | 11 of 11 | 9 of 9 | 2 of 2 | 3 of 3 | 2 of 2 | 1 of 1 | – | – |
| Mac | dmg with HFS+, compressed with zlib | In part, and it says so | 13 of 13 | 11 of 11 | 9 of 9 | 2 of 2 | 3 of 3 | 2 of 2 | 1 of 1 | – | – |
| Mac | dmg with APFS, compressed with LZFSE | In part, and it says so | 13 of 13 | 11 of 11 | 9 of 9 | 2 of 2 | 3 of 3 | 2 of 2 | 1 of 1 | – | – |
| Disk images and firmware | What Linux starts from (initramfs) | In part, and it says so | 13 of 13 | 11 of 11 | 9 of 9 | 2 of 2 | 3 of 3 | 2 of 2 | 1 of 1 | – | – |
| Disk images and firmware | CD image (iso) | In part, and it says so | 13 of 13 | 11 of 11 | 9 of 9 | 2 of 2 | 3 of 3 | 2 of 2 | 1 of 1 | – | – |
| Disk images and firmware | Disk of a virtual machine (qcow2), with FAT and ext4 | In part, and it says so | 13 of 13 | 11 of 11 | 9 of 9 | 2 of 2 | 3 of 3 | 2 of 2 | 1 of 1 | – | – |
| Disk images and firmware | Disk of a virtual machine (vmdk), with ext2, FAT and SquashFS | In part, and it says so | 13 of 13 | 11 of 11 | 9 of 9 | 2 of 2 | 3 of 3 | 2 of 2 | 1 of 1 | – | – |
| Node.js | npm package | In part, and it says so | 4 of 4 | 5 of 5 | 5 of 5 | 2 of 2 | 4 of 4 | 1 of 1 | – | – | – |
| Node.js | Program with its `node_modules` | In part, and it says so | 4 of 4 | 6 of 6 | 5 of 5 | 2 of 2 | 4 of 4 | 1 of 1 | – | – | – |
| Node.js | Bundle made by esbuild, minified | Yes | 4 of 4 | 5 of 6, 1 in part | 5 of 5 | 2 of 2 | 4 of 4 | 1 of 1 | – | – | – |
| Node.js | Bundle made by webpack, minified | In part, and it says so | 4 of 4 | 5 of 6, 1 in part | 5 of 5 | 2 of 2 | 4 of 4 | 1 of 1 | – | – | – |
| Node.js | TypeScript for browsers | Yes | 1 of 1 | 2 of 2 | 1 of 1 | – | 1 of 1 | – | – | – | – |
| Node.js | Web page with minified cipher signatures | Yes | 2 of 2 | 1 of 1 | – | – | 1 of 1 | – | – | – | – |
| Node.js | Web page with minified integer operations | Yes | – | – | – | – | – | – | – | – | – |
| Node.js | Bundle for browsers, minified | Yes | 1 of 1 | 2 of 2 | 1 of 1 | – | 1 of 1 | – | – | – | – |
| Node.js | Web page with a script | Yes | – | 1 of 1 | – | – | – | – | – | – | – |
| Node.js | Minified bundle with its source map | Yes | 1 of 1 | 2 of 2 | – | – | 1 of 1 | – | – | – | – |
| Node.js | Checkout of the source of that bundle | Yes | 1 of 1 | 2 of 2 | 1 of 1 | – | 1 of 1 | – | – | – | – |
| Node.js | Archive of an Electron app | Yes | 1 of 1 | 2 of 2 | – | – | 1 of 1 | – | – | – | – |
| Node.js | Program made by Bun | In part, and it says so | 1 of 1 | 2 of 2 | – | – | 1 of 1 | – | – | – | – |
| Node.js | Program made by Deno | In part, and it says so | 1 of 1 | 2 of 2 | – | – | 1 of 1 | – | – | – | – |
| Node.js | Node with a script in it | In part, and it says so | 1 of 1 | 2 of 2 | – | – | 1 of 1 | – | – | – | – |
| Node.js | npm package without cryptography | Yes | – | – | – | – | – | – | – | – | – |
| Python | Wheel | In part, and it says so | 8 of 8 | 14 of 14 | 7 of 7 | 1 of 1 | 7 of 7 | 1 of 1 | – | – | – |
| Python | Source package | In part, and it says so | 8 of 8 | 15 of 15 | 7 of 7 | 1 of 1 | 7 of 7 | 1 of 1 | – | – | – |
| Python | Program in one file (zipapp) | Yes | – | 3 of 3 | – | – | – | – | – | – | – |
| Python | Program with its packages installed | Yes | – | 3 of 3 | – | – | – | – | – | – | – |
| Python | Notebook | Yes | – | 1 of 1 | – | – | – | – | – | – | – |
| Python | Wheel with only compiled files | **No**, and it says so | – | 0 of 1 | – | – | – | – | – | – | – |
| Python | Wheel without cryptography | Yes | – | – | – | – | – | – | – | – | – |
| Rust | Program for Linux on x86-64 | In part, and it says so | 3 of 3 | 4 of 6, 2 in part | 4 of 4 | 2 of 2 | 2 of 3 | – | – | – | – |
| C and C++ | Program for Linux on x86-64, with OpenSSL | In part, and it says so | 2 of 2 | 3 of 4, 1 in part | 2 of 2 | 1 of 1 | 0 of 1, 1 in part | 1 of 1 | – | – | – |
| C and C++ | The same, not optimized and with its names | In part, and it says so | 2 of 2 | 3 of 4, 1 in part | 2 of 2 | 1 of 1 | 0 of 1, 1 in part | 1 of 1 | – | – | – |
| C and C++ | Program for Linux on ARM, with OpenSSL | In part, and it says so | 2 of 2 | 3 of 4, 1 in part | 2 of 2 | 1 of 1 | 0 of 1, 1 in part | 1 of 1 | – | – | – |
| C and C++ | Program for Windows, with its own interfaces | In part, and it says so | 1 of 1 | 1 of 1 | 1 of 1 | – | – | – | – | – | – |
| C and C++ | Program for macOS, with CommonCrypto | In part, and it says so | 2 of 2 | 3 of 3 | – | – | 2 of 2 | – | – | – | – |
| C and C++ | Program with its own SHA-256 and no names | In part, and it says so | – | 1 of 1 | – | – | – | – | – | – | – |
| C and C++ | Static library with its own SHA-256 | In part, and it says so | – | 1 of 1 | – | – | – | – | – | – | – |
| C and C++ | Program without cryptography | In part, and it says so | – | – | – | – | – | – | – | – | – |
| C and C++ | Program with the lines of its source | In part, and it says so | 1 of 1 | 1 of 1 | – | – | – | – | – | – | – |
| C and C++ | Source of the same program | Yes | 1 of 1 | 2 of 2 | – | – | – | – | – | – | – |
| Newer algorithms in Python | oqs, pqcrypto and cryptography | Yes | – | – | 2 of 2 | 2 of 2 | – | – | – | – | – |
| Newer algorithms in JavaScript | liboqs-node and WebCrypto | Yes | – | – | 2 of 2 | 1 of 1 | – | – | – | – | – |
| Newer algorithms in TypeScript | Noble hybrid and SLH-DSA, jose | Yes | – | – | 2 of 2 | 3 of 3 | – | – | – | – | – |
| Newer algorithms in Ruby | OpenSSL key names | Yes | – | – | 1 of 1 | 1 of 1 | – | – | – | – | – |
| Newer algorithms in PHP | OpenSSL via direct FFI calls | In part, and it says so | – | – | 1 of 1 | – | – | – | – | – | – |
| Newer algorithms in Rust | RustCrypto, pqcrypto crates and re-exports, oqs paths | Yes | – | – | 4 of 4 | 4 of 4 | – | – | – | – | – |
| Newer algorithms in C and C++ | Linux imports of liboqs, wolfSSL and OpenSSL | In part, and it says so | – | – | 7 of 7 | 4 of 4 | – | – | – | – | – |
| Newer algorithms in C and C++ | Direct calls with library headers | In part, and it says so | – | – | 7 of 7 | 4 of 4 | – | – | – | – | – |
| System cryptography libraries | Library for Linux with LibTomCrypt | In part, and it says so | – | 1 of 1 | – | – | – | – | – | – | – |
| System cryptography libraries | Program for Linux with LibTomCrypt, whose descriptor is copied into it | In part, and it says so | – | 1 of 1 | – | – | – | – | – | – | – |
| System cryptography libraries | Library for Linux with Crypto++ | In part, and it says so | – | 1 of 1 | – | – | – | – | – | – | – |
| System cryptography libraries | Library for Linux with Botan | In part, and it says so | – | 0 of 1 | – | – | – | – | – | – | – |
| System cryptography libraries | Library for Linux with NSS | In part, and it says so | 1 of 1 | – | – | – | – | – | – | – | – |
| System cryptography libraries | Library for Linux with a find_hash of its own | In part, and it says so | – | – | – | – | – | – | – | – | – |
| System cryptography libraries | C and C++ source calling LibTomCrypt, Crypto++, Botan and NSS | Yes | 1 of 1 | 3 of 3 | – | – | – | – | – | – | – |
| System cryptography libraries | C source with a project-local find_hash | Yes | – | – | – | – | – | – | – | – | – |
| Helm and Kubernetes | Chart made by `helm package` | In part, and it says so | 5 of 5 | 3 of 3 | 3 of 3 | 4 of 4 | 1 of 1 | 1 of 1 | – | – | – |
| Helm and Kubernetes | Manifests, with a certificate in a Secret | Yes | 3 of 3 | 3 of 3 | 4 of 4 | 1 of 1 | – | 1 of 1 | 1 of 1 | 1 of 1 | – |
| Terraform | Plan as JSON | In part, and it says so | 2 of 2 | – | 3 of 3 | – | – | 1 of 1 | – | – | – |
| Terraform | Module | In part, and it says so | 2 of 2 | 1 of 1 | 4 of 4 | – | – | 1 of 1 | – | – | – |
| Build and CI files | Sigstore message digest | In part, and it says so | – | 1 of 1 | – | – | – | – | – | – | – |
| Build and CI files | Workflow with a minisign command | Yes | – | – | 1 of 1 | – | – | – | – | – | – |
| Dockerfiles | Dockerfile | In part, and it says so | 1 of 1 | 1 of 1 | 1 of 1 | 1 of 1 | – | 1 of 1 | – | – | – |
| Plain settings | Assignments and sections | Yes | 1 of 1 | – | – | – | – | – | – | – | – |
| Plain settings | Assignments without cryptography | Yes | – | – | – | – | – | – | – | – | – |
| TOML settings | Tables and arrays | Yes | – | 1 of 1 | – | – | – | – | – | – | – |
| Signature settings | YAML algorithm names | Yes | – | – | 2 of 2 | – | – | – | – | – | – |
| Signature settings | JSON algorithm names | Yes | – | – | 2 of 2 | – | – | – | – | – | – |
| Signature settings | Java properties | Yes | – | – | 2 of 2 | – | – | – | – | – | – |
| Signature settings | Ordinary terms shared by algorithms | Yes | – | – | – | – | – | – | – | – | – |
| Android network settings | Text XML public-key pin | Yes | – | 1 of 1 | – | – | – | 1 of 1 | – | – | – |
| TOML settings | Tables without cryptography | Yes | – | – | – | – | – | – | – | – | – |
| Server settings | nginx | In part, and it says so | 4 of 4 | 3 of 3 | 1 of 1 | 3 of 3 | – | 1 of 1 | – | – | – |
| Postfix settings | main.cf and master.cf | Yes | – | 1 of 1 | – | – | – | 2 of 2 | – | – | – |
| stunnel settings | Groups and cipher suites | In part, and it says so | 1 of 1 | 1 of 1 | – | 2 of 2 | – | 1 of 1 | – | – | – |
| stunnel settings | Process settings | Yes | – | – | – | – | – | – | – | – | – |
| Server settings | OpenSSL | Yes | 4 of 4 | 4 of 4 | 5 of 5 | 3 of 3 | – | 1 of 1 | – | – | – |
| Server settings | OpenSSH | In part, and it says so | 2 of 2 | 4 of 4 | 3 of 3 | 3 of 3 | – | 1 of 1 | – | – | – |
| Server settings | Apache | Yes | 5 of 5 | 4 of 4 | 1 of 1 | 3 of 3 | – | 1 of 1 | – | – | – |
| Server settings | HAProxy | Yes | 2 of 2 | 5 of 5 | 3 of 3 | 5 of 5 | – | 1 of 1 | – | – | – |
| Server settings | Envoy | Yes | 3 of 3 | 3 of 3 | 3 of 3 | 3 of 3 | – | 1 of 1 | – | – | – |
| Shell | Script for Bash | In part, and it says so | 3 of 3 | 3 of 3 | 3 of 3 | – | 1 of 1 | 2 of 2 | – | – | – |
| Shell archives | ZIP before changes | Yes | – | 3 of 3 | – | – | – | – | – | – | – |
| Shell archives | ZIP after changes | Yes | – | 3 of 3 | – | – | – | – | – | – | – |
| Shell archives | ZIP with clean scripts | Yes | – | – | – | – | – | – | – | – | – |
| Shell archives | Debian, wheel and image pairs | In part, and it says so | – | 4 of 4 | – | – | – | – | – | – | – |
| SQL | Script for PostgreSQL | In part, and it says so | 1 of 1 | 4 of 4 | – | – | 2 of 2 | – | – | – | – |
| .NET Framework settings | web.config | Yes | 1 of 1 | 3 of 3 | 1 of 1 | – | – | 1 of 1 | – | 2 of 2 | – |
| .NET Framework settings | app.config | Yes | 5 of 5 | 1 of 1 | 1 of 1 | – | – | 1 of 1 | – | – | – |
| .NET Framework settings | machine.config | In part, and it says so | 1 of 1 | 2 of 2 | – | – | – | – | – | – | – |
| CloudFormation | Template | In part, and it says so | 2 of 2 | 1 of 1 | 3 of 3 | – | – | 1 of 1 | – | – | – |
| Ansible | Playbook and templates | In part, and it says so | 1 of 1 | 4 of 4 | 2 of 2 | 1 of 1 | 1 of 1 | 2 of 2 | – | – | – |
| PHP | Composer package | In part, and it says so | 5 of 5 | 6 of 6 | 5 of 5 | 1 of 1 | 4 of 4 | 1 of 1 | – | – | – |
| PHP | Phar | In part, and it says so | 5 of 5 | 6 of 6 | 5 of 5 | 1 of 1 | 4 of 4 | 1 of 1 | – | – | – |
| PHP | Phar with compressed files | In part, and it says so | 5 of 5 | 6 of 6 | 5 of 5 | 1 of 1 | 4 of 4 | 1 of 1 | – | – | – |
| PHP | App with its dependencies and a page | In part, and it says so | 5 of 5 | 8 of 8 | 5 of 5 | 1 of 1 | 4 of 4 | 1 of 1 | – | – | – |
| PHP | Package without cryptography | Yes | – | – | – | – | – | – | – | – | – |
| Ruby | Gem | In part, and it says so | 5 of 5 | 5 of 5 | 5 of 5 | 1 of 1 | 5 of 5 | 1 of 1 | – | – | – |
| Ruby | App with its gems | In part, and it says so | 5 of 5 | 6 of 6 | 5 of 5 | 1 of 1 | 5 of 5 | 1 of 1 | – | – | – |
| Ruby | Gem without cryptography | Yes | – | – | – | – | – | – | – | – | – |
| Perl | CPAN package | In part, and it says so | 4 of 4 | 5 of 5 | 3 of 3 | 1 of 1 | 1 of 1 | 1 of 1 | – | – | – |
| Perl | Package without cryptography | Yes | – | – | – | – | – | – | – | – | – |
| Lua | Rock | In part, and it says so | 2 of 2 | 5 of 5 | 2 of 2 | – | 1 of 1 | 1 of 1 | – | – | – |
| Lua | Rock without cryptography | Yes | – | – | – | – | – | – | – | – | – |
| Windows scripts | PowerShell, batch file and registry | In part, and it says so | 2 of 2 | 4 of 4 | 2 of 2 | – | – | 1 of 1 | – | – | – |
| Azure templates | Bicep and JSON | In part, and it says so | 2 of 2 | 1 of 1 | 2 of 2 | 2 of 2 | – | 1 of 1 | – | – | – |
| Pulumi | Program and settings of a stack | In part, and it says so | 2 of 2 | 3 of 3 | 1 of 1 | – | 1 of 1 | – | – | – | – |
| Puppet and Chef | Manifests, recipes, attributes | In part, and it says so | 6 of 6 | 8 of 8 | 6 of 6 | 5 of 5 | – | 2 of 2 | – | – | – |
| Java | Jar that asks by reflection | In part, and it says so | 0 of 1 | – | – | – | – | – | – | – | – |
| Android | App that starts other programs | Yes | 1 of 1 | 6 of 6 | 1 of 1 | – | 1 of 1 | – | – | – | – |
| Android | App with algorithms of its own | Yes | 2 of 2 | 5 of 5 | 1 of 1 | 1 of 1 | 3 of 3 | – | – | – | – |
| Android | TLS client | In part, and it says so | – | – | – | – | – | 1 of 1 | – | – | – |
| Android | App (apk) | In part, and it says so | 8 of 8 | 11 of 11 | 8 of 8 | 1 of 1 | 1 of 1 | 1 of 1 | 1 of 1 | – | – |
| Android | App made smaller, with shortened names (R8) | In part, and it says so | 7 of 7 | 8 of 8 | 7 of 7 | 1 of 1 | 1 of 1 | 1 of 1 | 1 of 1 | – | – |
| Android | App bundle with a mapping file (aab) | In part, and it says so | 7 of 7 | 8 of 8 | 7 of 7 | 1 of 1 | 1 of 1 | 1 of 1 | – | – | – |
| Android | Library (aar) | In part, and it says so | 8 of 8 | 11 of 11 | 8 of 8 | 1 of 1 | 1 of 1 | 1 of 1 | – | – | – |
| Android | App with a cryptography library made smaller into it, beside its mapping file | In part, and it says so | 1 of 2 | 1 of 1 | – | – | – | – | – | – | – |
| Rust | Program for macOS on ARM | In part, and it says so | 2 of 3, 1 in part | 5 of 6, 1 in part | 4 of 4 | 2 of 2 | 2 of 3 | – | – | – | – |
| Rust | Program for Linux on ARM, without its names | In part, and it says so | 0 of 3, 3 in part | 0 of 6, 6 in part | 0 of 4, 4 in part | 0 of 2, 1 in part | 0 of 3, 2 in part | – | – | – | – |
| Rust | Program for Windows, without its names | In part, and it says so | 0 of 3, 3 in part | 0 of 6, 6 in part | 0 of 4, 4 in part | 0 of 2, 1 in part | 0 of 3, 1 in part | – | – | – | – |
| Rust | Program made as small as it can be, without its names | In part, and it says so | 0 of 3, 3 in part | 0 of 6, 6 in part | 0 of 4, 4 in part | 0 of 2, 1 in part | 0 of 3, 3 in part | – | – | – | – |
| Rust | Program that supplies the ring provider to rustls 0.23.49 | In part, and it says so | 1 of 1 | 1 of 1 | 1 of 1 | – | – | 1 of 1 | – | – | – |
| Rust | Program without cryptography | In part, and it says so | – | – | – | – | – | – | – | – | – |
| Java settings | Spring, java.security and Tomcat | Yes | 5 of 5 | 6 of 6 | 4 of 4 | 1 of 1 | 2 of 2 | 1 of 1 | – | – | – |
| IIS settings | applicationHost.config | Yes | 2 of 2 | – | – | – | – | 1 of 1 | – | – | – |
| WebAssembly | Module with the names of its functions, linked to OpenSSL | In part, and it says so | 1 of 1 | 2 of 2 | – | – | – | – | – | – | – |
| WebAssembly | npm package with a module without names, and one packed into a text | In part, and it says so | – | 3 of 3 | – | – | – | – | – | – | – |
| WebAssembly | Component without names | In part, and it says so | – | 1 of 1 | – | – | – | – | – | – | – |
| WebAssembly | Module without cryptography | In part, and it says so | – | – | – | – | – | – | – | – | – |
| Rust | Crate, which is source | Yes | 3 of 3 | 7 of 7 | 4 of 4 | 2 of 2 | 3 of 3 | – | – | – | – |
| Rust | Source using TLS libraries | Yes | – | – | – | – | – | 1 of 1 | – | – | – |
| Rust | Source using plain connections and local types | Yes | – | – | – | – | – | – | – | – | – |
| iOS | App in Swift with a framework in Objective-C (ipa) | In part, and it says so | 4 of 4 | 8 of 8 | 3 of 3 | 1 of 1 | 1 of 1 | 1 of 1 | 1 of 1 | – | – |
| iOS | The same as an app store encrypts it | In part, and it says so | 3 of 4 | 8 of 8 | 3 of 3 | 1 of 1 | 1 of 1 | 1 of 1 | 1 of 1 | – | – |
| Mac | App in Swift for both processors | In part, and it says so | 2 of 2 | 5 of 5 | 2 of 2 | 1 of 1 | 1 of 1 | – | 1 of 1 | – | – |
| Mac | Static library in Swift for both processors (xcframework) | In part, and it says so | 2 of 2 | 4 of 4 | 2 of 2 | 1 of 1 | 1 of 1 | – | – | – | – |
| Java server settings | Jetty, WildFly and Liberty | Yes | 4 of 4 | 4 of 4 | 3 of 3 | 2 of 2 | 3 of 3 | 1 of 1 | – | – | – |
| Flutter | Android app (apk) | In part, and it says so | 1 of 1 | 2 of 2 | – | 1 of 1 | – | 1 of 1 | – | – | – |
| Flutter | iOS app (ipa) | In part, and it says so | 1 of 1 | 2 of 2 | – | 1 of 1 | – | 1 of 1 | – | – | – |
| Flutter | Android app with its names taken out (--obfuscate) | In part, and it says so | 0 of 1 | 1 of 2 | – | 0 of 1 | – | 1 of 1 | – | – | – |
| Dart | Checkout of source | Yes | 1 of 1 | 3 of 3 | – | 1 of 1 | – | 1 of 1 | – | – | – |
| Swift | Checkout of source | Yes | 2 of 2 | 4 of 4 | 2 of 2 | 1 of 1 | 1 of 1 | – | – | – | – |
| Android | App that connects with OkHttp, made smaller together, beside its mapping file | In part, and it says so | – | – | – | – | – | 1 of 1 | – | – | – |
| Elixir and Erlang | Erlang source of the BEAM module | Yes | 1 of 1 | 1 of 1 | – | – | – | 1 of 1 | – | – | – |
| Elixir and Erlang | BEAM module | Yes | 1 of 1 | 1 of 1 | – | – | – | 1 of 1 | – | – | – |
| Elixir and Erlang | Elixir source with apply and capture syntax | Yes | – | 2 of 2 | – | – | – | – | – | – | – |
| Elixir and Erlang | Elixir module compiled from apply and capture syntax | Yes | – | 2 of 2 | – | – | – | – | – | – | – |
| Elixir and Erlang | BEAM module without calls to cryptography | Yes | – | – | – | – | – | – | – | – | – |
| Elixir and Erlang | OTP 25 module calling legacy crypto and httpc | Yes | 2 of 2 | 2 of 2 | – | – | – | 1 of 1 | – | – | – |
| Elixir and Erlang | OTP 25 module with crypto imports and captures | In part, and it says so | 1 of 1 | 4 of 4 | – | – | – | 1 of 1 | – | – | – |
| Elixir and Erlang | OTP 25 ordinary callbacks and dynamic module | Yes | – | – | – | – | – | – | – | – | – |
| Elixir and Erlang | OTP application archive | Yes | 1 of 1 | 1 of 1 | – | – | – | 1 of 1 | – | – | – |
| Elixir and Erlang | Hex package with a BEAM module and source | Yes | 1 of 1 | 1 of 1 | – | – | – | 1 of 1 | – | – | – |
| Kotlin | Jar | Yes | 1 of 1 | 3 of 3 | 2 of 2 | 1 of 1 | 1 of 1 | – | – | – | – |
| Compiled ahead | Native AOT ELF layout model with no sections | In part, and it says so | – | 1 of 1 | – | – | – | – | – | – | – |
| Compiled ahead | Native AOT PE layout model with a CNG import and a frozen string | In part, and it says so | – | 1 of 1 | – | – | – | – | – | – | – |
| Compiled ahead | GraalVM ELF layout model with no sections | In part, and it says so | – | 1 of 1 | – | – | – | – | – | – | – |
| Compiled ahead | GraalVM PE layout model with a heap section | In part, and it says so | – | 1 of 1 | – | – | – | – | – | – | – |
| Compiled ahead | Native AOT ELF layout model with an ordinary string | In part, and it says so | – | – | – | – | – | – | – | – | – |
| Compiled ahead | GraalVM ELF layout model with an ordinary string | In part, and it says so | – | – | – | – | – | – | – | – | – |
| Compiled ahead | .NET 10.0.1 Native AOT, Linux x86-64 | In part, and it says so | – | 4 of 4 | – | – | – | – | – | – | – |
| Compiled ahead | Clean .NET 10.0.1 Native AOT app with SHA-1 constants in the runtime, Linux x86-64 | In part, and it says so | – | 1 of 1 | – | – | – | – | – | – | – |
| Compiled ahead | GraalVM 25.0.1 Native Image with SBOM, Linux x86-64 | In part, and it says so | – | 1 of 1 | – | – | – | – | – | – | – |
| Generators used for secrets | Source ZIP | Yes | – | – | – | – | – | – | – | – | 5 of 5 |
| Julia | Qualified and explicitly imported SHA functions | In part, and it says so | – | 3 of 3 | – | – | – | – | – | – | – |
| Generators used for secrets | Clean source ZIP | Yes | – | – | – | – | – | – | – | – | – |

## Not found

- DES-ECB. This compiler uses Groovy call-site arrays.
  In: Groovy (Groovy 2.5.23 JCA factory); Groovy (Groovy 2.5.23 interpolated cipher name); Groovy (Groovy 3.0.22 JCA factory); Groovy (Groovy 3.0.22 interpolated cipher name).
- EC-P-192. This compiler uses Groovy call-site arrays.
  In: Groovy (Groovy 2.5.23 curve constructor); Groovy (Groovy 3.0.22 curve constructor).
- MD5. This compiler uses Groovy call-site arrays.
  In: Groovy (Groovy 2.5.23 digest extension); Groovy (Groovy 3.0.22 digest extension).
- TLS. This compiler uses Groovy call-site arrays.
  In: Groovy (Groovy 2.5.23 URL text property).
- DES-ECB. The method name is chosen at run time.
  In: Groovy (Groovy 4.0.24 computed method name).
- DES-ECB. The method pointer may be invoked elsewhere.
  In: Groovy (Groovy 4.0.24 method pointer).
- DES-ECB. The closure delegate is chosen at run time.
  In: Groovy (Groovy 4.0.24 closure delegation).
- TLS. The receiver type is unknown.
  In: Groovy (Groovy 4.0.24 untyped protocol property); Clojure (Clojure 1.12.0 reflective instance method).
- DES-ECB. The compiler invokes the current value of a Clojure Var.
  In: Clojure (Clojure 1.12.0 JCA factory reached through a Var).
- DES-ECB. The reflective receiver type is unknown.
  In: Clojure (Clojure 1.12.0 reflective factory with an unknown receiver).
- DES-ECB. The cipher mode is supplied when it runs.
  In: Scala (Scala 2.13.15 interpolated cipher name).
- DES-ECB. The argument passes through the collection library.
  In: Scala (Scala 2.13.15 mapped JCA factory).
- TLS. The structural receiver type is unknown.
  In: Scala (Scala 2.13.15 structural method lookup).
- CN=ec.example in store.p12. It is behind a password.
  In: Certificates and keys (PEM, DER, OpenSSH, PKCS#12 and JKS files).
- EC-P-256 private key in store.p12. It is behind a password.
  In: Certificates and keys (PEM, DER, OpenSSH, PKCS#12 and JKS files).
- MD5. Compiled Python is not read without its source.
  In: Python (Wheel with only compiled files).
- PBKDF2. It was built into the code that uses it, and its name is gone.
  In: Rust (Program for Linux on x86-64); Rust (Program for macOS on ARM).
- SHA-384. The name is given to Botan as a text of C++, which is not followed.
  In: System cryptography libraries (Library for Linux with Botan).
- RC2-ECB. The call is looked up by its name, which is reported.
  In: Java (Jar that asks by reflection); Android (App with a cryptography library made smaller into it, beside its mapping file).
- HKDF. Nothing that is left tells it.
  In: Rust (Program for Linux on ARM, without its names); Rust (Program for Windows, without its names).
- X25519. Nothing that is left tells whether Curve25519 is used for this too, and the answer says so.
  In: Rust (Program for Linux on ARM, without its names); Rust (Program for Windows, without its names); Rust (Program made as small as it can be, without its names).
- PBKDF2. Nothing that is left tells it.
  In: Rust (Program for Windows, without its names).
- 3DES-CBC in Store. The call that names it is in the encrypted code.
  In: iOS (The same as an app store encrypts it).
- AES-GCM. The names of the packages were taken out.
  In: Flutter (Android app with its names taken out (--obfuscate)).
- RIPEMD-160. The names of the packages were taken out.
  In: Flutter (Android app with its names taken out (--obfuscate)).
- X25519. The names of the packages were taken out.
  In: Flutter (Android app with its names taken out (--obfuscate)).

## Found in part

- ML-DSA-65 is reported as ML-DSA. The size is not told.
  In: Go (Program for Linux on x86-64); Go (Program for Linux on ARM); Go (Program that loads at any address (PIE)); Go (Program for macOS on ARM); Go (Program for Windows on x86-64).
- SHA-384 is reported as SHA-384. A library's call is taken for the program's own.
  In: Java (Jar with its libraries merged in (shaded)).
- RSA-3072 private key in locked.key is reported as Encrypted private key. What is behind a password can't be told.
  In: Certificates and keys (PEM, DER, OpenSSH, PKCS#12 and JKS files).
- ML-DSA-65 in server is reported as ML-DSA. The size is not told.
  In: Container image (Go program, jar and certificate in gzip and zstd layers).
- HMAC-SHA-256 is reported as HMAC. The digest that a call takes from another one is told by itself.
  In: Container image (C programs in a base image and in a layer on it); C and C++ (Program for Linux on x86-64, with OpenSSL); C and C++ (The same, not optimized and with its names); C and C++ (Program for Linux on ARM, with OpenSSL).
- PBKDF2-SHA-256 is reported as PBKDF2. The digest that a call takes from another one is told by itself.
  In: Container image (C programs in a base image and in a layer on it); C and C++ (Program for Linux on x86-64, with OpenSSL); C and C++ (The same, not optimized and with its names); C and C++ (Program for Linux on ARM, with OpenSSL).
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
- ChaCha20-Poly1305 is reported as ChaCha20 or Salsa20. The shared constants do not distinguish the stream ciphers.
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
  In: Rust (Program for Windows, without its names).
- ChaCha20-Poly1305 is reported as ChaCha20-Poly1305. Its constants show that it is linked, without telling who uses it.
  In: Rust (Program made as small as it can be, without its names).
- HKDF is reported as HKDF. Only that it is there, since no names are left to say who uses it.
  In: Rust (Program made as small as it can be, without its names).

## False alarms

None in these artifacts. Algorithms that are only present, such as those that
Go's TLS brings with it, are marked as `linked` or `library-name`, and they are
not counted as used.

## What is still to come

Everything that this tool is meant to read. *Started* means that a row in the
table at the top shows some of it, and for source, that a program was planted
both as written and as built. Python, Perl and Lua ship as they are written, so
one planted program shows both. What isn't there yet is reported as not read. How
source is joined to what ships is in [docs/source.md](docs/source.md).

### Languages

| What | Shipped as | Artifact | Source |
| --- | --- | --- | --- |
| Go | Programs, source ZIPs, TLS defaults from build information | **Started** | **Started** |
| Java | Classes, jar, war, ear, source ZIPs | **Started** | **Started** |
| Kotlin | The same as Java's | **Started** | **Started** |
| Scala | Jars with JVM classes | **Started** | **Started** |
| Groovy | Jars with JVM classes, including the two call-site formats | **Started** | **Started** |
| Clojure | Jars with ahead-of-time JVM classes or Clojure source | **Started** | **Started** |
| C# | Assemblies, NuGet packages, single-file programs | **Started** | **Started** |
| Third-party .NET cryptography calls | Assembly references | **Started** | **Started** |
| F# | Assemblies, NuGet packages, single-file programs | **Started** | **Started** |
| Visual Basic | Assemblies, NuGet packages, single-file programs | **Started** | **Started** |
| Classic .NET Framework, C# | Assemblies, programs | **Started** | **Started** |
| Classic .NET Framework, Visual Basic | Assemblies, programs | **Started** | **Started** |
| ASP.NET Web Forms and Razor | Pages, controls, handlers, views and components | **Started** | **Started** |
| .NET and Java compiled ahead (Native AOT, GraalVM) | Linux ELF programs, Windows PE layout models | **Started** | – |
| JavaScript, TypeScript | npm packages, bundles, minified browser scripts, source ZIPs, Electron, Deno and Bun programs | **Started** | **Started** |
| Python | Wheels, sdists, zipapps, source ZIPs, PyInstaller programs | **Started** | **Started** |
| Rust | Programs, libraries, crates, TLS provider selection | **Started** | **Started** |
| C, C++ | Programs, libraries, archives, source ZIPs | **Started** | **Started** |
| Linux kernel cryptography | ELF programs and kernel modules | **Started** | **Started** |
| Swift | Programs, libraries, frameworks | **Started** | **Started** |
| Objective-C | Programs, libraries, frameworks | **Started** | Not yet |
| Zig | Source and Linux ELF with Zig function names | **Started** | **Started** |
| PHP | Composer packages, phar, apps | **Started** | **Started** |
| Ruby | Gems, apps | **Started** | **Started** |
| Dart, Flutter | Compiled apps, snapshots | **Started** | **Started** |
| Elixir, Erlang | BEAM files, releases, Hex packages | **Started** | **Started** |
| Haskell, OCaml, Nim, Crystal, D, Ada | Native programs | Not yet | Not yet |
| Perl | CPAN packages | **Started** | **Started** |
| Lua | Rocks, OpenResty apps | **Started** | **Started** |
| Julia | Packages | Not yet | **Started** |
| R | Packages | Not yet | Not yet |
| WebAssembly | Modules, components, modules packed into JavaScript | **Started** | – |
| Solidity | Contracts | Not yet | **Started** |
| COBOL | Programs | Not yet | Not yet |
| Shell | – | – | **Started** |
| PowerShell, batch files | Scripts, registry exports | **Started** | **Started** |
| SQL | – | – | **Started** |

### Newer cryptography

| What | Shipped as | Artifact | Source |
| --- | --- | --- | --- |
| C and C++ explicit parameters and hybrid groups | Imports and direct calls, no runtime choices | **Started** | **Started** |
| Post-quantum and stateful algorithms in Java and Kotlin | Classes and jars | Not yet | **Started** |
| Newer algorithms in Python | Direct calls with named parameters | **Started** | **Started** |
| Newer algorithms in JavaScript | Direct calls with named parameters | **Started** | **Started** |
| Newer algorithms in TypeScript | Direct calls with named parameters | **Started** | **Started** |
| Newer algorithms in Ruby | Direct calls with named parameters | **Started** | **Started** |
| Newer algorithms in PHP | Direct calls with named parameters | **Started** | **Started** |
| Newer algorithms in Rust | Source paths | Not yet | **Started** |
| Post-quantum, stateful and hybrid calls in Go | See Languages | Not yet | Not yet |
| Post-quantum, stateful and hybrid calls in C# | See Languages | Not yet | Not yet |

### Packages and apps

| What | Shipped as | Artifact | Source |
| --- | --- | --- | --- |
| Scan comparison fixtures | ZIP, Debian, wheels and container images with shell scripts | **Started** | – |
| Bouncy Castle package attribution | Standalone JARs, Spring Boot library JARs and NuGet assemblies | Not yet | – |
| Container images | Docker and OCI archives | **Started** | – |
| Linux packages | deb, rpm, apk, Arch | **Started** | – |
| Linux apps | AppImage, Snap, Flatpak | **Started** | – |
| Windows apps | exe installers, msi, msix, drivers | **Started** | – |
| Mac apps | app, dmg, pkg | **Started** | – |
| Android apps | apk, aab, aar | **Started** | – |
| iOS apps | ipa, xcframework | **Started** | – |
| Browser and editor extensions | CRX2, CRX3, XPI, VSIX | **Started** | – |
| Serverless functions | AWS Lambda deployment and layer ZIPs | **Started** | – |
| Disk images and firmware | iso, SquashFS, ext4, FAT, qcow2, vmdk, vhdx, vdi, UEFI | **Started** | – |
| Models and notebooks | ONNX, pickle, ipynb | Not yet | – |

### Settings and keys

| What | Shipped as | Artifact | Source |
| --- | --- | --- | --- |
| Spring password encoders | Java and Kotlin constructors and version-named presets | **Started** | **Started** |
| Framework password hashing in .NET | ASP.NET Identity options and BCrypt.Net calls | Not yet | **Started** |
| Bouncy Castle password generators | JVM generator and builder calls | Not yet | **Started** |
| DNSSEC and BIND TSIG | DNS master files, BIND key stanzas | **Started** | – |
| Generators used for secrets | Python, JavaScript, TypeScript, PHP and Ruby source | **Started** | – |
| Certificates and keys | PEM, DER, OpenSSH, PuTTY, PKCS#12, JKS; public key identity | **Started** | – |
| Chrome P-256 plan | X.509 certificates and issuer keys | **Started** | – |
| Helm charts, Kubernetes | Charts, manifests | **Started** | **Started** |
| Terraform, OpenTofu | Plans, modules | **Started** | **Started** |
| CloudFormation | Templates | **Started** | **Started** |
| Bicep, Azure Resource Manager | Templates and their parameters | **Started** | **Started** |
| Pulumi | Programs in YAML, settings of stacks | **Started** | **Started** |
| Ansible | Playbooks, roles, vaults | **Started** | **Started** |
| Chef, Puppet | Manifests, recipes, attributes, templates | **Started** | **Started** |
| Dockerfiles | – | – | **Started** |
| Build and CI files | Sigstore bundles, signing commands | **Started** | **Started** |
| Settings of nginx, Apache, HAProxy, Envoy, OpenSSL and SSH | Files | **Started** | **Started** |
| stunnel settings | Files | **Started** | **Started** |
| Postfix settings | main.cf and master.cf | **Started** | **Started** |
| Plain settings of other programs | Assignments and sections | **Started** | **Started** |
| TOML settings of other programs | Tables and arrays | **Started** | **Started** |
| Signature algorithm settings | YAML, JSON and Java properties | **Started** | **Started** |
| Android network settings | Text XML | **Started** | **Started** |
| Settings of the classic .NET Framework | web.config, app.config, machine.config | **Started** | **Started** |
| Settings of Java, Spring, Kafka and Tomcat | Properties, java.security, server.xml, context.xml, web.xml | **Started** | **Started** |
| Settings of Jetty, WildFly, JBoss EAP and Liberty | XML, start.d, scripts for jboss-cli | **Started** | **Started** |
| Settings of IIS | applicationHost.config, web.config, appcmd, netsh, PowerShell | **Started** | **Started** |

### System libraries

| What | Shipped as | Artifact | Source |
| --- | --- | --- | --- |
| LibTomCrypt, Crypto++, Botan, NSS | Native imports, C and C++ source | **Started** | **Started** |
| libxcrypt, libssh, libssh2, s2n, Kerberos | Native imports, C and C++ source | Not yet | Not yet |

## Where an answer can look cleaner than it is

An answer says what wasn't read. These are the places that are known where it doesn't,
so a file is said to be read completely and has cryptography that isn't listed.
Numbers are those of the [issues](https://github.com/oyzuai/cbom/issues).

- C and C++ source covers direct libcurl, cpr, Qt, cpp-httplib, POCO,
  Boost SSL, cpprestsdk, libwebsockets, Mongoose and gRPC calls and explicit
  TLS settings in libpq, MySQL and hiredis. This includes QSslSocket pointers
  assigned with `new` and used in the same function, and POCO HTTPS sessions
  constructed with `std::make_unique` or `std::make_shared`.
  A direct `connectToHostEncrypted` call counts as TLS when the visible local
  object or pointer is a `QNetworkAccessManager` and its header is included.
  The reader follows up to 32 client receivers at once. It can miss calls
  through members, aliases or complex declarations.
  A literal header macro and simple one-URL cpr or Mongoose forwarding macros
  are followed in the same file, up to 32 unconditional definitions at once.
  Other indirect includes, wrappers and
  settings passed across files can still be missed (#40). Rust clients include
  `reqwest`, `ureq`, `isahc`, `surf`, `attohttpc`, `minreq`, `awc`, Hyper HTTPS
  connectors, Tonic, Tokio Tungstenite, SQLx, Lettre, Redis and rumqttc.
- In C, C++ and Rust, the check of certificates can be left out with OpenSSL, wolfSSL,
  mbedTLS, Boost, Qt, cpr, cpp-httplib and rustls, and that is told where it is written
  (#46). A client with OpenSSL that never asks for the check has none either, and that
  isn't told. Nor is it if a file gives a variable or member the function of Boost that
  compares names, and another file gives it something else.
- That the check is off isn't told in Java source if the code of the check is in a
  variable or in another method (#111).
- nginx and Apache don't check the certificate of a server behind them unless they are
  told to. That is only listed where `proxy_ssl_verify off`, or `SSLProxyVerify` with
  `none` or `optional_no_ca`, is written (#46).
- In C and C++ source, a call can still look like a declaration when a macro
  supplies the braces. A visible return or a simple local initializer after
  an uppercase opening macro can reveal the ambiguity (#83).

## Known limits

These go beyond single artifacts, and the answer doesn't name them each time.

- Android cleartext policy and debug overrides are outside the public-key pin report.
- `validate` checks regular CycloneDX 1.6 and 1.7 JSON files offline. The
  reader stops above 32 MiB, 500,000 JSON structural tokens, 32 levels of
  nesting or 128 bytes per field name. Depth-weighted work is bounded and
  at most 100 errors and a truncation notice are printed. See [validation](docs/output.md).
- Plain scan JSON pages list coverage, unread reasons and recorded places.
  Each page is at most 16 KiB. Fields longer than 384 bytes are shortened
  and marked. Use CycloneDX for full details.
- CSV lists recorded places and unread parts up to 64 MiB. Markdown counts
  rows omitted beyond 64 KiB. CycloneDX 1.6 stores unsupported 1.7 fields
  in properties. See [the output formats](docs/output.md).
- Offline merge joins libraries by exact package URL or digest. Names alone
  do not identify a component. Signed input, conflicting identities and inputs
  over the [document limits](docs/output.md#joining-inventories) are rejected.
- Wi-Fi inventory covers explicit ciphers and authentication in
  `wpa_supplicant.conf`, `hostapd.conf`, NetworkManager `.nmconnection` files,
  iwd `.psk` and `.8021x` files and Windows WLAN profile XML. Protocol versions,
  management frame protection and a passphrase alone do not select a cipher.
  802.1X is recorded as TLS without identifying the negotiated EAP method.
  This includes hostapd and wpa_supplicant FT-EAP-SHA384 and WPA-EAP-SUITE-B.
  Their explicit SAE-EXT-KEY and FT-SAE-EXT-KEY settings identify SAE.
  Only recognized security sections count in NetworkManager and iwd files.
  Split XML values are unread. Defaults and credentials are outside scope.
- In source projects, exact versions in npm, Yarn, pnpm, Cargo, Poetry, uv, Pipenv,
  Bundler, Composer, NuGet, Gradle and Hex lock files, pinned requirements and Maven
  dependencies identify known cryptography libraries. Go sums must match go.mod.
  Direct lock file inputs and pip pins with hash options retain line numbers.
  Calls can identify phpseclib constructors, BouncyCastle.Cryptography types
  in C# and Visual Basic, and the separate Hex bcrypt and bcrypt_elixir modules.
  A lock record alone names a library without proving a call. Aliases, calculated
  versions and alternate layouts may be missed.
- Elixir and Erlang source uses the BEAM call tables for literal calls and TLS
  options. Simple aliases, imports, pipes, module attributes and Erlang defines
  are followed. Generated code, computed arguments and other macros can be missed.
- F# .fs and .fsx source reports direct .NET HashData and Create calls
  on one line with a full namespace or a top-level open. Aliases, wrappers,
  conditional code and inferred types remain unresolved.
- Solidity source lists direct keccak256, sha256 and ripemd160 calls. A possible
  shadow hides that name for the file. Imports, inheritance, assembly and
  indirect calls are not resolved. Contract bytecode is not read as source.
- Zig 0.17.1 direct std.crypto names, local const aliases, selected imported C calls and
  literal addresses of std.http.Client are read. Computed selectors and calls through
  wrappers may be missed. Optimized builds can lose their function names.
- Groovy's `md5`, `sha256` and `digest` extensions are followed on known text or byte
  arrays. An unknown receiver or an argument chosen at run time can leave the call open.
- Groovy 2.5 and 3 legacy call-site arrays are reported when they name a recognizable
  call. The indices into those arrays are not followed. Ordinary dynamic method
  names need a relevant argument or a class reference when the receiver is unknown.
- Scala's `Source.fromURL` and process operators, and Clojure's `slurp` and
  `clojure.java.shell/sh`, are not read as address or command uses yet. Known
  cryptographic names in Scala structural method lookups are reported as open.
- WireGuard configuration with both `[Interface]` and `[Peer]` identifies
  the fixed X25519, ChaCha20-Poly1305 and BLAKE2s suite
  ([WireGuard protocol](https://www.wireguard.com/protocol/)).
- [OpenVPN 2.6](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual.html)
  profiles (`.ovpn`, OpenVPN `.conf` and distinctive options in plain
  `.conf`) report cipher, data-ciphers, data-ciphers-fallback, auth,
  tls-version-min, tls-cipher, tls-ciphersuites, dh and ecdh-curve.
  List positions start at 1, including the 2.4 name `ncp-ciphers`.
  Optional entries are candidates. No negotiation or defaults are inferred.
  Embedded certificates and keys use the existing material reader.
- Fedora and RHEL system crypto policies identify DEFAULT, LEGACY, FUTURE,
  FIPS and known modules such as DEFAULT:SHA1 in `/etc/crypto-policies/config`.
  Only explicit back-end lists supply algorithms. OpenSSL, GnuTLS, NSS,
  OpenSSH, Kerberos, BIND and Java settings retain their policy context.
  NSS lists retain known PKCS#12 and S/MIME scopes, TLS minima of 1.0,
  1.2 or 1.3 and DTLS minima of 1.0 or 1.2. Other bounds remain unresolved.
  Matching packaged profiles in `/usr/share/crypto-policies` are labelled
  as templates with unknown activation when the corresponding generated
  file is unavailable. Libreswan, custom modules and unresolved selectors
  remain outside this inventory. Java and BIND exclusions appear in notes
  only.
  Policy names imply no release defaults.
- [MIT Kerberos 1.21](https://web.mit.edu/kerberos/krb5-1.21/doc/admin/conf_files/krb5_conf.html)
  settings in `krb5.conf` and `kdc.conf` cover explicit AES, RC4 and
  triple-DES encryption types in default ticket, permitted and supported
  lists. Salt types and MAC truncation are outside this inventory.
  Enabling `allow_weak_crypto` permits choices without selecting any,
  so the report explains this limit. Includes are not followed.
- Files packed inside a program, such as Go's `embed` or assemblies in the
  resources of a .NET assembly, are not opened. A zip in one is reported.
- [Cloud TLS policy tables](knowledge/cloud-tls.txt) list provider capabilities
  on the date shown with each policy. Azure Front Door custom domains in Bicep
  support the TLS12_2022 and TLS12_2023 cipherSuiteSetType names. Customized
  and unlisted sets stay unresolved. AWS Application Load Balancer lists groups per policy.
  CloudFront lists groups for the service only. API Gateway TLS_1_0 and TLS_1_2 use
  explicit endpoint types in Terraform and CloudFormation. API Gateway and Azure Application Gateway and
  Front Door policies lack group lists. Google Cloud profiles are recognized
  on Terraform SSL policies. Minimum versions and optional key exchanges
  can further restrict what a profile offers. No negotiated suite is inferred.
- External ext4 attribute blocks must occupy one block. With metadata_csum
  their CRC-32C must match. Values in separate inodes require a live inode
  and matching value and entry hashes even without metadata_csum.
- Tar PAX attributes on files, links and directories use the same readers as
  file system attributes. SCHILY values are raw and LIBARCHIVE values are
  base64. Matching consecutive LIBARCHIVE and SCHILY records in one header
  count once. Standalone SCHILY names decode only GNU tar’s %25 and %3D.
- Lzip members can change dictionaries within one compressed archive. The
  reader reserves the first dictionary plus overhead, or up to 65 MiB
  within half the available memory, whichever is larger. A larger later
  member starts a separate stream and can interrupt a split file.
- A tar that ends exactly between two of its files looks like a whole one,
  since some programs write them without an end.
- Libraries that a program loads when it runs, and that are not in the
  artifact, are not looked for.
- JavaScript is followed inside each file. A name that one file hands to
  another is reported as chosen when the program runs.
- An address without its beginning, such as `/a` in the script of a page, is not
  reported. It goes to where the page came from.
- Connections go by lists of libraries and programs. One that isn't in them is
  only reported if it is given an address with `https:` in a usual way. What
  package managers and other programs connect to by themselves is not told.
- Rust source recognizes pqcrypto kem and sign re-exports for Kyber and
  Dilithium (0.16.1), ML-KEM, ML-DSA and simple SPHINCS+ variants (0.18.1).
  Legacy labels stay distinct. Unknown parameter modules and wildcard
  imports from kem, sign and parameter modules leave a partial result.
- C and C++ and linked programs recognize 55 wolfSSL LMS enum labels or
  values. Unlisted values and multi-argument LMS calls in objects stay
  unresolved. See [native selectors](docs/native-parameters.md).
- Julia source reports direct one-shot SHA calls after a module or explicit
  function import. Unknown syntax stops the scan. Macros, aliases, contexts
  and calls across files remain unresolved.
- Python 3.9+ [hashlib](https://docs.python.org/3.9/library/hashlib.html) constructors
  and `hashlib.new` keep the author’s literal `usedforsecurity=False` declaration
  at each call, including a known `**` dictionary or a direct call to the built-in
  dict with keyword arguments. Unknown mappings report partial coverage.
  Variables used as flags and runtime choices give no declaration.
- That the check of certificates is off is told in Go, Java, C#, Python, JavaScript,
  PHP, Ruby, Perl, Lua, C, C++, Rust, shell scripts and the settings that YAML,
  Dockerfiles and the like have. A library that leaves the check out by itself isn't told, nor what a
  Python function hands on with `**options`.
- How an app in Swift checks servers is told from its Swift files. What C, C++ or
  Objective-C in the same checkout sets for that is not read yet.
- PHP's functions for files, such as `file_get_contents`, also open addresses. One
  that isn't known is only reported if its name is that of an address.
- JavaScript that a page or program puts into a `Blob` to run it as a worker is
  not read.
- C and C++ calls to `wc_LmsKey_SetParameters` with three literal choices
  are matched to 35 wolfSSL names. Other triples and compiled calls to
  this selector retain a runtime-choice notice.
- An algorithm that a program has its own code for, instead of asking a known
  library for it, is recognised only in native code, by the names of its
  functions or by its fixed tables. RC4 and X25519 have none.
- Code sections can supply nearby fixed numbers through A32 MOVW and MOVT,
  MIPS32 LUI and ORI or ADDIU, PowerPC32 LIS and ORI or ADDIS and ADDI,
  and RISC-V LUI and ADDI or RV64 ADDIW. The second part must be within
  eight instructions. Only known independent writes, compressed stores
  and the MIPS return delay slot are followed. Thumb and arbitrary
  register flows are not read.
  Shared stream constants alone cannot distinguish ChaCha20 from Salsa20.
- Of WebAssembly only names, fixed numbers and tables are told, and always that
  there can be more. A module in a script is found in base64, hex, a list of
  numbers or the bytes themselves, also compressed as zlib or gzip. One that was
  packed in another way is only told by the code that runs it.
- Native symbol names share a 128 MiB allowance for retained entries in each
  object. A Windows import can be kept both as a call and in the library index.
  A report that exceeds this allowance names the program as incompletely read.
- The arguments of a call in native code are told on x86-64 and 64-bit ARM, and
  only where they are put in place right before the call.
- A name that Java code puts into a field by reflection, by the field's name,
  is not seen.
- A Java method that is looked up by its name is reported if it can be one that
  gives an algorithm. That is said for each file, and not which algorithm it is.
- Java reports calls even when no path from an entry point is known.
  The [reachability experiment](docs/reachability.md) runs in tests only.
- Java and Kotlin source report unexplained uses of known libraries. For
  unlisted libraries they look for whole words such as `crypto` or `jwt`
  in imports and resolved type names. Unlisted names without a word on
  that list can go unreported.
- Source and assemblies share a table of third-party .NET APIs. Calls of a
  known library whose cryptography isn't known are reported. C# also reports
  unresolved external names with a word such as `Crypto` or `Jwt`. A name
  without a word on that list can go unreported.
- C# source is read as a current .NET builds it, with every other choice of an
  `#if` that is whole by itself. A choice that isn't is reported.
- A list of shortened names is believed if it has the number that the Android app
  says, or its classes with their methods. One that was changed by hand, or an app
  that moved a library below a name of its own, can hide the library.
- Android code in the assets of an app, which the app may load by itself, is
  taken for a part of the app.
- [Upstream post-quantum releases](knowledge/pq-releases.json) report documented
  capabilities for exact reviewed versions of OpenSSL and AWS-LC native banners,
  rustls crates and Java bcprov-jdk18on or bcprov-jdk15to18 packages. Other
  table entries are reference data for review. Build options,
  provider selection and distribution backports may change availability. A missing
  row or empty field means unknown. Availability alone never creates a finding.
- Offline Windows SYSTEM and SOFTWARE hives are partial. Only the selected
  control set, SCHANNEL protocol and cipher switches, FIPS policy and .NET
  SchUseStrongCrypto are considered. No transaction log is replayed. Policy
  switches alone cannot identify which algorithm an application will choose.
- A name that others give to a public method of a Java or Python library is not
  known, and only the names that are given inside the artifact are listed.
- Clojure 1.12 source and source-only jars follow direct Java calls,
  imports and literal names. Only executable forms in project.clj and
  literal alias eval options in deps.edn are considered. Macros, Vars,
  reader tags and unresolved receivers can leave the answer partial.
- Scala 2.13 and 3 source and sbt scripts follow direct Java factories,
  named constructors, simple val bindings and one known substitution.
  Unresolved interpolations, macros, implicit calls and structural dispatch
  can leave choices open. No build definition is executed.
- Groovy source, build.gradle and Jenkinsfile follow direct Java factories,
  named constructors and selected string, URL and TLS operations. Dynamic
  calls, slashy strings and unresolved interpolations can leave a choice open.
  Gradle and Jenkins plugins are not executed.
- Java that opens an address is known by a list of what does that in Java
  itself and in well known libraries. A library that isn't in it can connect
  with TLS without being listed.
- Python follows digest choices across calls, including text values of Enum and
  StrEnum members and plain data classes with up to 64 required fields annotated
  str, bytes, bool or int. Generated constructors with defaults or inheritance,
  argument unpacking and dynamically selected members can leave the choice open.
- A compiled Python file that was made by the date of its source is taken for that
  source when the source is there and as long as the compiled file says.
- Linux ELF reports distinguish a filled AF_ALG socket address from a socket call
  with separate algorithm strings. On x86-64 an ELF .ko module can also name
  an algorithm through a read-only literal loaded immediately before a direct
  crypto_alloc_* call or tail jump. Other module call sequences and architectures
  leave the choice unread.
- The source of C is read as C99 or later, where `//` starts a comment.
- The source of C and C++ is read without the headers of others and without
  knowing how it is built: both sides of an `#ifdef` count, and a constant or
  macro is followed only within its own file. A call outside of any function
  counts if nothing in front of it looks like a type.
- Code that is only made during a build, by a macro or a build script, is not
  in the source. It is found in what was built.
- A program put behind the end of a picture is taken for a part of the picture.
- Portable PDBs can identify a .NET call by file name and line when
  the build identifiers match. The reader stops at 8 MiB per symbol stream
  and 131072 sequence points. Hidden instructions keep method locations.
  A damaged or oversized embedded payload leaves the method location
  and a reason that the symbols could not be read.
  Embedded symbols take priority. Separate PDBs in the same artifact and
  explicit .pdb or .snupkg inputs use the CodeView identifier and stamp.
  Repeated identifiers are ignored. At most 256 tables and 16 MiB of line
  data are retained per collection. Windows PDBs are reported
  as unread. The reader never opens a path from the debug directory.
- The small program that starts a .NET one is known by what it says of itself.
  Whether its own native code was changed is not looked at.
- The sums in dmg images and packages are not checked, so a change there
  is not noticed. What is in them is read as it is.
- A disk image that changes while it is read is told by its size and its times. On
  a file system that only keeps whole seconds, two changes in one second are one.
- What was deleted from a file system, such as in blocks that no file has, is not
  looked at. Nor is what APFS keeps of older states of the disk, and of which
  blocks are free. What stands behind the end of a file in its last block is
  looked at in the file systems of macOS only.
- Release signing metadata covers Sigstore bundles, cosign signatures and
  OCI descriptors, including explicit digest names, certificates and log
  entries. A detached base64 signature alone identifies no algorithm.
  Shell and CI steps include cosign, GPG, SignTool, codesign, jarsigner,
  minisign, OpenSSL dgst and GitHub attestation actions. GitLab script
  commands are read independently of Sigstore identity tokens.
  GPG also recognizes initial -ab, -as and -abs in any letter order.
  These findings do not verify a signature, certificate or log inclusion.
- What stands between the files that .NET, Bun, Deno or Node pack into a program
  and the names that an old Windows program keeps for debugging are not files,
  and nothing says that they were not read.
- OpenPGP public keys and subkeys, signatures and declared message ciphers are read
  in bounded RFC 4880 and RFC 9580 packets, including armor and OpenPGP keybox records.
  Public identities use the same public fields as DER and SSH. User IDs are omitted.
  The packet reader stops after 8,192 steps, four nested compression levels or 4 MiB
  of expanded data. Private packets, encrypted contents and literal payloads remain
  unread. Age v1 reports known recipient types only. No signature is verified.
- For a Windows program or an msi, the certificates and algorithms of a signature
  are listed. Whether the signature is right is not looked at,
  so what has the size of a key, a signature or a sum in the place of one is taken
  for it. That is 256 bytes with RSA of 2,048 bits and up to 1,024 with 8,192, and
  a small private key fits in once it is packed. Nor is anything found that was
  cut into pieces of up to 21 bytes, or written as a text of its own kind.
- Package checksum inventory covers Debian md5sums, RPM header, payload and file
  digests, Arch .MTREE and Alpine PAX checksums, plus Linux IMA and EVM attributes.
  IMA type 4 requires a matching digest length. Truncated Tiger and Whirlpool
  variants retain their lengths. Streebog is listed as GOST R 34.11-2012-256 or
  GOST R 34.11-2012-512. The reader does not verify checksums or establish trust.
- Times, sums, numbers and names that a file system, an image or a compressed file
  has of its parts are not files, and nothing says that they weren't read. None
  is longer than 32 bytes but for the names. A disk with many files has many of
  them, though. See the disk metadata rule in `docs/design.md`.
- A Rust crate with a familiar name can be mistaken for a dependency when neither
  a workspace path nor a package list identifies it. When a member shares a
  name with a vendored or versioned dependency, a relative DWARF path at
  the caller entry can identify a local call. Missing lines leave ownership uncertain.
- Clear metadata can identify LUKS 1 and 2 AES volumes, traditional and WinZip AES ZIP,
  7z AES, PDF Standard encryption, Office Standard and Agile, and KeePass KDBX 3 and 4.
  The contents remain unread. PDF support requires a direct reference in the final
  trailer or cross-reference stream to an ordinary encryption dictionary. LUKS 2 reads
  the primary header only, up to 1 MiB with up to 64 KiB of JSON. Office and KeePass
  metadata are limited to 1 MiB. SQLCipher settings come from explicit SQL pragmas,
  never from guessing which database a file might be.
- Authenticode inventory covers file digests, signers, nested signatures,
  countersigners and RFC 3161 message imprints and signers. It follows up to
  four levels and 32 nested values. Neither trust nor signing times are verified.
- Archives are opened down to 8 levels. What is further down is named as not read.
- MSI tables with unexpected numeric fields, including nulls in required
  integer columns, are scanned as files. Custom ranges are not inferred.
- Cabinet CFDATA checksums cover stored block data and reserved bytes.
  Zero means no checksum. A mismatch leaves readable files in the report.
- Damaged 7z folders leave independent folders readable. CRC checks cover
  completed decoded files and folders with listed sums. Packed stream and
  archive header CRCs are not checked.
- Oversized nested 7z archives share two rewinds per solid folder. Two files
  can each rewind once or one can rewind twice. Earlier files count again on
  each rewind. Further oversized archives may be skipped.
