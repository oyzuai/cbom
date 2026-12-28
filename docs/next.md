# What comes next

The open gaps, in the order in which they matter to someone who tries oyzu-cbom on a
project of their own. A silent miss comes before one that the answer names, and a common
stack before a rare one. What everyone runs into in the answer itself ranks high too.
[COVERAGE.md](../COVERAGE.md) has the state of each. A stack is
only called supported once planted artifacts show it.

| | What is missing | Who notices | State |
| --- | --- | --- | --- |
| 1 | Certificates in [Chrome's plan for P-256 authorities](chrome-p256.md) | Whoever runs a public site | Reported in CycloneDX and SARIF |
| 2 | Libraries for cryptography in Java, Kotlin and C# source that aren't on our lists | Larger servers. What isn't on a list isn't named | Java and Kotlin in review, #147 |
| 3 | How strong each algorithm is, against a quantum computer too, and its object identifier | Everyone who reads a CBOM to plan for post-quantum cryptography. The document has none of them | In review, #149 |
| 4 | An answer that people can read. In a terminal there is JSON, and a line on how much was found and read | Everyone, on the first try | In review, #150 |
| 5 | TLS through less common libraries in C, C++ and Rust source (#40), and clients that never check the certificate of the server (#46) | Programs that talk to a server. The answer looks clean | Rust in review, #151 |
| 6 | Cryptography libraries other than OpenSSL and its like in C and C++, such as libtomcrypt, Crypto++, Botan and NSS | Packages of Linux systems, and devices. The answer lists little of what is there | Next |
| 7 | Which library, in which version, an algorithm comes from, and libraries that a project names and never uses | Whoever has to change something about a find | Next |
| 8 | Ciphers that a project writes out itself: Salsa20, ChaCha20, BLAKE2 and scrypt in minified JavaScript, stripped programs and apps | Front ends and small tools | Open |
| 9 | A project's own functions that hand on the name of an algorithm, in Go, Java and Python | Services with a wrapper around their library. The answer can look clean | Open |
| 10 | Swift, Objective-C and Dart source | Apps for iPhone and Mac, and Flutter. The apps are read already | Swift and Dart in review, #133 |
| 11 | Browser and editor extensions, and functions for AWS Lambda and its like | Mostly zip files of what is read already, so little is missing but the proof | In review, #134 |
| 12 | Scala, Groovy and Clojure | Their source is named as not read | Their jars in review, #135 |
| 13 | F# source | Programs written in F#. Their assemblies are read | Open |
| 14 | .NET and Java compiled ahead (Native AOT, GraalVM) | New services and command line tools. The answer says that they are read in part | In review, #146 |
| 15 | Elixir and Erlang | Named as not read | Open |
| 16 | Files made to hide something: #80, #81, #83, #95, #111, #114, #115 | Those who look for bad intent, and not those who look over their own project | Open |
| 17 | Checksums that packages keep of their files (#32), attributes in a tar (#49), lzip (#33), a large 7z inside another archive (#103) | Few | Open |
| 18 | Files that say how to build, such as those of CI | Not read as such yet | Open |
| 19 | Zig, Haskell, OCaml, Nim, Crystal, D, Ada, R, Julia, Solidity, COBOL, models and notebooks | Named as not read, or read in part as native code | Open |
| 20 | Generators used for secrets in Java, Kotlin, C#, Go, C and C++. Zig's `DefaultPrng` is also open | Projects that generate credentials or give random values to cryptography libraries | Open |
| 21 | Newer post-quantum and stateful algorithms and hybrid key exchange in JavaScript, TypeScript, Python, Ruby, PHP, Go, C# and Rust | People planning post-quantum migration | Java and Kotlin first. The other languages follow |

The [optional live server check](servers.md) is a proposal. Implementation starts with TLS, then adds SSH.
