# What comes next

The open gaps, in the order in which they matter to someone who tries oyzu-cbom on a
project of their own. A silent miss comes before one that the answer names, and a common
stack before a rare one. [COVERAGE.md](../COVERAGE.md) has the state of each. A stack is
only called supported once planted artifacts show it.

| | What is missing | Who notices | State |
| --- | --- | --- | --- |
| 1 | That the check of certificates is off with OpenSSL in C and with rustls in Rust (#46), and TLS through less common libraries there (#40) | Programs that talk to a server. The answer looks clean | Next |
| 2 | Kotlin source | Every Android app and many servers. Their jars and apps are read already | In review, #104 |
| 3 | Swift and Objective-C source | Every app for iPhone and Mac. The apps are read already | Being built |
| 4 | dmg and pkg | Everyone who ships for macOS | In review, #105 |
| 5 | Dart source | Flutter apps. The apps are read already | Being built |
| 6 | Libraries for cryptography in Java and C# source that aren't on our lists | Larger servers. What isn't on a list isn't named | Open |
| 7 | Browser and editor extensions, and functions for AWS Lambda and its like | Mostly zip files of what is read already, so little is missing but the proof | Open |
| 8 | Scala, Groovy and Clojure | Their jars are read as Java's are, without proof. Their source is named as not read | Open |
| 9 | Visual Basic and F# source, and ASP.NET pages | Older programs in companies. What they build is read | Open |
| 10 | .NET and Java compiled ahead (Native AOT, GraalVM) | New services and command line tools. The answer says that they are read in part | Open |
| 11 | Elixir and Erlang | Named as not read | Open |
| 12 | Files made to hide something: #80, #81, #83, #95, #111, #114, #115 | Those who look for bad intent, and not those who look over their own project | Open |
| 13 | Checksums that packages keep of their files (#32), attributes in a tar (#49), lzip (#33), a large 7z inside another archive (#103) | Few | Open |
| 14 | Zig, Haskell, OCaml, Nim, Crystal, D, Ada, R, Julia, Solidity, COBOL, models and notebooks | Named as not read, or read in part as native code | Open |
