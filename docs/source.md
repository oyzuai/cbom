# Joining source to what ships

What ships is the answer. Source explains it: where to change something, and what is
written but isn't in the program. `src/join.rs` does this for the languages whose
source is read, which [COVERAGE.md](../COVERAGE.md) lists. A build that says what it
knows, `--build`, isn't there yet.

![Findings in the source and in the artifact are matched, and each gets one of four answers](source.svg)

```
oyzu-cbom scan --source ./checkout app.jar
```

## The four answers

Each place that uses something gets one. In CycloneDX, the property `oyzu-cbom:ships`
of an algorithm has every answer of its places, and each place says its own in
`additionalContext`. One that only the source has gets the scope `excluded`. In SARIF
each result has `ships`, `matched_by` and `counterpart`.

| Word | Meaning |
| --- | --- |
| `yes` | The artifact has it, and it is matched to a place in the source. |
| `dependency` | The artifact has it, and it came with a dependency. |
| `not-found` | The source has it, and the artifact doesn't. |
| `unknown` | It can't be told which of these it is. |

`not-found` is a claim, so it is only made when the artifact was read completely and
has no use of the same algorithm that nothing explains. Otherwise the answer is
`unknown`, and so it is for a place in the artifact that nothing in the source explains.
An address that is only known when the program runs can hide a use of TLS and nothing
else, so it only makes the answer `unknown` for TLS.
A hash that Go source names by its number, such as `crypto.SHA1`, is `unknown` as well,
because the program only has the number.
A compiled program in Rust, C or C++ is always read in part, so what its source has and it
doesn't show is `unknown` too.
With several artifacts, what is in any of them ships.

## What is matched

Two findings can only match when they have the same algorithm. One can say more than
the other: `AES` in a program matches `AES-GCM` in its source, and both stay in the
answer. After that the best of these counts:

1. `content`: the same certificate.
2. `line`: the same file and line. In C, C++ and Objective-C the end of the name counts
   too, because `seal.h` beside `seal.c` has code of its own.
3. `caller`: the same function or method. A name that says no package, such as `open`
   in JavaScript or C, only counts in the same file, or in a bundle.
4. `file`: the same file.
5. `package`: the same folder of the source. Where the program doesn't say the file, the
   same package, crate or namespace: a compiler moves small functions into their callers.

The same algorithm somewhere else isn't a match. A name that fits two places in the
source matches neither, and is `unknown`.

## Who knows what

| | By itself | In a build |
| --- | --- | --- |
| Which source made the artifact | Taken from `--source` | Known, with the commit |
| Whose code it is | From package names in the artifact | Known from the lock file |
| The file and line | From what the compiler left in the artifact | The same, with the real path |
| Generated code | Looks like it has no source | Known |

A build gives what it knows in a file, `--build facts.json`. Nothing depends on one
build system, and without the file the same rules run on what the artifact says. The
answer will say which of the two it rests on, so a guess is never taken for a fact.

## What a reader of source does

A reader of source is a reader like the others, in `src/crypto/`, and calls `found`
with an `Occurrence`:

- `evidence` is `Source` for languages that are compiled. For Python, JavaScript and
  others that ship as they are written it is `OwnCall`, and `Cryptography::of_source`
  turns that into `Source` when a checkout is read.
- `location` is the path from the root of the source, and `line` is the line of the call.
- `caller` is spelled as the reader of the built file spells it: `com.example.Auth.login`
  for Java, `example.com/app/auth.Login` for Go. This is what the two are matched by.
- `source` stays empty. It is for the built file, which says there where it came from.

What it can't follow is reported as not read, like everywhere else. Tests are read
too, and the join shows that they don't ship.

Each stack also plants the same program twice, in `tests/corpus/src/joined` and as
built, with one use that the compiler or packager leaves out. A line that uses something
ends with `ships: yes` or `ships: not-found`, or with `ships: unknown` where the artifact
is only read in part, and the entry in `joined` of `cases.json`
has the test compare them.

## How Java source is read

![Each file is parsed by itself. When all are known, names are told apart, and the names of algorithms are followed by the same program that follows them in classes](java-source.svg)

A file is parsed when it is seen (`src/crypto/java/parse.rs`). It has to be whole and
valid: one that isn't is reported as not read. When all files are known, `source.rs`
tells what each name stands for, by the rules of the language: a variable, a field, a
type in the same file, an import, or something above the class. From there on names of
algorithms are followed by the same `program.rs` that does it for classes, so constants,
parameters, fields and what methods give back work alike in both.

- The compiler puts constants where they are used, and so does this. The line is the one
  that the class file has as well.
- What a dependency's method gives back isn't known. A call on it can reach any method in
  the checkout with that name. If all of those are one method and others in place of it,
  its names are followed there. Otherwise what they are given is open.
- Code that is made by tools before it is compiled isn't in the checkout. A call to it is
  open, and is reported where an algorithm depends on it.
- A name that is written into an array after the array was given away isn't followed.
- What well-known libraries do is told by the names of their methods and constants
  (`src/crypto/java/libraries.rs`), so `DigestUtils.md5Hex` is MD5 although the library
  isn't in the checkout. So is one that is handed on, such as `DigestUtils::md5Hex`. A
  method of these that isn't in the list is reported by its name, and a class that extends
  one of them is too. A file that uses another library of a list for cryptography is
  reported as read in part, and so is one that asks a provider by `getService`, or has a
  class that is an algorithm itself.
- A program that Java starts (`Runtime.exec`, `ProcessBuilder`, `CommandLine` of Commons
  Exec, `ProcessExecutor` of ZeroTurnaround) is put together word by word
  (`src/crypto/java/commands.rs`), from arrays, lists, constants and what methods are
  given, and read by the reader for shell scripts. What is added to a list is taken in
  the order of the code, whether or not it is under a condition. Words that aren't
  known, a list with none, and a list or an array that is given to something that can
  change it are reported as running a command that is only known when it runs. What gets
  a list is taken to add to its end, so one that starts with `git` stays quiet.
  `ProcessBuilder::new` and `builder.command().add(…)` are reported too.
- A class that does an algorithm itself is known by the numbers that it can't do without
  (`src/crypto/java/numbers.rs`, `src/crypto/marks.rs`), however they are written: as
  hexadecimal, with a sign, or as a text of digits. In a checkout that is `source`. In a
  finished jar or app it is `library-name`, since the numbers don't show who uses it.
- HKDF, PBKDF2, ConcatKDF and their like are only a hash in a loop, without a number that
  says which. A class that takes a `Mac` or `MessageDigest` and that is called so, or has a
  method called so, is known as one (`src/crypto/derivations.rs`). So is a class within
  one that is called so, and one that has both `extract` and `expand` and takes a `Mac`.
- `Class.forName` is not looked for yet. Nothing is said about it.

Other languages for the Java machine have a parser of their own that gives the same
`Unit`, and share the rest.

## How C# source is read

![Each C# file is parsed by itself. When all are known, names are told apart, and calls are handed to the same reader that reads assemblies](csharp-source.svg)

A file is split into words and signs (`src/crypto/dotnet/tokens.rs`), and then into types
and their members (`declare.rs`). It has to be whole: one that isn't is reported as not
read. When all files are known, `source.rs` tells what each name stands for: a local, a
member of the class or of what it is made from, a `using`, a `global using` or one that the
project file has. It goes through each method in the order in which it runs, and hands what
is called to the same `Reader::member` that reads assemblies. So a mode that is set after
the cipher is made, or a key size that is a constant, is told alike in both.

- `api.txt` has the types and members of .NET's own cryptography, with what they give back.
  Nothing is asked from the machine that the tool runs on.
- Of an `#if`, all choices are read when each is whole by itself. Otherwise it is the one
  that a current .NET is built with, and the file is reported as read in part if another one
  may use cryptography.
- Lambdas, local functions, iterators and `async` methods are named after the method around
  them, in the source and in the assembly. The compiler makes types of their own from them.
- What another library gives back isn't known. A call on it with a telling name, such as
  `SignData`, is reported. So is a file that uses one of a list of libraries for
  cryptography, and one that calls native code for it.
- Names are followed through locals, constants, fields and what methods give back. What a
  method is given by those who call it is open, and is reported where an algorithm depends
  on it.
- Addresses go further: `HttpClient` and its kind only use TLS if theirs starts with
  `https:`. `addresses.rs` keeps where each one goes, also into and out of methods, fields
  and the pieces of a text, and looks at it once all of the checkout is known. The same
  code does that for assemblies. One that is only known when the program runs is reported.
  So is one that others may give: to a method that is virtual, belongs to an interface or
  is handed on as a delegate, or to a public property that can be set, since settings from
  files end there. A path alone (`/items`) is reported if no `BaseAddress` is seen.
- Two projects of a checkout that both have the same method can't be told apart yet, and
  the answer for these is `unknown`.
- A type that does an algorithm itself is known by its numbers, as in Java
  (`src/crypto/dotnet/numbers.rs`). In an assembly those are in the code and in the tables
  that the compiler puts beside it.
- A type that takes a hash or HMAC of .NET and is called HKDF, PBKDF2 or the like, or has
  a method called so, derives keys itself, as in Java (`src/crypto/dotnet/derives.rs`). One
  that leaves it to .NET's own type for that doesn't.
- A program that C# starts (`Process.Start`, `ProcessStartInfo`) is put together from texts,
  lists, constants and what methods are given, and read by the reader for shell scripts.
  The same code does that for built assemblies (`src/crypto/dotnet/commands.rs`). A part
  that isn't known is reported as running a command that is only known when it runs. So
  is a program whose name isn't known, as when an address is opened in a browser. So are
  a class that is made from `Process`, `Process.Start` that is handed on without being
  called, and `more.ForEach(words.Add)`.

F#, Visual Basic and the pages of ASP.NET (`.aspx`, `.cshtml`, `.razor`) are reported as
not read. Their assemblies are read.

## How Kotlin source is read

`src/crypto/java/kotlin.rs` parses `.kt` and `.kts` files into the same `Unit` as Java's
parser, so a checkout with both is one program, and a name can go from one to the other.
What Kotlin has and Java doesn't is told in the words that the compiler uses for it:

- What a file declares outside of all classes is in the class of the file, `AuthKt`, or
  the one that `@file:JvmName` says.
- A property has methods that give and set it, which Java can call and classes below can
  change. `field` is what it has itself.
- An extension is a method whose first parameter is what it extends. The same goes for
  `this` in it.
- In `apply`, `run` and `with`, a call without anything before it is on what they were
  given. `let` and `also` hand it on as `it`.
- A parameter that a call leaves out has the value that its declaration gives it.
- Types that aren't written are worked out from the value, as far as the checkout says.

`MessageDigest::getInstance` that is handed to another function is asked for with a name
that function has. The names given beside it are reported, and so is that there can be
others. What the compiler makes for `inline` functions of a dependency isn't in the
checkout, so an algorithm that only their code asks for is found in the artifact alone.

What Java connects with is read here too, and so are the functions that Ktor adds to its
client, such as `client.get("https://…")`. What a client is kept in often has no type in
the source, so for Ktor the imports of the file tell. A text without a `/` is taken for the
name of a header or the like.

Code that turns the check of certificates off is told as in Java, with the same walk over
its words (`kotlin/checks.rs`). Where a block, a `when` or `?:` decides whether to go on
with a connection, it is only said that this may turn the check off.

A class of the platform is asked for what it does also where the checkout declares
something for it by the same name, since a class's own methods go first. So is one whose
method the file imports by its name, which goes before what the package has. The check of
certificates knows other names for types (`import … as`, `typealias`), also from another
file when a function without a name or the session of `verify` has one. If another file gives
`checkServerTrusted` a name for its type, it is said that it may turn the check off.

The well-known libraries are the same as in Java, also under a name that an import gives
them (`import … as`).

For Android's key store, the mode is a call of its own, `setBlockModes("GCM")`. Which
cipher it is for is said by the generator that is given the same settings.

## How Dart and Swift source is read

![Each file is split into words, and its classes, functions and values are noted. Tables say what the names of each library mean. Once all files are known, the imports say which library a name is from. What a client connects to is followed to how it begins: https is TLS, http is nothing, and what is not known here is reported](mobile-source.svg)

The two write most things alike, so `src/crypto/mobile/` reads both and only keeps the
libraries apart. Neither is parsed to the end. A file has to have its texts, comments and
brackets in order; one that hasn't is reported as not read. What a name can be is followed
inside of its file: variables, fields, parameters, defaults, and what a function gives
back. A parameter that other files can fill is open, unless its name keeps it private.

In Dart:

- A name is only that of a package if the file can see it: by its own imports, with
  `as`, `show` and `hide`, by the file it is a `part` of, or by what an imported file
  passes on with `export`. `pubspec.yaml` says which folder `package:shop/…` is. If a
  name of a library is used and only a file that isn't in the checkout can bring it, the
  file is read in part. The verbs of HTTP, such as `get`, don't count for that.
- Constants with a text, such as `const digest = 'SHA-256'`, are known in all files.

A type that gets another name (`typedef A = AES`, `typealias A = AES`) is still that type
in the same file. Another file may use that name too: then the algorithm is told where the
name is given, or, when it takes more to tell which it is, the file is read in part.

In Swift:

- CryptoKit, swift-crypto and CryptoSwift need the import, in the file or for the whole
  module with `@_exported`. What C offers can come through a header that no Swift file
  names, so CommonCrypto and the Security framework don't.
- A type in the same module takes the place of a library's type with that name. A function
  doesn't, since both can be there and take different things: then the file is read in part.
  That is also so for a method `md5()` of the project beside the one of CryptoSwift.
- The name of the caller begins with the module, as in the program. That is the folder in
  `Sources`, or the one beside the Xcode project that has the project's name. A target that
  is called something else has a caller without a module.

A type alone, as in `let digest: SHA256`, is no use of it. A package or module whose name
sounds like cryptography and that no table knows is reported, since its calls are not told.

What a client of the web connects to says whether it uses TLS. `mobile/address.rs` follows
the address to how it begins: `https:` is TLS at the line of the call, `http:` and files
are nothing, and an address that isn't known here is reported as not read. This is for
`URLSession`, Alamofire, web views and `AsyncImage` in Swift, and for `dart:io`, `http`,
`dio`, web sockets and pictures in Dart. The type of what a method is called on isn't
followed, so a common name such as `get` counts if the file has the import and the address
or the name before it (`client.get`) fits. `Data(contentsOf:)` mostly reads files, and only
an `https:` address that is seen is told there. For Moya, addresses are in types of the
app, so it only gets the reason.

Code that turns the check of certificates off is looked for in `mobile/checks.rs`. Dart
asks a function of the program about each wrong certificate (`badCertificateCallback`),
and the walk that Java and C# use says what it answers. Swift hands the server to the
program: a function that takes it (`URLCredential(trust:)`) and never has the system look
at it (`SecTrustEvaluate…`) lets everyone through. What the system says has to decide, in an
`if`, `guard`, `switch` or `? :` before the credential is made or used. If it doesn't, or if
something else is asked, it is only said that it may. A credential that is always handed over,
with an answer beside it (`handler(ok ? .useCredential : .cancel…, credential)`), is one of
those: who calls the method can use it anyway. So is asking about another server, or if the
program has a function of its own that is called like the one of the system. An
`evaluate(_:forHost:)` for Alamofire is read in the same way. A name counts only if
every use of it is known to do nothing but read it. The server has to come from what the
system asks with (`challenge`) or from a constant of the function: a property can have
another one each time. If the program sets by which certificates or rules servers are checked
(`SecTrustSetAnchorCertificates`, `SecTrustSetPolicies`), it is only said that it may, since
these aren't followed. A credential can also come from elsewhere: a property, a function of
the app, or a method that is called by its name. So nothing is said about one that is handed
over only if it is `nil`, or is made right there or as a constant or variable of the same
function, by `URLCredential(trust:)`, `(user:…)` or `(identity:…)`. The first of these is
looked at as above. Any other one may take every server, and that is said, however the
answer beside it is written. What a module outside of the checkout
declares isn't known: it could have such a function or macro too. For this only the Swift files of a
checkout are read. C, C++ and Objective-C beside them (an `.m` file, a bridging header, a C
target of a package) can also set how servers are checked, and that isn't seen until
Objective-C source is read. Nor is Swift that a script writes while the app is built.

What is found in Dart can't be placed in the built app, because Dart's compiler keeps no
names of callers. Such source `ships` as `unknown`, also when the app has the algorithm.
