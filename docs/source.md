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
- Commands that Java code runs, and `Class.forName`, are not looked for yet. Nothing is
  said about these.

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
- Commands that C# code runs are not looked for yet. Nothing is said about these.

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

The well-known libraries are the same as in Java, also under a name that an import gives
them (`import … as`).

For Android's key store, the mode is a call of its own, `setBlockModes("GCM")`. Which
cipher it is for is said by the generator that is given the same settings.
