# How it works

![An artifact goes through the walk to the readers, and their findings to a document](design.svg)

**The walk** (`src/walk.rs`) opens an artifact and everything in it: archives in
archives, compressed layers, .NET programs with their assemblies behind them. It
hands each file once to every *detector*, with its bytes and its path from the
artifact's name on (`app.war!/WEB-INF/lib/a.jar!/a/B.class`). It is the only part
that unpacks, so it is the only part that has to keep the limits: the size of a
file, everything read, everything in memory, the number of files and the depth.
Reaching one is reported as something that wasn't read.

**Not read is where every file starts.** A detector has to say that it understood a
file, or name the parts it didn't. Until it does, or if it breaks on the way, the walk
reports the file. So a picture has to begin like one, text has to be text to its end,
and a tar is read behind its end mark. "Complete, and nothing found" is a claim, and
it is only made when nothing is left over.

**A detector** (the `Detector` trait in `src/lib.rs`) looks for one kind of thing.
It answers with findings, and with one of three states: covered, partial (and
which parts were not read), or not covered. The same bytes give the same answer
for the same versions of the walk and the detector, so answers can be kept by the
digest of an artifact.

**The cryptography detector** (`src/crypto.rs`) tells by a file's first bytes what
it is, and has a reader for each:

- *Go* (`crypto/go.rs`): every Go program has the names of its functions for stack
  traces, also when it was stripped. Its tables say which function each piece of
  code came from, also after inlining, so calls are followed back to who makes them,
  with the file and line. HMAC, HKDF and PBKDF2 are given the digest that is named on
  the same line.
- *Java* (`crypto/java.rs`): a class asks for an algorithm by its name. The code of
  every method is followed to tell which text goes to which call, and the names are
  then followed through the whole program (see below).
- *.NET* (`crypto/dotnet.rs`): there is a type for each algorithm, and the
  instructions of each method say which it uses, in which order. So a mode, a curve
  or a digest goes with the call it is for, also when another method of the program
  made the cipher.
- *JavaScript and TypeScript* (`crypto/node.rs`): these are shipped as text, often
  with every name made short. Each file is taken apart into its words, and names are
  followed to the module or text they stand for, also through what bundlers put
  around a module (see below).
- *Python* (`crypto/python.rs`): Python ships its source, so that is parsed, and
  names are followed through the whole program (see below). A table of libraries
  (`crypto/python/libraries.rs`) says what each call uses.
- *Certificates and keys* (`crypto/material.rs`): as files, in key stores, and as
  text inside any other file. Only the kind of a private key is ever kept.
- *Text* (`crypto/settings.rs`): settings that name cryptography aren't understood
  yet, and are reported as not read.

![A name is written in one class, goes through a field, a parameter and a method, and reaches the call that asks Java for it](java-names.svg)

Java programs often write the name in one class and ask for it in another. While the
classes are read, `crypto/java/program.rs` keeps which field, parameter and result
gives its text to which other. At the end it goes through them until nothing new
arrives. A name that reaches a call is used there. What can't be told is open, and so
is all that it reaches: the names that are known are still listed, and the class is
reported as one where an algorithm is chosen when it runs. A call on an object can
mean the method of any class below it, so more names can be listed than one run uses.
A helper that asks any of Java's classes for the name it is given would mix them up,
so there a name counts only for the class it belongs to: `HmacSHA256` is asked of
`Mac`, not of `Cipher`.
An array can be changed by whoever has it, so what a method puts into one goes back
to where the array came from, but not to others who only gave theirs to the same
method. A method that the platform can call has open parameters.

![In a bundle, a short name leads through the bundler's own functions to the crypto module, and another to the text that names the algorithm](node-names.svg)

JavaScript has no list of what it calls, so `crypto/node/tokens.rs` tells code from
texts, patterns and markup, and `crypto/node/program.rs` finds what each name was
given. A name that can be something else too is open. An open name for the algorithm
is reported as chosen when the program runs, and code that can't be taken apart is
reported as not read. There is no full parser: only calls, names and values matter,
so new syntax seldom gets in the way. A library bundled into an app loses its name
when it is made small, and then only its fixed numbers show it, such as the first
ones of SHA-256. That is listed as weaker evidence than a call.

![A Python file becomes a table of what each name can be. After the last file, a question is followed back through modules, parameters and fields to a library or a text](python-names.svg)

Python is read the other way around. Each file is parsed once (`lexer.rs`,
`parser.rs`) and lowered to what every name, field, parameter and result can be
(`module.rs`), without its order: `if` and `else` both count. Nothing but that is
kept. After the last file `flow.rs` follows every call back to where its function
came from, so it doesn't matter how a library was imported or renamed. When that ends
at a known library, `ask.rs` follows the arguments that the table names. What ends
at nothing in the artifact is open, as in Java.

- A parameter is open when others can call its function. When all callers are known,
  it is only what they give.
- A project's own class named `AES` or method named `sha256` is not a library, because
  its name ends in the project. A name in a comment or a text is not a use.
- A checkout and a wheel give the same finds: callers are spelled by the name a
  module is imported by, not by its path.
- Compiled files (`.pyc`) aren't decompiled. One that says it was made from a source
  next to it is read with that. Any other is reported as not read.
- Code that is made when it runs (`exec`, a module whose name isn't known) can't be
  followed, and is reported. So is each library that is asked for and isn't there.

**The documents** (`src/cyclonedx.rs`, `src/sarif.rs`) use the words and enums of
their standards. What has no place there is a property with the tool's name in
front, which is the extension both standards provide.

## Choices

- Built files are read instead of source code, because they are what runs: they
  have the dependencies, and what the linker left out is not in them.
- Artifacts are hostile input. Nothing is run, unsafe code is forbidden, sizes and
  counts are checked before memory is taken for them, and arithmetic stops at an
  overflow in release builds too.
- What may be read of an artifact grows with its size, up to a fixed limit. A small
  file that unpacks to gigabytes is stopped early, and is reported as not fully read.
- What a reader does with a file is counted as work, for each file and for the whole
  scan, because a small file can ask for hours. The texts that are kept are counted
  too. Both count bytes and not time, so a slow machine gives the same answer.
- The parsers for class files, .NET metadata, DER and Go tables are written here.
  Each reads only the small part that is needed, and a general library would bring
  more code to trust.
- `COVERAGE.md` comes from the tests, so it can't promise what they don't show.
