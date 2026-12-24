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
- *Native programs* (`crypto/native.rs`): ELF, PE and Mach-O files of C, C++ and
  whatever has no reader of its own. Three things show what they use, see below.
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

![A native program is looked at in three ways: the functions it names, the arguments of their calls, and fixed tables](native.svg)

A native program has to name each function it takes from a library, also when it was
stripped. `native/names.rs` knows what those of OpenSSL, GnuTLS, libgcrypt, Nettle,
libsodium, Mbed TLS, wolfSSL, Windows and macOS stand for. Many functions take the
algorithm as a name or a number, so `native/calls.rs` finds their calls and looks at
what was put into the registers right before. Where that can't be told, the names in
the program's data are listed as only being there. Cryptography that a program brings
itself is known by the names of its functions, or by the numbers and tables that an
algorithm can't do without (`crypto/marks.rs`). Some algorithms have none, and names
can be anything, so a program with code of its own is always reported as read in part.
Libraries that a program needs and that aren't in the artifact are named, and so are
those that it can load while it runs (`dlopen`, `LoadLibrary`). A program for Linux can
do without its list of sections, and then `native/loaded.rs` reads what the one who
loads it reads. Where a program still has what a debugger needs,
`native/lines.rs` gives each call the file and line of its source.

*The source of C and C++* (`native/source.rs`) is split into words, not compiled. The
same tables say what a function means, and constants such as `EVP_PKEY_RSA` still have
their names. Which side of an `#ifdef` is built can't be known, so both are read, and
each side starts with the braces that were open before it. Functions are named as in
the program, `app::Auth::login`, so that the two can be matched.

**Container images** (`src/image.rs`) are archives of layers, which lie on each other
in the order that a document in the image gives. The walk remembers the paths in each
layer, as digests, and the marks that delete files of the layers below. So each find
has its layer, whether that came with the base image, and which later layer replaces or
deletes the file. A base image is told by the image's history: it ends by saying what
to run, and what is built on it follows. If the history doesn't show that, nothing is
said about it. A layer that is named and isn't there is reported as not read.

Every part of an image has its digest computed while it is read. One that is not what
the image says is reported, and nothing that the image says about it is repeated: not
its digest, and for the image's settings not its history. Images for several
processors can share a layer, so where a find is told for each of them, if they differ.
Text of an image goes into a report only as far as it can't carry a secret or act on
a terminal: the first word of a command, and never an address.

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
