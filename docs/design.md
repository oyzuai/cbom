# How it works

![An artifact goes through the walk to the readers, and their findings to a document](design.svg)

**The walk** (`src/walk.rs`) opens an artifact and everything in it: archives in
archives, compressed layers, .NET programs with their assemblies behind them. It
hands each file once to every *detector*, with its bytes and its path from the
artifact's name on (`app.war!/WEB-INF/lib/a.jar!/a/B.class`). It is the only part
that unpacks, so it is the only part that has to keep the limits: the size of a
file, everything read, everything in memory, the number of files and the depth.
Reaching one is reported as something that wasn't read. The walk visits folders
from a list of paths still to visit. It reads eight archive levels by default,
with a maximum of sixteen when a caller supplies a different limit.

**What packages are made of** (`src/unpack.rs` and the files in `src/unpack/`) has a
reader for each format. It gives the files in a package back to the walk, so every
limit holds for them too, and pays for each step it takes, so that millions of empty
entries have an end. Scripts that run when a package is installed, and its signature,
are shown as files of their own: `a.rpm!/(scripts)/postin.sh`. Compressed files are
opened by libraries, which get no more memory than the header asks for, and nothing
at all if that is too much.

Whatever stands behind the end of something is a file too, called `(behind the end)`.
No decoder decides that the rest doesn't matter: each reads one stream, and the walk
goes on with what is left. A member of an `ar` archive that calls itself a table of
names is only passed over if it is one.

Chrome extensions put a CRX2 or CRX3 header before the ZIP. The walk shows the
header as `(signature)` and opens the ZIP at the package's own path. Firefox
XPI, VS Code VSIX, and Lambda deployment and layer ZIPs go through the same
ZIP reader.

The cryptography reader lists the public keys and signing algorithms declared
in CRX headers. It also reads signer algorithms and certificates in Firefox's
`META-INF` PKCS #7 and COSE signatures and in VS Code's `.signature.p7s` files.
PKCS #7 signatures use the same certificate and key reader as other signed files.
These findings describe the signing metadata carried with the package.

For Windows programs and MSI packages, the inventory keeps the Authenticode
file digest distinct from each signer's declared digest and signature algorithm.
A nested signature (Microsoft OID `1.3.6.1.4.1.311.2.4.1`) can use a different
digest. The reader follows legacy [countersignatures](https://www.rfc-editor.org/rfc/rfc5652#section-11.4)
and [RFC 3161 timestamps](https://www.rfc-editor.org/rfc/rfc3161#section-2.4.2),
including the timestamp message imprint. It shares a limit of 32 nested values
and four levels across a signed message. Unknown attributes or incomplete
metadata leave an unread reason. The scanner does not verify signatures,
certificate trust or claimed signing times.

With OpenSSL, osslsigncode and the built CLI on PATH, run
`python3 ci/test_authenticode.py` for the PE and MSI compatibility matrix.
The test creates a temporary key and certificate and signs copies of the corpus
fixtures with SHA-1, SHA-256 and both. It does not run the signed programs
or contact a timestamp service.

Disks, file systems and Flatpak apps are read here and there instead of from one end
to the other, so they can be larger than memory. Each is a `Disk` that gives the
bytes at a place: a file on the disk of this machine, one in memory, a part of
another, or the image of a virtual machine, which unpacks its pieces as they are
asked for. The file systems (`src/unpack/tree.rs`) go through the folders once, and
say so if one is inside itself. What stands before the first and behind the last
block of an image is shown as a file too, because a jar put there still opens. So is
whatever stands between the partitions of a disk, what no table of a virtual disk
leads to (`(unused)`), each of its snapshots, and each extended attribute of a file,
where Linux and macOS keep signatures. An image that changes while it is read is reported, and
gets no digest.

Installers for Windows are read in the same way: an msi is a small file system with
tables that say where the files of its cabinets go. One in a single file is a program
with an archive behind its end or among its resources, so a program is shown as a
file, and what is attached to it is opened. Texts and scripts from the tables of an
installer are files too: `a.msi!/(scripts)/MakeKey.vbs`. Tables can name the same
long text many times, so each use of it is paid for and counted as memory.
The reader checks string references, column definitions and the ranges of
known integer fields. A table with unfamiliar numbers or inconsistent fields
is also read as a file under `(tables)/`.

Disk images for a Mac are told by their last bytes, so one that is inside another
archive is only opened once all of it is there. It holds pieces that are compressed
one by one, and in them a disk with HFS+ or APFS. Both file systems can compress a
file and keep it beside its contents, which is undone too. An installer package is a
list of files in XML with an archive in it. LZFSE and LZVN, which Apple uses for all
of these, have a decoder of our own (`src/unpack/lzfse.rs`). Volumes that are sealed
or behind a password, and the older files in snapshots, are named as not read. What a
disk says of its own parts is compared with those parts, and shown as a file if it says
something else. A link to `/Applications` is left out below, because a disk
image has one to drop the app on.

**Disk metadata.** Coverage follows files and their extended attributes. A
timestamp, a volume identifier, fixed Finder information in a catalog record,
and a checksum in a disk image describe something else. Their values alone do
not count as files or cause an unread report. Even ordinary dates in a single
image can occupy hundreds of distinct bytes. There is no size threshold across
these fields and no test for whether a date looks ordinary. A covered result
does not certify these values or cover unallocated file system blocks. This
exception applies only to the defined fields. It does not extend to extra
bytes in a record or to a field that contradicts the structure it describes
where the reader checks that structure.

APFS transaction numbers have a separate rule. Consecutive copies of a number
usually describe one change to many blocks. For each container we count runs
of equal numbers in read order. Each run costs the bit width of the largest
number plus the bit width of the total count of numbers. The allowance is
256 bits across the whole artifact, including other images inside it. At
exactly 256 bits nothing extra is shown. The container that takes the total
over 256 bits and subsequent containers also supply their transaction numbers
as a file named `(changes)`. The reader checks that file like any other.

**Links** (`src/links.rs`) are followed inside the artifact once everything is open. A
link to something that is in it says nothing new. One that leads out of it is reported,
since nobody has seen what is there. The layers of an image count as one here, and so
do the two parts of a Debian package. Links to `/dev`, `/proc` and `/sys` are left
out, because what is in those is made while the system runs. `/run` is too, but a
container gets its keys there, so only a few places in it are left out.

![The walk gives a package or a disk to the reader of its format, which gives back the files, the install scripts and the signature](packages.svg)

**Not read is where every file starts.** A detector has to say that it understood a
file, or name the parts it didn't. Until it does, or if it breaks on the way, the walk
reports the file. So a picture has to begin like one, text has to be text to its end,
and a tar is read behind its end mark. "Complete, and nothing found" is a claim, and
it is only made when nothing is left over.

**A detector** (the `Detector` trait in `src/lib.rs`) looks for one kind of thing.
It answers with findings, and with one of three states: covered, partial (and
which parts were not read), or not covered. The same bytes give the same answer
for the same versions of the walk and the detector, so answers can be kept by the
digest of an artifact. Nobody raises these versions: `build.rs` makes one out of the
source, `knowledge/`, `Cargo.lock` and `Cargo.toml`, so any change to them is another version.

**The cryptography detector** (`src/crypto.rs`) tells by a file's first bytes what
it is, and has a reader for each:

- *Go* (`crypto/go.rs`): every Go program has the names of its functions for stack
  traces, also when it was stripped. Its tables say which function each piece of
  code came from, also after inlining, so calls are followed back to who makes them,
  with the file and line. HMAC, HKDF and PBKDF2 are given the digest that is named on
  the same line. In Go source the resolved package determines the argument
  positions for PBKDF2, bcrypt, scrypt and Argon2. The reader follows their
  literal work factors, simple shifts and the numbers it can follow by name.
  A compiled Go call has no corresponding source expression available.
- *Java* (`crypto/java.rs`): a class asks for an algorithm by its name. The code of
  every method is followed to tell which text goes to which call, and the names are
  then followed through the whole program (see below).
  Well-known libraries are known by their methods (`java/libraries.rs`), as
  `DigestUtils.sha256Hex`, also where the library itself isn't in the artifact.
  What TLS offers is up to the Java that runs them, so that is told by the file
  `release` of a Java in the same artifact (`crypto/java/runtime.rs`). Without one, the
  answer says that it isn't known.
  A program that it starts, as in `new ProcessBuilder("openssl", …)`, is put together
  word by word (`java/commands.rs`) and goes to the reader for shell scripts.
  Algorithms that a class does itself are told by the numbers in its code
  (`java/numbers.rs`), with the same list as for programs. At a PBKDF2
  factory's `generateSecret` call, a `PBEKeySpec` built in the same method
  supplies the iteration count. The factory type and its algorithm must resolve.
  A spec from elsewhere gives an open iteration count. HKDF and its like have no
  such numbers. A class that takes a hash or HMAC of Java is known as one by what it or
  a method of it is called (`crypto/derivations.rs`), so not when names were shortened.
- *Android* (`crypto/java/dex.rs`, `crypto/android.rs`): an app has all of its classes
  in one file, in Android's own form. They are read like Java's (see below).
- *.NET* (`crypto/dotnet.rs`): there is a type for each algorithm, and the
  instructions of each method say which it uses, in which order. So a mode, a curve
  or a digest goes with the call it is for, also when another method of the program
  made the cipher. The addresses that it connects to are followed through all of the
  assembly (`crypto/dotnet/addresses.rs`). The instruction reader uses the call
  stack to read PBKDF2 iteration arguments. The C# reader uses the resolved
  overload and the argument expression. A legacy two-argument constructor uses
  the default, which is only numbered for a documented .NET target.
  Only `https:` in an address says that
  `HttpClient` uses TLS. Algorithms that a type does itself are told by its numbers
  (`crypto/dotnet/numbers.rs`), and HKDF and its like as in Java
  (`crypto/dotnet/derives.rs`). A program that it starts with `Process.Start` is put
  together where all addresses are known (`crypto/dotnet/commands.rs`), and goes to the
  reader for shell scripts.
  C#, Visual Basic and ASP.NET page code use the same member reader through
  [the .NET source resolver](source.md#how-visual-basic-and-aspnet-pages-are-read).
  [Third-party .NET library calls](dotnet-libraries.svg) share one member table with
  the [C# source reader](source.md#how-c-source-is-read). The assembly reader takes the
  owner from metadata. Source follows the names and types in the checkout before
  asking the table. Selected APIs also take a literal algorithm name from the call.
  Both readers record one reason per library per file for unresolved uses, including
  an unused known library import in source.
- *Native programs* (`crypto/native.rs`): ELF, PE and Mach-O files of C, C++ and
  whatever has no reader of its own. Three things show what they use, see below.
  In C source that includes OpenSSL's EVP header, the reader takes PBKDF2
  and scrypt work factors from direct calls. It follows single-valued
  assignments and macros within the same file. Calls through pointers and
  imported values held elsewhere have no static work factor.
- *WebAssembly* (`crypto/native/wasm.rs`): modules and components, as files or packed
  into a script. They are read like native programs, see below.
- *JavaScript and TypeScript* (`crypto/node.rs`): these are shipped as text, often
  with every name made short. Each file is taken apart into its words, and names are
  followed to the module or text they stand for, also through what bundlers put
  around a module (see below).
- *Rust* (`crypto/rust.rs`): the names of functions carry the types they were made
  for, and most releases have none (see below).
  The Rust source reader takes work factors from known PBKDF2 and bcrypt
  calls and from scrypt and Argon2 parameter constructors. A single literal
  shift and a numeric constant in the same file can supply an argument.
  A builder or wrapper that the source reader can't follow leaves the value open.
- *Python* (`crypto/python.rs`): Python ships its source, so that is parsed, and
  names are followed through the whole program (see below). A table of libraries
  (`crypto/python/libraries.rs`) says what each call uses.
  A function or class that does HKDF, PBKDF2 or the like itself is known by its name,
  where it or a helper of it takes a hash (`crypto/python/derives.rs`).
  Password-stretching arguments come from the same call and name reader.
  It follows positional and keyword arguments of resolved PBKDF2, scrypt,
  bcrypt salt generation and Argon2 calls. It reads integer literals,
  including small literal left shifts, and names with one known value.
  Calculated or spread arguments with no known value are open on the occurrence.
  Calls whose library or algorithm can't be resolved keep the existing
  incomplete-read reporting.
- *PHP, Ruby, Perl and Lua* (`crypto/scripts.rs`): they ship as they were written, so
  the code itself is read, in packages, phar files and finished apps (see below).
  PHP's `password_hash` takes its work parameters from the options array,
  including named options and values followed in the same file. An omitted
  option uses the library default. When the array comes from code the reader
  can't follow, the work parameters are open on the call.
  PHP keeps function, constant and class imports in their own namespace block,
  including grouped imports. An OpenSSL key generation call with a literal
  options array, passed directly or set in the preceding statement, can select
  a built-in key type such as `OPENSSL_KEYTYPE_X25519`
  directly or through an adjacent assignment. RSA is the default when the
  options omit the key type. Computed keys, duplicate keys or a possible write
  to the selected variable can leave the choice open.
  Ruby reads the positional count in OpenSSL's PKCS5 module and keyword
  work parameters in its KDF module, plus the cost of a bcrypt creation
  call. A spread that can supply a work parameter leaves it open.
- *Elixir and Erlang* (`crypto/beam.rs`): BEAM modules are read in releases,
  `.ez` archives and the `contents.tar.gz` in Hex packages. The source reader
  (`crypto/beam/source.rs`) follows literal calls in `.ex`, `.exs`, `.erl` and
  `.hrl` files using the same operation and TLS tables as the bytecode reader.
  It reads simple aliases, imports, module attributes, pipes and Erlang defines
  in the same file. It does not evaluate code or expand macros. A cryptography
  name next to an unresolved macro can leave an unread reason. Files are bounded
  by 200,000 tokens, 48 nested groups, 48 block scopes and the scan work budget.
- *Apps for iPhones and Macs* (`crypto/native/apple.rs`, `swift.rs`): their programs
  are native ones, with calls and a signature that only Apple's systems have (see
  below).
- *Certificates and keys* (`crypto/material.rs`): as files, in key stores, and as
  text inside any other file. They are indexed by public key when it can be read.
  For the Chrome plan, the X.509 reader takes the CA flag from basic constraints,
  the key identifiers from SKI and AKI, and the allowed purposes from EKU. It
  checks the lengths of the signature and those extensions. Unread fields are
  reported where the certificate can have a Chrome-plan role. Other extensions
  are read as opaque values.
  P-256 is recognised by its name or its explicit curve parameters.
  Once all files in the artifact have been read, the issuer's encoded name and
  key identifier are matched to a CA's encoded subject name and key identifier.
  The issuer's curve and the signature width determine the issuer role.
  This compares the certificate fields without verifying a signature or building
  a trust chain. CycloneDX keeps each certificate, and SARIF counts CA keys once
  per file. [Certificate flow](chrome-p256.svg).
- *DNS records and BIND keys* (`crypto/dns.rs`): DNS master files are identified
  by their records, including inherited owners, optional class and TTL, comments
  and parentheses around continued data. Master file names can contain escaped
  characters, slashes, and non-ASCII labels. BIND `key` blocks at the top level
  and within a `view` report the configured TSIG algorithm. BIND DNSSEC and
  TSIG key files report the algorithm and the presence of the key, with an RSA size
  when the modulus can be read. Key and secret values stay out of the report.
- *Settings and scripts* (`crypto/settings.rs`): Kubernetes, Helm, Terraform, Ansible,
  Dockerfiles, CloudFormation, Bicep, Pulumi, Puppet, Chef, Java, Tomcat, Jetty, WildFly,
  Liberty, IIS, nginx, Apache, HAProxy, Envoy, OpenSSL, SSH, shell, SQL, PowerShell,
  batch files and the classic .NET Framework each have a reader, and one table says what
  a setting means.
  [settings.md](settings.md) describes it, and lists which are still missing.
  A long value of a TLS setting is reported as not read. The same rule applies
  when the file reaches its settings budget.
  Postfix reads logical `main.cf` assignments and `master.cf` service overrides
  with a shared table for TLS settings. Unbraced and braced overrides use the
  final value in their own service. Whole parameter references resolve once
  within that scope. Missing, nested and conditional references, unknown TLS
  parameters and values, and malformed override syntax leave unread reasons.
  The stunnel reader uses each service's effective settings, starting with
  the global defaults. Includes
  and unfamiliar OpenSSL commands leave unread reasons. Secret settings
  supply a fixed label without their value.
  The Caddyfile reader walks logical lines and directive blocks with a bounded
  stack. It reads site addresses and TLS blocks, HTTPS upstreams, HTTP
  transport settings, certificate authorities, ECH settings and password
  hashes. Imports and named route invocations, dynamic directives and values,
  unsupported block layouts, client certificate policies, ECH publication modules
  and other TLS options leave unread reasons. Settings from reusable blocks are only active at a
  use of the block.
  The stored password reader takes numbers from the bcrypt, Argon2 and
  SHA-crypt headers. It recognizes the modular fields before the opaque
  payload. Other encodings give the algorithm where the setting identifies it.
- *Any other text* that names cryptography is reported as not read.

![DNS text is checked as a master file or BIND key configuration before findings and unread parts are reported](dns.svg)

DNSKEY, CDNSKEY, KEY and BIND KEYDATA name the key algorithm, including the
modulus bit length of RSA public keys. BIND KEY records and private key files
recognize HMAC algorithm numbers 157 and 161–165. DS and CDS name the key
algorithm and digest. RRSIG and SIG name the signature algorithm. DNS key,
signer and delegation records accept the IANA algorithm and digest mnemonics. NSEC3 and
NSEC3PARAM name the hash. TLSA names TLS and the matching hash, when present.
SSHFP names the public key algorithm and fingerprint hash. BIND `trust-anchors`,
`managed-keys` and `trusted-keys` name the algorithms in their key and digest
entries. The CDS and CDNSKEY deletion signals carry no algorithm. These are inventory
findings. They do not verify signatures or resolve delegations.

TXT records can declare a DKIM public key across several character strings. The
reader recognizes RSA and Ed25519 and any declared SHA-1 or SHA-256 hash. RSA
defaults when the key type is omitted, and a withdrawn key carries no algorithm.
The reader also recognizes legacy record types such as GPOS, PX and NXT and
locator records such as NID, L32 and L64.

The reader reports unknown numbers, malformed recognized records, unread RSA key
sizes, and TLSA associations that contain a full certificate or key. It names
`$INCLUDE` and `$GENERATE` without opening other files or expanding ranges.
RFC 3597 generic record data and other cryptographic record types, such as
CERT, DLV, TA, IPSECKEY, OPENPGPKEY, HIP, SMIMEA, TKEY, TSIG, ZONEMD and
RKEY, are reported as unread. A zone's unread records are listed by line. It
reads text master files and reports other BIND
statements, including includes and DNSSEC policy blocks, as unread.
The reader reports when it reaches the record or work limits. A file with a line
that is not a record is read for other settings too. Without an SOA record or
`$ORIGIN`, such a file is reported as unread, because notes can show a record.

![Source readers and ELF evidence lead to the same Linux Crypto API name parser](linux-kernel.svg)

The Linux Crypto API takes algorithm names such as `cbc(aes)` and
`authenc(hmac(sha256),cbc(aes))`. The parser in `crypto/linux_kernel.rs` reads the
templates and their arguments together. It limits name length and nesting, and
recognizes the usual names and driver spellings for the algorithms it knows.
The findings keep the kernel name alongside the algorithm names used in the bill.

- Source readers recognize `AF_ALG`, `PF_ALG` and `sockaddr_alg` in code, and
  socket calls with family 38. The family can come from a constant, macro or
  local assignment. Declarations in address-family tables, comments and quoted
  text do not count as uses. Where the address is unresolved, the source is
  reported as partially read.
- C and C++ read named and positional `sockaddr_alg` initializers, literal
  assignments and string copies into a named address. Calls to a helper that
  supplies a Linux Crypto API type and name can indicate partial coverage.
- Rust follows `libc::sockaddr_alg` and its imported aliases to struct literals
  and explicit variable and parameter types. It reads literal field values,
  slice copies and C string copies. It reads literal type and algorithm arguments
  to nix's address constructor. Socket wrappers or field changes that need more
  value flow are reported as partially read.
- Go reads the `Type` and `Name` fields of `golang.org/x/sys/unix.SockaddrALG`
  literals through the import that names the type. An address built in steps or
  with a field the reader cannot resolve is reported as partially read.
- Python follows the family given to `socket.socket` and the address tuple passed
  to `bind` on the same socket. An unresolved address or a socket whose bind
  could not be followed is reported as partially read.
- Visual Basic and C# source follow their own string and comment rules. C#
  interpolation expressions and code from possible conditional branches are
  searched. In Razor and Web Forms, the same check reads the page's code.
  Where the boundary between code and text is uncertain, the check searches
  the whole file and reports partial coverage. A socket whose Linux family is
  visible and whose algorithm depends on the address passed at run time is
  reported as partially read.
- ELF data can contain a populated `sockaddr_alg`. The reader checks the address
  family and the positions of the type and name in the Linux UAPI layout. A call
  to `socket` and separate strings naming a compatible type and algorithm also
  count as evidence. Bare names require a socket call with the Linux Crypto API
  family. If the call's family is unresolved, only parenthesized algorithm names
  count. The finding says which evidence it used. A call with the Linux Crypto
  API family and no readable name is reported as partially read.

The kernel's CRC32C checksum does not produce a cryptography finding or an
incomplete-read reason. A default RNG selected through `stdrng` is reported as
chosen at runtime.

Kernel module allocation calls and dm-crypt settings are outside this reader.
The interface and names come from the [Linux UAPI header](https://github.com/torvalds/linux/blob/master/include/uapi/linux/if_alg.h),
[userspace interface](https://docs.kernel.org/crypto/userspace-if.html),
[Crypto API architecture](https://docs.kernel.org/crypto/architecture.html) and
[Crypto API examples](https://docs.kernel.org/4.18/crypto/api-samples.html).

![A name is written in one class, goes through a field, a parameter and a method, and reaches the call that asks Java for it](java-names.svg)

### Java and Kotlin library calls

![Source and compiled calls meet at the same library table. Imports and resolved source types also go through the external library check.](java-library-meanings.svg)

The source reader resolves a call's owner before looking up the method or constant.
It follows qualified calls, static imports, Kotlin import and type aliases, explicit
and inferred receiver types, constructors and `super`, and callable references.
It also follows fluent calls with known return types and Kotlin properties backed
by recognized Java getters, including through implicit receivers.
With an implicit Kotlin receiver, the reader falls back to an import when it
can rule out an applicable receiver member. It reports the call as unread when
an import could apply and receiver lookup is inconclusive.
The class and DEX readers use the same owner and member rules for calls and references.

A name in a package of the Java platform is the platform's type. This applies
to names in the current package, explicit, wildcard, and module imports, qualified
and nested names, aliases, and types reached through inheritance. The source reader
reads method bodies in platform source trees. The modules for Kerberos, SASL and
XML signatures choose their algorithms by themselves or in a document. The
source reader reports calls that start or use cryptography in these modules as
unread. Queries about a name, a ticket or an element don't add a finding.

A cryptography library can offer several algorithms through one call. The reader
reports a known owner and member as unread when the arguments, provider, negotiated
settings or later builder steps leave the algorithm open. A builder can still
give a known result type, so a later call can report a fixed algorithm. The SSH
clients give protocol evidence at `connect`. Their negotiated algorithms are
chosen by the peers. Reflection on a known library and unresolved members of
tracked library types give unread evidence. A callable name alone provides no
algorithm evidence.

The fallback examines wildcard and alias imports as well as the resolved types
of source expressions, including fully qualified receivers and constructors.
For parameter fields it checks the declaring type and field regardless of
capitalization. It reads qualified references, including fully qualified names,
and names brought in by single or wildcard member imports. It also follows field
access through values with a resolved type. This works whether the value is
passed directly or saved in a variable. A field on a resolved type
with an explicit field table is named as unread if the table omits it. A bare
unlisted name needs a single wildcard member import that can supply the field.
An explicit import belongs to the checkout when its type, alias or member is
declared there. Simple type names can resolve through the current package or a
wildcard import. Supertypes, type arguments, bounds, and class values in
annotations use the same type resolver. A known algorithm on a supertype is
reported at the declaration. Compiled scans track read classes by their full name.
The fallback skips platform namespaces and checks whole words in unlisted
package or class names, with boundaries for camel case, acronyms and separators.
Unexplained types from listed libraries give an unread reason in source and
compiled files. Bouncy Castle's ASN.1, utility and math packages, its exceptions and
its provider registration types are excluded from that rule. Unlisted names without a
recognized word and types that require external classpath resolution remain
outside the fallback.
Compiled files can lose constant names through inlining. The bytecode reader
only uses the names and arguments that remain.

Spring password encoder constructors report the numbers at the call. The
version-named PBKDF2, scrypt and Argon2 presets report documented defaults.
The bcrypt constructor without a strength uses the documented library cost.
In the three-argument PBKDF2 constructor, the iteration count follows the
secret. In the four-argument forms, it follows the salt length. The two-argument
constructor uses the library's iteration default. A hash-width argument sets
the output size. The reader reports the hash when it can resolve the encoder's
effective configuration. Superclass constructor calls leave the hash open.
Unknown constructor forms, preset forms and encoder
members are reported as unread. Constructor references and inherited encoders
identify the algorithm without supplying work parameters. Unresolved inheritance
and configuration references leave an unread reason. A project
field or a constructor parameter whose value is open gives work parameters
chosen when the program runs.

Bouncy Castle reports work at `PKCS5S2ParametersGenerator.init`,
`SCrypt.generate`, and the Argon2 builder methods for iterations, memory and
parallelism. A builder setting has its own occurrence, including in a fluent
chain. Memory given as a power of two is expressed in KiB. The reader leaves
unsupported builder operations and call shapes unread and does not infer a
builder's effective configuration across methods.

`SecretKeyFactory.generateSecret` reads the iteration argument of a local
`PBEKeySpec`. The factory can be created there, passed through a local alias,
held in a final field with a known assignment, or recreated with `getAlgorithm()`
on that factory. An unknown factory for a known key specification leaves an
unread reason. The reader follows neither arbitrary factory-returning methods
nor mutable field contents at runtime.

C# source and IL report the number assigned to Identity's `IterationCount`
and the work factor passed to BCrypt.Net's `HashPassword`. The Identity
setting is separate evidence from the hasher call. The hasher's compatibility
mode and configurable options determine which settings are used. The IL
reader reports work parameters from supported derivation calls. Unresolved
method references and implementations leave an unread reason.
In C# source, Identity configuration through a service collection can use
explicit imports or the imports supplied by the Web SDK project and its
directory configuration. The reader follows inline configuration callbacks.
Unresolved callbacks, configuration bindings, and project imports leave unread
reasons where the reader needs them to interpret a call.

The JavaScript reader looks for PBKDF2, scrypt and Argon2 work options on
resolved `@noble/hashes` calls, including renamed imports and their async
forms. It reads the PBKDF2 digest when the hash argument resolves to a known
hash from that package. Unresolved options leave affected values open. Option
shapes with unconfirmed required keys leave work parameters unread. Literal
powers of two are read within the safe integer range.
Left shifts follow JavaScript number semantics. Unsupported argument forms and
references whose calls cannot be followed give an unread reason.

Ruby's Argon2 gem supplies passes and lanes directly and expresses its memory
option as a base-two exponent. The reader converts that exponent to KiB.
It reads literal options and reports library defaults where they apply.
Options it cannot resolve leave work values open.
The scrypt gem can take explicit `n`, `r` and `p` values or a cost string
containing those three numbers. Its configured costs are chosen at runtime.

#### Newer Java and Kotlin algorithms

![JCA names and resolved library members both reach the common algorithm table. Unknown parameter choices make the file partial.](java-newer-algorithms.svg)

JCA factories use names written in calls, including through a changed import
name. The JDK's `NamedParameterSpec` constants and Bouncy Castle's parameter
constants use the declaring type and field. `SSLParameters.setNamedGroups` and
the key factories use one finding for each hybrid, whose name lists both
algorithms. Finding one hybrid does not add separate findings for its parts.

Bouncy Castle's lightweight signer, key pair generator and encapsulation methods
name the algorithm those classes implement. The parameter fields name the
selected set. A stateful specification constructor whose arguments have not
been interpreted gives the family and an unread reason. Unknown parameter names,
unresolved values, and unlisted members of the tracked types give unread
reasons. Reflective calls and provider lookups whose algorithm cannot be resolved
also use the existing unread reporting. The scanner does not read JCA provider
registration as a use, or infer which TLS group will be negotiated.

The AndroidKeyStore provider uses the same key factories and parameter builder as
other Android code. Looking up the keystore alone has no key algorithm.
AndroidX Security Crypto 1.1.0 has one `EncryptedFile` scheme and one `MasterKey`
key scheme. Their constants and corresponding builder calls give AES-GCM with
a 256-bit key. Supplying a custom `KeyGenParameterSpec` leaves the master key
choice open at that call. The two Kotlin extensions have named JVM facades.

The registry keeps submission names such as `Kyber768` separate from their later
standards. A finding gives the later name in `standardized_as` when there is a
successor. The source-to-artifact join can match a bare submission name with
one of its own parameter sets. The relationship describes the submission and
standard. For example,
Bouncy Castle 1.77's `KyberParameterSpec.kyber768` selected Kyber, while 1.82
retains the deprecated field and backs it with ML-KEM parameters.

The rows cite FIPS 203, 204 and 205 (August 2024), RFC 8391 (May 2018),
RFC 8554 (April 2019), RFC 10024 (August 2026), the Falcon submission, and the
Bouncy Castle 1.77 and 1.82 parameter APIs. The JDK service names were checked
against the SUN and SunJCE provider classes in OpenJDK 26+35. A family is supplied
only where CycloneDX 1.7 has a value for it.

Java programs often write the name in one class and ask for it in another. While the
classes are read, `crypto/java/program.rs` keeps which field, parameter and result
gives its text to which other. At the end it goes through them until nothing new
arrives. A name that reaches a call is used there. What can't be told is open, and so
is all that it reaches: the names that are known are still listed, and the class is
reported as one where an algorithm is chosen when it runs. A call on an object can
mean the method of any class below it, so more names can be listed than one run uses.
A helper that asks any of Java's classes for the name it is given would mix them up.
There a name is used for the class it belongs to: `HmacSHA256` is asked of `Mac`, not
of `Cipher`. One that means something to several of them, as `RSA` does, is listed
with all its meanings, and the class is reported as one where it is chosen.

  The class reader also follows Scala objects, fields and captured lambda
  arguments. String builders and `StringConcatFactory` can join known pieces of
  a name. Groovy's `IndyInterface` and runtime adapters supply names of methods,
  constructors and properties. The reader follows the pieces of a Groovy
  interpolated string in order. Clojure's `Reflector` supplies a receiver, a
  member name and sometimes an argument array. Resolved targets go to the
  ordinary JVM call reader. A constructor or a JCA factory can identify the
  receiver of a later call. With an unknown receiver, a name such as
  `setEnabledProtocols` is enough to report a gap. An ordinary name such as
  `get` needs a clue in its arguments or a class that has the method.
  For reflection and runtime code loading, the reader uses the receiver type
  or namespace. When the receiver type is erased, it looks for supporting
  names and types in the same class.
  Legacy Groovy call-site arrays with recognizable names are reported as unread.
  A name that depends on a `StringContext` library call
  or a Clojure var can also remain open. Scala, Groovy and Clojure source files are
  reported as unread, including Clojure source shipped in a jar on its own.
  Scala's `Source.fromURL` and process helpers, and Clojure's `slurp` and
  `clojure.java.shell/sh`, are outside the address and command readers. A Scala
  structural method lookup with a cryptographic name is reported as open.

Java opens an address with TLS if it starts with `https:`, and names nothing of
cryptography for that. `OPEN` in `crypto/java.rs` lists the calls that open one, in Java
itself and in well known libraries, and the address is followed to them like a name is,
through `URL` and `URI` objects too. Only its start counts: `"https://" + host` is known.
What a class loader or a file gives is on the machine already, and one that is only
known when the program runs is reported.

![Two calls each give a cipher and a mode to the same two fields. The pieces that one call wrote are put together, and pieces of different calls are not](java-pieces.svg)

A name can be put together when the program runs, as in `cipher + "/" + mode`. Each
such text is a place of its own that is filled again whenever a piece of it gets
something new. Where several pieces can be more than one thing, those that were
written for the same call belong together, and nothing else is combined: a list of all
combinations would name ciphers that nobody uses. If the pieces don't match up in this
way, the text is open.

An array can be changed by whoever has it, so what a method puts into one goes back
to where the array came from, but not to others who only gave theirs to the same
method. One that is in another array, or that goes to a method of the platform that
isn't known to only read it, can get anything. A method that the platform can call has
open parameters.

![The parts of an Android app: its classes go the same way as Java's, and are then given the names that the mapping file has. The signature, the texts and the settings are read by themselves](android.svg)

An Android app has the same classes in another form. Its code works on numbered
registers and not on a stack, so `crypto/java/dex/flow.rs` follows it by itself, and
tells what it finds in the same words. From there on it is a Java program. What only
Android has is read too:

- Keys in the phone's own store are described by a builder (`KeyGenParameterSpec`),
  whose modes, digests, sizes and curves belong to the key.
- The certificates and algorithms that the app is signed with are in a block between
  its files and the list of them, which no zip tool shows. The walk hands it on as
  `app.apk!/(signature)`.
- An app that is made smaller has names of a few letters. If its mapping file is in
  the bundle or beside the app, the names and lines of the source are given back. If
  not, the app is reported as one with shortened names. The file has to be of this
  very app: the shrinker writes the same number into both. Without one, the names
  have to fit, and the methods of a sample of the classes too, since every app has a
  class called `a`.
- A cryptography library in such an app has shortened names too. So an app with some
  is only read once all files are known, and the mapping then says first which classes
  are of a library. The shrinker also moves parts of a library into the classes that
  use it, which the mapping says as well.
- An app has the libraries it uses among its own classes, with nothing that says
  which these are. Well-known ones are told by their names, and others are taken for
  the app's own.
- Direct static, virtual, interface and special calls, including the Android
  range forms, go through the bytecode reader with their owner and descriptor.
  The lightweight Bouncy Castle scrypt and Salsa core calls require both.
  An unresolved lightweight method reference, including one in an Android
  method-handle table, is linked and leaves the scan partial. Virtual stream
  operations whose implementation is unresolved are reported as unread.
  A full Salsa round schedule made with typed `Integer.rotateLeft` calls is
  linked evidence even when the shrinker has inlined the core. A key derivation
  descriptor that still names scrypt parameters is linked evidence for scrypt.

- Android's text network security configuration can name a SHA-256 pin of a TLS
  public key. The settings reader reports the digest algorithm and TLS. A compiled
  `network-security-config` resource still gives an unread reason.

![In a bundle, a short name leads through the bundler's own functions to the crypto module, and another to the text that names the algorithm](node-names.svg)

JavaScript has no list of what it calls, so `crypto/node/tokens.rs` tells code from
texts, patterns and markup, and `crypto/node/program.rs` finds what each name was
given. A name that can be something else too is open. An open name for the algorithm
is reported as chosen when the program runs, and code that can't be taken apart is
reported as not read. There is no full parser: only calls, names and values matter,
so new syntax seldom gets in the way. Password stretching uses arguments of
resolved Node crypto calls and selected package calls. It reads literal
numbers, a single literal left shift, names with a known value, and named
properties in known option objects. Unresolved options stay open at the call.
A library bundled into an app loses its name
when it is made small, and then only its fixed numbers show it, such as the first
ones of SHA-256. That is listed as weaker evidence than a call.

[Cipher and hash marks](#cipher-and-hash-marks) also recognize common inline
integer rotations and direct calls to short, locally defined helpers. JavaScript
can write the complementary distance as a literal or as a subtraction in
parentheses. A computed call or an unresolved helper can leave the shared cipher
mark open. The reader reports partial coverage in that case.

A source map beside a bundle or inside it (`crypto/node/map.rs`) leads each find to
the file, line and function it was written in, and tells the program's own calls from
those of a library in the bundle. Only the places of finds are looked up. A map is
taken at its word, so it changes what is said about a find and never removes one.

![Electron keeps sizes, a list and the files. Bun keeps the files, a list and a mark at the end. Deno keeps two marks with everything in between. Node keeps a start, the script and other files](packed.svg)

An app in one file (`src/packed.rs`) is opened by the walk, so that every reader gets
what is in it: the archive of an Electron app, and programs that Bun, Deno and Node
make from scripts. Each has a list of its files and keeps them as they are. The files
are handed on while the list is read, so that a long list needs no memory. These
layouts change between versions, so a list that stops making sense is reported as
scripts that could not be taken out, whatever came before that. Where there is both
the source and the script made from it, the script is read, because it is what runs,
and the source map leads back.

![A script is split into tokens, the names in it are followed, and a call is looked up in a table](scripts.svg)

A connection is TLS if its address says so (`crypto/address.rs`): `fetch("https://…")`,
`LWP::UserAgent`, `requests.get("https://…")`. The readers of Python, JavaScript and
scripts have a `connections.rs` each, with the libraries they know and where these take
the address, and the shell reader has `settings/web.rs` for `curl https://…` and other
programs. An address that isn't known, and one with `https:` that goes to something
unknown, are reported as not read.

Whether it also checks who answers is a word on each place (`crypto/checks.rs`): `off`,
or `hostname-off` where the certificate can be that of anyone. It comes from what is
written there: `verify=False`, `rejectUnauthorized: false`, `curl -k`. A setting such
as `NODE_TLS_REJECT_UNAUTHORIZED=0` is a place of its own, and which connections it
reaches isn't told. In a Go program the type `tls.Config` tells where in it
`InsecureSkipVerify` is, and code that makes one and puts a 1 there turns the check
off. One that isn't made in the same function, is on the stack or is laid out by the
compiler in the data of the program isn't seen, which the source can still show. With a
`VerifyConnection` of its own the program may check by itself.

Java has no setting for it: a program gives the platform a class of its own that says
yes to everything. `java/checks.rs` looks at each method that is asked. Its code is
followed along every way, from the class or from the words of the source, and what can
come to its end without calling anything that could be a check lets everyone through. If
there is a check on other ways only the running program knows. A call of one's own is
taken to be a check, whatever it does. Classes and settings of libraries that do the same
(`NoopHostnameVerifier`, `setTrustAll(true)`) are known by name. In a dependency none of
this is told: many bring such a class for whoever asks for it, and that isn't yet a use.

.NET tells a function of the program what it found wrong with a certificate, and that
function says whether to go on. `dotnet/checks.rs` finds it by what it takes, wherever it
is written: a method, a lambda, a `delegate`. One that says yes on every way turns the
check off. One that says yes without a look at what is wrong, or because of a field, may
do so. One that also says yes if only the name is another leaves that check out. What a
function is given to can choose between it and another one, which source shows and an
assembly doesn't. The walk over the words of the source (`crypto/checks/body.rs`) is the
same as for Java. Settings of libraries such as `TrustServerCertificate` are known by
name, also in a connection string.

A value that is only known when the program runs is reported as not read. No word means that nothing was seen, and never that the check is on.

PHP, Ruby, Perl and Lua have a scanner each, because each has its own strings, heredocs
and comments, and share all that comes after it. `scripts/shape.rs` finds the classes
and functions, `scripts/program.rs` follows what a name stands for, and
`scripts/table.rs` lists the calls that use cryptography and which argument decides
what they do. A name has every value that the file gives it anywhere. It is open when
it can have another one, such as the parameter of a method that other files can call,
and then the answer lists what is known and says that an algorithm is chosen when it
runs. A constant can be in another file, so those wait until all are read. A class or
function of the file's own is not the library's, also when it has the same name. What
is in `vendor/`, `gems/` and the like is a dependency's.
The JavaScript in a page goes to its own reader, with a value where the PHP or Ruby was.
A command that the program runs, as in `exec("openssl …")` or between backticks, goes to
the reader for shell scripts. Commands, files and code that the program only puts together
when it runs are reported as not known, and so are calls into compiled C code.

A phar is a PHP program with an archive behind it. The walk opens it like any other
(`src/phar.rs`).

What this doesn't do: names other than constants are not followed from one file to
another, so a helper in another file that is given the algorithm is reported as one
that chooses it when it runs. A library that isn't in the table is only seen when its
own code is in the artifact. Compiled forms (`.luac`, `.mrb`, ionCube) and phar files
packed with bzip2 are reported as not read.

The Perl and Ruby readers read queued here-documents in order. An interpolated
document goes back through the ordinary expression reader.

### Generators used for secrets

![How the readers report a generator used for a secret](secret-generators.svg)

The readers use the same argument values they already follow for cryptography. A
generator finding needs a known call and a result that reaches a selected destination.
The destination can be an assignment such as `reset_token`, a return from a function
such as `generateOtp`, or a password, key, salt or IV argument of a known cryptography
call. Bare `key`, `code` and `session` names are too broad, and so is `sessionId`:
browsers number calls and page histories with it. A name beginning with
`test_` or `test` followed by a capital letter is treated as a test function.
Secret names also include qualified forms such as `csrf_token`, `apiKey`,
`temporaryPassword`, `otpCode` and `jwt_secret`. The reader allows fixed pieces
around one generator result. An unresolved piece, including a result from a
secure generator, prevents a finding for the combined value.
In Python, one draw out of few is no secret: what `choice`, `choices` or `sample`
give back as it is (a word from a list), and a number from a range of up to 100 (a pin
of a board, a number to guess). Put together with `join`, the draws count.

| Reader | Forms it follows |
| --- | --- |
| Python | `randint`, `random`, `randrange`, `getrandbits`, `randbytes`, `choice`, `choices`, and `sample` on the `random` module or a known `Random` instance. The reader follows resolved aliases, literal `getattr`, a local return, `str`, f-strings, simple `%` and `format` fields, and `join` with a known iterable result or comprehension value. `SystemRandom` is excluded by its resolved type. |
| JavaScript and TypeScript | The built-in `Math.random`, including aliases, optional calls and known bracket names. The reader follows local assignments and simple wrapper returns, addition and multiplication with known parts, `Math.floor`, `ceil`, `round` and `trunc`, `String`, `Number` and `parseInt`, and templates and concatenation. It follows `toString`, `slice`, `substring`, `substr`, `padStart`, `padEnd`, `toUpperCase`, `toLowerCase`, and `replace` with fixed arguments. Known text can be indexed or read with `charAt`, and the character can be appended to a local name with `+=`. |
| PHP | The global `rand` and `mt_rand`, including resolved imports and callable strings, through local assignments and explicit returns. The reader follows `md5`, `sha1`, `hash`, `substr`, `str_pad`, `strval`, `dechex`, `base64_encode`, `uniqid` and `.`. A character picked from known text can be appended to a local name with `.=`. A namespace fallback alone does not establish the global function. |
| Ruby | `Kernel.rand`, `Random.rand`, calls on a known `Random` instance, and bare `rand` where the file resolves it to the built-in. The reader follows local assignments, explicit or simple implicit returns, `to_s`, `rjust` and interpolation. Block results from `Array.new` and `map` are outside this check. |

Python, PHP and Ruby report `MT19937`. JavaScript and TypeScript report `Math.random`,
whose implementation is up to the runtime. The finding says the generator's documentation
does not recommend it for secrets. CycloneDX has `oyzu-cbom:generator-for-secrets` set to
`false` and leaves out the primitive. The documentation for each generator explains why.

- [Python 3.12 `random` warning](https://docs.python.org/3.12/library/random.html#:~:text=The%20pseudo%2Drandom%20generators%20of%20this%20module%20should%20not%20be%20used%20for%20security%20purposes)
- [ECMAScript `Math.random` security note on MDN](https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/Math/random#:~:text=does%20not%20provide%20cryptographically%20secure%20random%20numbers)
- [PHP `mt_rand` caution](https://www.php.net/manual/en/function.mt-rand.php#:~:text=This%20function%20does%20not%20generate%20cryptographically%20secure%20values) and [PHP `rand` caution](https://www.php.net/manual/en/function.rand.php#:~:text=This%20function%20does%20not%20generate%20cryptographically%20secure%20values)
- [Ruby 3.4 `Random` security note](https://docs.ruby-lang.org/en/3.4/Random.html#:~:text=As%20this%20algorithm%20is%20not%20for%20cryptographical%20use)

Silence does not mean there is no such generator use. An unresolved value, an
unrecognized destination, or a name removed by a minifier can leave no generator
finding. Runtime rebinding, unrecognized transforms and flows through other files are
outside this check. The generator check leaves coverage unchanged. The readers still
report their usual coverage notes for cryptography and hashing calls.

![A Python file becomes a table of what each name can be. After the last file, a question is followed back through modules, parameters and fields to a library or a text](python-names.svg)

Python is read the other way around. Each file is parsed once (`lexer.rs`,
`parser.rs`) and lowered to what every name, field, parameter and result can be
(`module.rs`), without its order: `if` and `else` both count. Nothing but that is
kept. `folders.rs` holds the folders of all files as one tree, so a deep path costs
nothing. After the last file `flow.rs` follows every call back to where its function
came from, so it doesn't matter how a library was imported or renamed. When that ends
at a known library, `ask.rs` follows the arguments that the table names. What ends
at nothing in the artifact is open, as in Java.

- A parameter is open when others can call its function. When all callers are known,
  it is only what they give.
- An attribute that is set from outside of its class, and a list or dictionary that
  is changed by who gets it, count as well (`changes.rs`). When it is given to code
  that isn't there, what is in it is open.
- A name is compared as Python does it, in its plain letters. A module or function
  that is asked for by a text (`globals()["name"]`, `sys.modules["name"]`) is
  followed, and one asked for by anything else is reported.
- A program that Python starts (`subprocess`, `os.system`) is put together word by
  word (`commands.rs`), with a mark for what can't be told, and read by the reader
  for shell scripts.
- A function of a C library that is called with nothing between, through `ctypes` or
  `cffi`, means what the table for native programs says (`foreign.rs`), however it is
  written. C that `cffi` compiles from a text is reported as not read. When its name
  is put together, what it starts with is looked up (`EVP_aes_*`). If that says
  nothing and the library is one for cryptography, it is reported.
- A connection to an `https` address is TLS, also when a library such as `requests`
  opens it (`connections.rs`). An address that isn't known is reported.
- A project's own class named `AES` or method named `sha256` is not a library, because
  its name ends in the project. A name in a comment or a text is not a use.
- A module that Python has too, such as `hashlib`, is looked for as Python does it. In
  a wheel or an installed package it is Python's. In a program's own folder it depends
  on how the program is started, so a file of that name is followed and reported as
  not told.
- A checkout and a wheel give the same finds: callers are spelled by the name a
  module is imported by, not by its path.
- Compiled files (`.pyc`) aren't decompiled. One that says it was made from a source
  next to it is read with that. Any other is reported as not read.
- Code that is made when it runs (`exec`, a module whose name isn't known) can't be
  followed, and is reported. So is each library that is asked for and isn't there.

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
For native imports the reader recognizes Mbed TLS LMS verification, signing
and private-key generation by their exact entry points. It also recognizes
the public and private Ed25519 and XMSS key classes from complete Itanium
destructor names in the top-level Botan namespace. The Botan imports identify
the key type only. A conflicting named provider rules out this evidence.
If an ELF version requirement cannot be tied to its provider, the reader
reports incomplete coverage and withholds this finding. An unversioned
global import can still identify the algorithm. A symbol alone cannot
establish the library version or confirm runtime use.

Native programs use the same [cipher and hash marks](#cipher-and-hash-marks)
as JavaScript. Repeated scalar 32-bit rotations in ARM64 can give the quarter
round. Other instruction forms, including vector rounds, can leave it open.

Libraries that a program needs and that aren't in the artifact are named, and so are
those that it can load while it runs (`dlopen`, `LoadLibrary`). For a
program for Windows, the reader follows the names that its code hands to `LoadLibrary`
and `GetProcAddress`, and when it can follow each of them, only those count. When one
is made while the program runs, every such name among its texts counts, as for the
other systems. A program for Linux can
do without its list of sections, and then `native/loaded.rs` reads what the one who
loads it reads. Where a program still has what a debugger needs,
`native/lines.rs` gives each call the file and line of its source.

**.NET and Java compiled ahead.** A Native AOT or GraalVM Native Image program
is a native executable. The assembly and class readers cannot follow its
application calls. The reader keeps every ordinary finding and adds what the
compiled runtime shows. It reports that it cannot follow
application calls. Linux and Windows programs can supply evidence from both runtimes.
Mach-O programs of either kind get the general native-code note.

These are observations from published x86-64 binaries, read as data. The counts
refer to the named evidence in the table, rather than to application calls.

| Published program | Linux | Windows |
| --- | --- | --- |
| [.NET ILCompiler 10.0.1](https://www.nuget.org/packages/runtime.linux-x64.Microsoft.DotNet.ILCompiler/10.0.1) | Native AOT header with 34 entries, including reflection metadata with `CryptoNative_EvpSha256` | Native AOT header with 33 entries, eight named imports from `bcrypt.dll` and a frozen UTF-16 `SHA256` string. There is no `.managed` section. |
| [bflat 8.0.2](https://github.com/bflattened/bflat/releases/tag/v8.0.2) | Stripped ELF, with `__managedcode`, a 34-entry Native AOT header and `CryptoNative_EvpSha256` in reflection metadata | PE with `.managed`, a 34-entry Native AOT header and eight named imports from `bcrypt.dll` |
| [Coursier 2.1.27](https://github.com/coursier/coursier/releases/tag/v2.1.27) | ELF with `.svm_heap` and the `__svm_code_section` symbol | PE with the eight-byte section name `.svm_hea`. Both builds retain Substrate VM properties and `sun.security.provider.SHA2$SHA256`. Neither exposes `sbom`. |

![Runtime records, imports and retained names supply evidence, with an explicit gap for application calls](native-aot.svg)

- .NET Native AOT is identified by its runtime module header and section table.
  Known OpenSSL shims say which algorithm they provide in their function symbols
  or length-prefixed metadata names. These include digest and cipher selectors,
  RSA, DSA, EC, ECDSA, ECDH, HMAC, HKDF, SP800-108 counter-mode HMAC,
  ML-DSA, SLH-DSA, TLS and SHA-1 for X.509 thumbprints, issuer-name hashes and
  OCSP certificate IDs. When an OCSP shim also checks a response, the reader
  reports the response-signature algorithm as unresolved. It reports generic
  EVP digest, cipher, MAC and KEM operations as unread when their algorithm
  depends on an argument, context, key or managed binding. The random-number
  shim also reports an unresolved algorithm when the provider cannot be read.
  Known support shims for data, diagnostics and resource lifetime do not add
  an unread report.
  The names come from the [.NET 10.0.1 export list](https://github.com/dotnet/runtime/blob/v10.0.1/src/native/libs/System.Security.Cryptography.Native/entrypoints.c).
  On Windows, the native reader can name a CNG algorithm at a call when it
  recovers the provider argument. A named CNG import can also give `library-name`
  evidence from complete strings in PE data and length-prefixed Native AOT
  frozen strings. The reader reports unread provider arguments, including arguments
  to selectors reached through saved addresses or delay imports, and unread data sections.
- GraalVM can be recognised by Substrate VM properties in the loaded image or
  by its heap section name. Provider class names in loaded segments can
  distinguish variants such as SHA-224 and SHA-256 as `library-name` evidence.
  The usual native reader still looks for fixed algorithm tables.
  A [GraalVM SBOM](https://github.com/oracle/graal/blob/master/docs/security/SBOM.md)
  can be a gzip member in a named section or at `sbom`, with its size at
  `sbom_length`. A component's group or Maven package URL can name a
  cryptography package, including in nested components. The entry leaves the
  package's algorithms unspecified. A missing optional SBOM is ordinary.
- Application call ownership, inlined code, indirect calls, Native AOT import
  cells and dynamically resolved shims, Java provider selection and JNI targets,
  reflection and runtime-generated names are not followed. A recognised image
  with no cryptography evidence still names this limit. Native files without a
  recognised runtime marker keep the general native-code limit.

*Go source* (`crypto/go/source.rs`) uses the imports to name library calls. For
HMAC, HKDF and PBKDF2, it follows the argument where that API takes its hash factory.

![A Go library call leads through parameters and local aliases to each known digest or to a report that the digest is chosen at runtime](go-wrappers.svg)

An imported hash constructor and the `New` method value of a known `crypto.Hash`
constant identify a digest. A simple constant, local alias, parenthesised value,
function-type conversion or function literal that returns a constructor's call can
supply a factory. The reader also follows `id.New()` when a declaration gives `id`
type `crypto.Hash`. Go declarations are read by block. A local declaration applies
from the end of its statement to the end of its block. Direct calls in the same file
can pass a value through several functions. Each known digest is reported at the
library call. The reader keeps the plain findings and gives digest following its own
share of the file's work budget.

Exports, package variables, calls through function values, methods used as
wrappers, fields, results of other calls, reassigned local variables and expressions
without a known value can leave an argument open. An open argument, a call cycle or
a chain that goes too deep produces one reason for the file. If the digest budget
runs out, the answer says that the reader could not follow every digest argument.

**Known limits.** When the reader follows a wrapper parameter in a package with
several files, it reports the possibility of other callers in that package. The
reader does not check which of those files names the wrapper.

Go source reads certificate-check flags, cipher suites and signature algorithms on resolved
TLS, uTLS and X.509 types. For an unresolved certificate-check receiver, a direct assignment
of true is recognized from a standard TLS import or a TLS configuration field selector when
there is no custom check. The reader follows known constants, slice literals and built-in
append calls. It names the suites selected by the configuration field and reads settings in
composite literals, including values sent on channels. The reader takes verification
callbacks from keyed literals and assignments and follows possible receivers, including
cloned TLS configurations. It follows writes to transports and servers in straight-line code
and leaves the choice open when execution order is unknown. Direct certificate-check
assignments on declared TLS types can be read independently of value tracking. Certificate checks and
signature settings share the ordinary findings budget.
Cipher-suite lists use a separate limit. Suites read from package lists can appear alongside a
coverage note when other files may affect the choice. Open settings include a source line when
available.

*Zig source* (`crypto/zig.rs`) recognizes `create` and `init` on named HMAC
types and `KeyPair.generate` or `KeyPair.generateDeterministic` on named
ML-DSA and ECDSA types. These calls need the full type and method, starting
from a file-level `const` import of `std` or a direct alias of its
`crypto.sign` namespace. Both file-level constants may use the explicit
`: type` annotation. The spelling and resolved path must agree. A
conflicting binding, a bare reference to the root, or an escaped identifier
anywhere in the file can leave the choice open. A direct constant alias of a
named HMAC type also works with `init`. A function parameter hides the alias
through later parameters, the return type and the body. A capture hides the
alias inside its block. The outer alias is visible again when the function or
capture ends. Captures without a block can leave the choice open. No Zig code
is run.

*The source of C and C++* (`native/source.rs`) is split into words, not compiled. The
same tables say what a function means, and constants such as `EVP_PKEY_RSA` still have
their names. Which side of an `#ifdef` is built can't be known, so both are read, and
each side starts with the braces that were open before it. Functions are named as in
the program, `app::Auth::login`, so that the two can be matched. The source reader
keeps up to 10,000 open brace scopes and reports when it reaches that limit.

For PSA Crypto, Windows CNG, OpenSSL forwarding, Qt network managers
and Botan constructors, the reader tracks visible declarations as it
moves through the file. A local callable can hide a library function.
A C tag, record member or label in an unrelated declaration cannot.
A condition's names last through its statement and its `else`. A name
declared in an unbraced branch ends with that branch. A range variable
takes effect after the range expression. The reader follows up to
64 nested statements when locating the end of a condition and keeps up to
10,000 active declarations. Uncertain preprocessing and exhausted limits
leave relevant calls partially read.

With `<psa/crypto.h>`, a local `psa_key_derivation_operation_t`
initialized with `PSA_KEY_DERIVATION_OPERATION_INIT` can establish
`HKDF-SHA-256` at `psa_key_derivation_setup` when the second argument
is `PSA_ALG_HKDF(PSA_ALG_SHA_256)`.

With `<bcrypt.h>`, the second argument of `BCryptOpenAlgorithmProvider`
can identify ML-DSA or ML-KEM through `BCRYPT_MLDSA_ALGORITHM` or
`BCRYPT_MLKEM_ALGORITHM`, or the literal strings `L"ML-DSA"` and
`L"ML-KEM"`. This needs the address of a local algorithm
handle, the default provider and zero flags. With `<ncrypt.h>`,
`NCryptCreatePersistedKey` uses argument three. It needs a local key
handle, a direct default `NCryptOpenStorageProvider` on the same local
provider handle, and zero key specification and flags. The reader follows
up to four direct local initializers for a named selector. For these
CNG and PSA choices it checks 256 tokens back from the call for setup
and 256 forward for arguments. An intervening write or a handle passed
by address can invalidate setup. Earlier declarations can still hide a
name outside that window.

For established selectors such as `BCRYPT_SHA256_ALGORITHM`, the reader
also accepts a single visible object-like macro naming that constant.
A direct established selector in a conditional build branch can still
identify a source use. Coverage stays partial because the reader cannot
tell whether the branch was compiled. These shortcuts do not establish
ML-DSA or ML-KEM.

With the Qt network manager header, a direct `connectToHostEncrypted`
on a local `QNetworkAccessManager` object, pointer or reference selects
TLS even when the host is unknown. The reader follows up to 32 live
clients. Requests such as `get(request)` still need a known address.
Globals and arrays leave an address warning. The reader does not infer
a manager through another object's members or a locally imported namesake.
Botan construction excludes function prototypes and aliases of another
namespace. A nested `Botan` namesake still applies when its enclosing
namespace is reopened in the same file.

A direct `<openssl/evp.h>` or `<openssl/ssl.h>` include can establish a
single one-argument macro forwarding to `EVP_get_digestbyname` or
`EVP_get_cipherbyname`, or between two `NULL` arguments to `EVP_MD_fetch`
or `EVP_CIPHER_fetch`. Reading or comparing the selector leaves the
forward in place. An active declaration hiding the selector blocks a
use in its scope. An `#undef`, redefinition or unsupported directive
ends the forward. Inactive `#if 0` code is ignored. The call must stand
alone or be returned directly in a named function, with one ordinary
string literal. The reader checks up to 512 bytes of each spelling and
looks back 128 tokens for the function and balanced delimiters. A
semicolon inside a `for` clause does not start a statement. The function
must be at file level, outside linkage blocks such as `extern "C" { ... }`.
The call itself must be at function-body level. A completed nested block
no longer hides the outer declaration. Existing library-name evidence and
unresolved-choice notes remain.

For OpenSSL's `EVP_DigestSignInit` and `EVP_DigestVerifyInit`, including the
`_ex` forms, a resolved digest is attributed to a signature only when the key
argument directly constructs an RSA or EC key through a recognized OpenSSL
factory. Keys passed through variables, opaque calls and other expressions leave
the operation unresolved. This covers the HMAC form of DigestSign as well.

For Mbed TLS in a `.c` file, the reader recognizes public LMS verification
after a direct `<mbedtls/lms.h>` include. It requires one local
`mbedtls_lms_public_t` and direct calls to initialize it, import the public
key and verify with five arguments, in that order in one function body.
The finding points to the verification call. It requires a simple function
declarator with the caller name directly before the parameter list.
Repeated API names, any extra receiver use through the end of the call,
nested blocks and directives other than includes fall outside this rule.
The reader does not evaluate a key, a signature or the result of the call.

`native/system.rs` adds tables for the following system libraries:

| Library | What is read | What is reported as unread |
| --- | --- | --- |
| LibTomCrypt | Native imports, including descriptor objects copied by the ELF loader. Source uses the library's headers to identify calls, descriptor addresses and members, and simple registry choices. | Unresolved registry values, including compiled indices, and operations that take the cipher from a context. |
| Crypto++ | Qualified types, scoped `using` declarations, known types brought in by `using namespace`, and library classes in Itanium C++ symbols. Some templates identify the mode and cipher together. | Unknown types and modes, namespace and type aliases outside these forms, and modes supplied through another object. |
| Botan | Qualified classes and source factory arguments. The C interface reads literal arguments in source and strings passed to imported functions in built code. | Unsupported types and calls, runtime names, and C++ `std::string` factory arguments in built code. |
| NSS and softoken | OID tags, including signature OIDs, hash identifiers and PKCS#11 mechanisms. Source accepts published constant names or numeric values and recognizes PKCS#11 calls through the function list, including dereferenced calls. | Unknown tags and mechanisms, mechanism structures, and named operations whose algorithm cannot be read. |
| Password hashing with `crypt` | Recognized setting prefixes for `crypt`, its reentrant variants and `crypt_gensalt`. | Runtime settings and unrecognized prefixes. |

For system libraries the reader names unresolved imports. It uses the library
recorded on each import when available. Imports without a recorded library are
matched against the linked libraries and summarized in one note with at most
three examples. Calls identified as coming from libssh,
libssh2, s2n and Kerberos still say that their algorithms are not listed yet.

The source reader follows quoted project headers inside one artifact after the
walk has seen all its files. It recognizes library headers by their final path
component, including in include directives that use a simple macro. Project
function declarations and definitions apply throughout the artifact. Library
headers provide context for names in their public API families. Without a header,
the LibTomCrypt, libssh, and GSS-API checks use the names declared by their
published headers. The include walk has file, depth and work limits. It reports
a chain that hits a limit and resolves includes only within the artifact.

![The parts of an app for iPhones or Macs: its programs tell the calls they make, the constants, who signed them and whether an app store encrypted them. The list of settings is read by itself](apple.svg)

An app for iPhones (`ipa`) or Macs is a folder with native programs and frameworks,
and most of them ask the system for cryptography. What is Apple's own is read on top
of what is said above:

- Swift writes the module and the types of a function into its name, so a call to
  CryptoKit says by itself what it is for. `native/swift.rs` reads as much of such a
  name as it takes to know the function, and shows it as `Vault.Keys.seal`.
- The Security framework gets its algorithm as a constant with a name, such as
  `kSecKeyAlgorithmECDSASignatureMessageX962SHA512`. The program names those it uses,
  but which call gets which isn't followed.
- Methods of Objective-C are called by a text, and not through the linker. Only the
  functions that they call are found, with the method that does so.
- A program can have one part for each processor. All are read, and what is the same
  in each is told once.
- An app store encrypts the code of an app that it sells. The names of what it asks
  the system for stay, so these are told, without who calls them and with what. The
  app is always reported as read in part.
- The signature of a person or a company is read with its certificates. One that only
  the linker made has nobody's key, and nothing is said about it.
- An app can loosen how its connections are secured (`NSAppTransportSecurity`). That
  isn't understood yet, and is reported as not read. So is a connection for which the
  system chooses.

![Dart's compiler keeps only what an app uses, and lists the source files that is from. Each file of a package with cryptography is an algorithm that is there](flutter.svg)

A Flutter app has all of its Dart in one library (`libapp.so`, or `App` on iPhones),
which has no names of functions. But it lists the source files of everything in it, and
Dart's compiler leaves out what is never used. The packages for cryptography have a
file for each algorithm, so `crypto/dart.rs` reads that list: an algorithm whose file is
there is part of the app. Who uses it isn't told. Packages that sound like cryptography
and aren't known are named, and so are files of the known packages that aren't in the
list. `pointycastle` has a file for a mode, such as ECB, apart from those of its ciphers,
so which one it is used with is only told if there is one cipher. In PointyCastle
[3.9.1](https://pub.dev/packages/pointycastle/versions/3.9.1) and
[4.0.0](https://pub.dev/packages/pointycastle/versions/4.0.0), `block/desede_engine.dart`
imports the helper `block/des_base.dart`. Only the engine identifies 3DES. Unknown block
files leave the mode unresolved, even when they share an engine's prefix. Every app has files of
Dart's own library in its list. One without had its names taken out (`--obfuscate`), and
that is said, too. The library that Flutter brings itself (`libflutter.so`) is read as
any native one.

![A WebAssembly module is a file, a part of a component or a text in a script, and its names, its code and its data say what is in it](wasm.svg)

WebAssembly has no libraries of a system to ask, so most modules bring their own
cryptography. Of a module, `native/wasm.rs` reads the functions it takes from others
and those it offers or has a name for, and looks these up in the same lists. Tools
that make a module small leave no names. Then the numbers and tables remain: some lie
in the data as in any program, others in the code, in groups of seven bits. So every
place in the code that could be a number is taken for one, and no list of instructions
is needed that would have to grow with each version of WebAssembly. One made from Rust
also names source files of its crates in the messages of a panic, and `crypto/rust.rs`
reads those as it does in a program (see below). A module with code
is always reported as read in part.

Many packages for JavaScript have the module inside a script: in base64, hex, a list
of numbers, compressed, or as the bytes themselves. `crypto/node.rs` unpacks those, and
a find names the script and its line. A script that runs a module and says nothing of
where it comes from is reported.

### Cipher and hash marks

Programs and JavaScript use the same rules in `crypto/marks.rs`. A resolved call
or an implementation name can identify an algorithm. Numbers and tables show
what is linked, with the following order of evidence.

1. SHA-2 rounds identify the SHA-2 family. Its initial words distinguish the
   digest widths. SHA-512 rounds and SHA-512 initial words together identify
   SHA-512 even when the same words also support BLAKE2b. The shorter SHA-2
   digests have their own initial words.
2. A BLAKE2 message permutation can identify BLAKE2 with a nearby initial
   state. The word width gives BLAKE2b or BLAKE2s. In JavaScript, upper words
   with the corresponding lower words count as a 64-bit initial state.
   BLAKE2b can also be identified by its name and initial words. In a binary
   with SHA-512 rounds, a name must be within 1,024 bytes of the start of
   the shared integer words. A distant name may just be part of a list.
   A full integer initial state can name BLAKE2b on its own when SHA-512
   rounds are absent. Words assembled from ARM64 instruction pieces and words in
   binary128 significands need the permutation or the name as well. For
   those words the name can be in any letter case and part of a longer name.
3. A quarter-round rotation schedule can identify ChaCha20 or Salsa20.
   The 16- and 32-byte-key constants are shared and can be text, byte arrays
   or four words in either byte order. A Salsa schedule alone resolves that
   mark only when there is no ChaCha20 or scrypt evidence. Separate
   implementations can have both complete schedules. The shared constant
   and Poly1305's numbers name ChaCha20-Poly1305 when a ChaCha20 name,
   an identified ChaCha finding or a ChaCha quarter-round schedule supplies
   independent evidence, and no separate Salsa evidence is present. Without
   that evidence, the unresolved constant gives `ChaCha20 or Salsa20` and
   Poly1305's numbers give `Poly1305`. Known exports and formats such as `$7$` and
   `$scrypt$` can identify scrypt. Its inner Salsa rotations alone do not.

Marks in C and C++ source carry `source` evidence at the line of the constants.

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
a terminal: the name of an instruction, and of a command the program.

  ![Layer members are read separately and combined in archive order. A scan that reaches a shared limit restarts with the serial walker.](image-layers.svg)

  Each layer has a fresh detector. Tar layers can be read on workers, as many as there
  are cores and at most four, because each holds what its layer told. The walk absorbs
  the results in archive-member order, which preserves the first location of each
  diagnostic. Only after that does it follow links, finish the detector and use manifest
  order to resolve whiteouts and replacements. Archives inside workers use the serial
  reader.

  | Scope | How the layer walk applies the limit |
  | --- | --- |
  | Unpacked bytes, file count, work, and unread material checked by chance | The workers and the enclosing walk spend the same artifact counters. |
  | Memory held by the walker | Buffers and decoders reserve space from one pool for the artifact. A packed layer waits for room before a worker starts. Layers too large to queue are streamed. |
  | One file's size, work and nesting depth | Each layer uses the original per-file limits and starts at its actual depth. Path and link length limits also stay in the reader. |
  | Detector occurrences, certificates, notes, reasons and retained text | The absorber checks the combined state, including the reader's own Java, JavaScript, Python and runtime limits. |
  | Contents, links and image paths and documents | The absorber checks their combined limits. Archive identities and link names are kept until the artifact can be resolved. |
  | Images, platforms, layer descriptions, whiteout lookups and links followed | The original limits apply when the walk resolves the whole artifact. |

  If a shared limit is exhausted, or a reader's state cannot be absorbed exactly,
  the walker discards the first attempt and joins its workers before starting one
  serial read. That read stays serial in nested images too. Java and Python names
  are renumbered when their states are combined. Cross-layer JavaScript source maps,
  checkout-level C# or Java source state and deferred Android reading can require
  the serial walk.

  `scan --kept FOLDER` can replay a layer's detector, contents, links and image
  state. The scanner hashes the packed bytes before checking the entry. The key also
  includes the reader and detector versions, scan limits and context, entry format,
  tool version and a digest of the writing program. The entry's digest covers the
  whole key and the state. Stored locations are relative to the layer.

  Share a cache only with people and jobs whose results you trust. The entry digest
  detects damage, mix-ups and old entries. The cache assumes its writers are trusted.
  On Unix the scanner checks ownership and write permissions on the folder and opens
  plain entry files without following links. On Windows, keep the folder in your own
  profile. A report that reuses layers gives their count and on Windows says that
  ownership was unchecked. The scanner writes a temporary entry beside its final name
  and renames it once complete. It touches entries on reuse. The caller cleans them up.
  An entry of more than 96 MB isn't written, so such a layer is read every time.
  Use a separate folder for each customer, and keep untrusted build jobs from writing
  to those folders.

![In a program with names a call leads to the algorithm and to who asks for it. In one without, tables, constants and source files show what is there](rust-programs.svg)

A Rust program with its names says which function asks for what: `crypto/rust/program.rs`
finds every place in the code that leads to a known one, for x86-64 and 64-bit ARM.
Most programs that are given to others are stripped of their names. Then two things
are left: the tables and constants an algorithm can't do without (`crypto/marks.rs`),
and the names of source files in the messages of a panic. Both only show that it is
there. Code that was built into its caller, or that can't panic, can leave nothing,
so a Rust program is always reported as read in part. The list of packages that
`cargo auditable` writes names the crates, and says nothing of the project's own code.
What is in C in such a program, or taken from a library, is read as in any native one.

This program has all of those marks in it, since it looks for them. It keeps them with each
bit turned (`turned` in `lib.rs`), or it would find every algorithm in itself, and take
itself for a packed program. `tests/itself.rs` scans the program for that. A new mark has
to be kept in the same way.

Rust source, also in a crate, is read by its words and signs and not compiled
(`crypto/rust/source.rs`). Every path in it is led back through the `use` lines and
the other names for types of its file to the crate it is from: `Mac256::new` is
`hmac::Hmac<sha2::Sha256>::new`. The function around it is spelled as the compiler
spells it, with the name of the crate from `Cargo.toml`. All code counts, also what a
feature turns off. What another file hands on is not followed: the line that hands it
on is a finding, or is reported when it could be any part of a crate. Algorithms that
a project has its own code for are found by their constants, as in programs.

![A Rust library call is resolved through imports and checked against its address or TLS setting](rust-tls.svg)

Hyper's HTTPS connectors are known by their types. For Tonic, Tokio Tungstenite, SQLx,
Lettre, Redis and rumqttc, `crypto/rust/source/tls.rs` recognizes client calls and TLS
settings by their library paths. The reader uses types from parameters, local
bindings, fields and function signatures in the same file. A method of the
file's own type counts when the receiver has that type. The reader recognizes
library-specific builder methods and generated Tonic clients. Direct calls,
named imports, associated functions and generic arguments give the reader
the library and the type. A literal URL supplies its scheme and options,
including when a recognized Rust conversion turns it into a typed address.
SQLx can negotiate TLS even in modes that allow plaintext. The certificate
check shown for those modes applies when TLS is negotiated.

Runtime addresses, TLS options, and custom verifiers are reported as unread where
the call depends on them. Function items passed around, qualified trait calls, type
aliases, wildcard imports, macro-selected names and cross-file re-exports are
reported where the reader can identify the library.

**Known limits.** Type information comes from the file being read. A builder
supplied by another file has an unknown type here. The reader reports uncertainty
when it recognizes a library client call or setting whose address or value depends
on another file.

### BEAM modules

![A release or package goes through the archive walker. Each BEAM module goes from its tables and code to findings and unread calls.](beam.svg)

The reader walks format 0 `Code` through its final instruction. Its generic
opcode arities and operand layouts were checked against `genop.tab`,
`beam_asm.erl`, `beam_disasm.erl` and the VM loader in OTP 21.3, 22.3, 23.3,
24.3, 25.3.2.8, 26.2, 27.3 and 28.5.0.11. `label/1` defines a label with an
unsigned operand. A local call's destination uses the label reference tag.

`Atom` and `AtU8` give names, including the compact lengths in OTP 28 `AtU8`.
`ImpT` identifies imported calls and `FunT` identifies local closures. `LitT`
is zlib-compressed in the OTP 21 through 27 assemblers. OTP 28 also writes
it plain. `Line` version 0 locates calls and `Type` versions 1 through 3 index
typed registers. The reader leaves `StrT` bytes and type annotations out of
value tracking. An unknown opcode, operand or table version, broken table,
incomplete code stream, or exhausted limit leaves the module unread in part.

The reader resolves direct external calls and their tail forms (`call_ext`,
`call_ext_last`, `call_ext_only`), imported BIF calls, `apply` and `apply_last`,
and the Erlang `apply/2` and `apply/3` functions. It follows `call_fun` and
`call_fun2` through known local closures and external captures, including
`erlang:make_fun/3` and literal exports. It also reads the local call and tail
call instructions, and recognizes the MFA and fun forms of `spawn` and its
variants and `hibernate`. The bodies of local calls and closures are read where
they are defined. An ordinary call through a fun parameter, field or list does
not add a gap by itself. A literal external capture can name its algorithm at
the capture site. The reader follows it to a call when it can. A cryptographic
capture that escapes through data can still leave an unread reason.

A variable module with a known function and arity adds a gap when that method
matches an algorithm or transport in the call table. Explicit `apply` with an
unresolved target or list and a call through a variable function name still
leave a gap. Loading modules at runtime and dispatch through unmodeled library
callbacks cannot be followed.

`move` and simple tuple and list construction carry atoms, closures and literal
arguments within a block. Register facts do not travel from a caller into a
callee or join across incoming branches. If a cryptography call takes an
algorithm that is not known there, the reader says it is chosen at runtime.
OTP calls are matched by module, function and arity. The legacy and current
`crypto` operations and the short list of queries and continuations that need
no finding are in `crypto/beam/calls/otp.rs`. Those lists use `crypto.erl`
from OTP 21.3, 23.3, 25.3.2.8 and 28.5.0.11, with older wrappers checked against
OTP 17.5. Other `crypto` calls and unclassified calls to known JOSE modules
leave an unread reason.

For `ssl:connect`, `ssl:listen`, `ssl:handshake` and the older `ssl_accept`,
the TLS options can give the version, cipher suite and certificate check.
`httpc:request` uses the URL in a string or request tuple. For HTTPS, its HTTP
options can supply a nested `ssl` list. `verify_none` reports the check off.
Runtime options, custom verification functions and cipher structures without a
known suite name are reported as open. `gen_tcp` alone gives no TLS finding.

Native files in a release go to the native reader. A text `.app` or `.rel`
with an application or release term is recognised as metadata. A `.boot`
with the external-term `script` header is identified and reported as unread.
Unrelated files with those suffixes follow the ordinary readers. Release settings
and upgrade metadata still leave an unread reason.

**The documents** (`src/cyclonedx.rs`, `src/sarif.rs`) use the words and enums of
their standards. What has no place there is a property with the tool's name in
front, which is the extension both standards provide.

## Key exchanges a library offers

![An artifact identifies a library and version. The finding names the upstream offer and choices the reader can see.](library-defaults.svg)

The [defaults table](../knowledge/key-exchange-defaults.json) records what the
makers ship. A range lists every checked tag, with its first and last tag
included. The listed files have the same Git blob IDs at every tag in that
range. The source links point to the tag read for the row. For an unchecked
release, the reader looks backward in the same release line and names the
checked release it used. A new line or a release before its first checked
version has no list. SunJSSE lines are major versions. Other lines use the
major and minor versions.
Distribution patches, policies on the machine, and choices made at runtime can
change what a program offers. A library offers groups to its peer, which also
has to agree on a group.

The Go reader follows build information with either inline text or the string
pointers used by older linkers. If the named section is missing it looks for
the header in mapped program data. A Go TLS program with no readable version
gets the earlier Go groups with that qualification. The module version
identifies `x/crypto/ssh`, and the Go toolchain version controls the hybrid
group in the releases that gate it at build time. Replaced modules have no
upstream list. The SSH finding qualifies the list because it cannot follow the
program's `Config.KeyExchanges`.

Recognized GODEBUG settings filter the Go TLS list. In amd64 and arm64 code
the reader looks for individual stores or paired stores to the three words
of `CurvePreferences`. It checks the type in the function or a direct caller,
and skips a slice whose length it can see is zero. It names group assignments
and partial stores separately alongside the default and in the unread-parts
report. Unread functions and unsupported processors leave the choice
uncertain without a function name. The reader cannot trace the object across
indirect calls, reflection, or arbitrary runtime code.

For ELF programs that name `libssl.so.3`, the native reader looks for the
library in the same directory. The version text can come from the library
itself or from one sibling `libcrypto.so.3`. A Debian package's control
record is another source for the version.
When no `libssl.so.3` was read, the program uses that of the machine it runs
on. The reader recognizes the group setter macros when the control code is
known. It leaves the default out if a program passes an unread group choice.

Java classes identify the Java API they use. Every bundled JDK's `release`
file identifies its own SunJSSE list. With several JDKs, the finding says
that it cannot tell which one runs the classes. A class that calls
`SSLParameters.setNamedGroups` or sets the `jdk.tls.namedGroups` system
property takes precedence. The reader also recognizes that property in
`jvm.options`, `*.vmoptions`, and Java launcher argument files. The reader
accepts Java version prefixes in VM options and quoted or continued arguments
in launcher files up to the class, JAR or module entry point. Java launch
settings include coverage reasons for unresolved arguments. The launcher does
not recursively expand argument files.

For rustls, a crate path in the program gives the crate version, and linked
crate evidence can identify ring or AWS-LC. The reader follows an implicit
builder or a named built-in provider constructor passed to a builder in the
same function. When names are missing, or a provider mutation or install
leaves the choice open, a single identifiable provider still gets its
upstream list with that qualification. The AWS-LC entries whose order depends
on `prefer-post-quantum` describe both orders. An unknown version or an
ambiguous provider gives no list.

The OpenSSH reader uses the portable release banner in `ssh`, `sshd` or
`sshd-session`. It uses the client or server list from that release and
leaves it out when the corresponding settings name `KexAlgorithms`.
The 8.0 and 8.1 rows describe builds with the full OpenSSL group set.
OpenSSH 9.0 puts the NTRU Prime and X25519 hybrid first. The ML-KEM and
X25519 hybrid joins the list in 9.9 and comes first in 10.0.

The TLS or SSH finding names the version and the file that supplied it. For a
verified release, the record also has the upstream group list and protocol
versions. Go's hybrid TLS groups in the table are available with TLS 1.3.
The SSH name `mlkem768x25519-sha256` is reported as spelled by SSH.

## Key identity

![Certificate and key readers pass public fields to the SPKI encoder. Its digest joins certificates and key entries. Keys without public fields use their locations.](key-identity.svg)

The material reader writes public fields as DER SubjectPublicKeyInfo (SPKI) and
takes their SHA-256. It takes the RSA modulus and public exponent from PKCS #1
and PKCS #8. For DSA it uses the public integer in the older encoding. For DSA
and DH in PKCS #8 it computes the public integer from the group and exponent,
with a modulus limit and a charge to the file's work budget. For EC it takes
the point from SEC 1 or PKCS #8, and for OpenSSH and PuTTY PPK v2/v3 it reads
the public fields outside the private payload. RFC 5958 private keys can also
carry an explicit public field.

When the file holds only private values, as with PKCS #8 Ed25519 and EC without
its point, the key is indexed by its file and entry. The same applies to each
locked private key in a Java key store and to symmetric keys named by settings.
The scanner reports unread public records, wholly encrypted key blocks, unknown
formats, and files that exceed its limits as incomplete. Key identities never
use private or symmetric key fields or passwords as hash input.

**Library attribution** (`src/crypto/libraries.rs`) matches the detector's
existing findings to metadata in the scope of the finding. A nested
`node_modules` gets its own scope, as do the classes in a JAR and the Go or
Rust modules listed in one program. A namespace shared by multiple candidate
versions leaves the precise version unresolved. The occurrence evidence
continues to come from the language reader.

- npm and Composer use the name and version in package JSON. Maven uses
  matching Maven coordinates in `META-INF/maven/**/pom.properties`. A known
  Bouncy Castle bundle manifest can supply its bundle version. Python reads
  distribution headers in `.dist-info/METADATA`. Ruby reads the version
  object in the gem's metadata, and a Rust registry archive can name
  itself in `Cargo.toml`.
- Go's build information and Rust's cargo-auditable list describe one binary.
  A Go replacement and a Cargo non-registry source leave the package URL
  open. A source `go.mod` uses a same-module replacement version when one is
  written and leaves the version open for a directory replacement. The .NET
  assembly table and OpenSSL-family version texts are claims about
  an individual program or library. A libssl link can use a unique
  OpenSSL libcrypto version from the same directory in the same layer.
- Declarations are read from literal dependency sections in `package.json`,
  `requirements.txt`, `pyproject.toml`, `pom.xml`, Gradle build files,
  `go.mod`, `Cargo.toml`, `.csproj`, `packages.config`, `composer.json`,
  `Gemfile`, and `pubspec.yaml`. This inventory uses the project root and
  its declared workspace members. Manifests from installed dependencies
  supply package identity. A use below a manifest that is not a part of the
  project gets no version from the project's manifest. Maven's
  `dependencyManagement` supplies version configuration. Declarations can carry requirements, exact
  versions, or references to versions set elsewhere. Version catalogs,
  inherited versions supplied by a build tool, and build expressions are
  outside this reading. Cargo dependency tables, workspace references,
  and Poetry alternatives can be read without running a resolver. A
  Cargo declaration can use the version of a unique compatible registry
  package in its lockfile. A declaration alone supplies no algorithm.

## Bills inside bills

![An image has a layer, the layer has a jar, and the jar has a class that asks for MD5. Each one has its own digest, and the same digest is in the bill that was made when the jar was built](containers.svg)

A finding in an image is in some jar or program, which was built by itself and can
have a bill of its own. So the walk makes the SHA-256 digest of every archive and
program that it opens (`src/contents.rs`), and the answer lists those that a finding
is in. In CycloneDX they are components inside the artifact's component, and
`dependencies` goes from the artifact to each of them and on to what is found there.
The digest is what joins two bills: it is the same whether a jar is read by itself or
in an image.

- `oyzu-cbom:location` is the path from the artifact's name on, and `oyzu-cbom:kind`
  is `archive` or `program`.
- An image names a layer by the digest of the compressed file, and in its settings by
  that of what is in it. The second is `oyzu-cbom:unpacked-sha256`.
- One without a digest could not be read to its end, or two files have its path.
- The artifact also points at everything that is found anywhere in it, so a reader
  that doesn't follow the parts misses nothing.

`serialNumber` is made from the bill, so the same bill always has the same one and
another can refer to it.

An explicit `--rules` argument sends the scan's CycloneDX view to the build gate.
`check` reads the same view from a saved CycloneDX JSON CBOM. Uses and TLS
version statements travel with their occurrences through image layer absorption
and kept layers. Older kept records can lack these facts. The gate reports answers
alongside unread parts and can set the exit code or raise a SARIF finding to `error`.
[Rules and data flow](rules.md)

Dated rules compare the CLI date or the fixed baseline with the dates in the
rules. The explicit value `today` resolves to UTC when options are read.
The report records the resolved date and its source in text, JSON and
SARIF. A finding that matches an upcoming disallowance counts as scheduled
and cannot affect the exit code. CycloneDX holds the observations from which
all dates are evaluated.

| Source of TLS versions | Facts used by the gate | Where support stays open |
| --- | --- | --- |
| Apache | Apache directives edit lists that start empty. An unconditional setting replaces the previous setting for its configuration, and the results of conditional settings remain possible. Known removals and additions also give answers after a positive `all`. | The library's `all` set, unrecognized or unsupported tokens, templates, and the listener that uses the setting. |
| nginx | Protocol lists accumulate by directive kind within each block. OpenSSL protocol bounds are read. A QUIC listener selects TLS 1.3. | Unread list members, values supplied by a template or include, and the listener that uses the setting. |
| HAProxy | The reader follows `ssl-min-ver`, `ssl-max-ver`, and the exact force and disable options in order within a group. A force option sets both bounds. QUIC selects TLS 1.3. | Unresolved options, defaults, and an SSL hello used only for a health check leave versions open. |
| Node | Bounds from literal options in known argument positions when the connection settings can be resolved. | Open or overwritten options, unresolved callees and defaults. |
| Python | `ssl.SSLContext`, `_ssl._SSLContext`, `ssl._create_stdlib_context`, `ssl._create_unverified_context`, `ssl.wrap_socket`, `ssl.get_server_certificate` and `OpenSSL.SSL.Context` take a version-specific method as an argument. Explicit minimum and maximum assignments are reported at their own settings. | Flexible methods, arguments built at runtime and unresolved contexts. Version constants in other expressions supply no allowance. |
| JVM source and class files | The platform's `SSLSocket`, `SSLServerSocket`, `SSLEngine` and `SSLParameters` protocol setters supply their explicit arrays. A readable array can supply individual names when an entry is unknown. | Arrays that escape or are assembled elsewhere, untraced dispatch, and `SSLContext` algorithms whose enabled protocols depend on the provider. |
| Android DEX | The same JVM setter names and their TLS summaries. | DEX array length is not followed, so a complete list cannot be established. The reader reports the unresolved array. |
| C# and .NET assemblies | Constant masks at resolved setters and at the `SslProtocols` overloads of `SslStream.AuthenticateAsClient` and `AuthenticateAsServer`, including their asynchronous forms. C# source binds a named argument to its parameter and uses position for the remaining arguments. | `None` and `SystemDefault` use system policy. The reader reports unread values, mutable C# variables, and unresolved argument bindings. An enum in a comparison supplies no setting. |
| OpenSSL source and settings | A resolved SSL, TLS or DTLS version-specific method, including its client and server forms, gives a one-version list. Source bounds are reported at their own setters. Configuration bounds are grouped by section, including the ordered edits of `Protocol`. | Flexible methods, runtime options, unresolved receivers and function values, binary imports alone, and settings whose role is unresolved. |
| Go | Source and compiled TLS use without a protocol version fact. | The scanner does not follow Go configuration fields to per-place version bounds. |
| PHP and Ruby | Protocol constant and TLS use summaries. | A name in source can be data, a disabled flag or a backend-specific selector. |
| Rust | Versions represented by linked rustls source paths. | Linked material does not establish which versions the caller enables. |
| curl | Versions mentioned by command options. | Download options, backend behavior and their overrides do not supply a per-place allowance. |
| Mosquitto and Postfix | No product-specific version fact. | Generic settings cannot tell which daemon interprets a version, whether it is a bound, or whether it is excluded. |

Signature digests are recorded where the reader has both the operation and its
digest. These are the forms the readers can follow:

| Reader | Evidence of a signature digest | Where the use stays open |
| --- | --- | --- |
| Certificates and signing metadata | A certificate's signature identifier or the digest in a recognized CMS, COSE or CRX signature. | An unrecognized identifier or unread signature. |
| Java, Kotlin and Scala | A resolved signature factory with a known name that gives both the signature scheme and digest. | A factory or algorithm argument the JVM reader could not resolve. |
| .NET | A resolved RSA, DSA or ECDSA signing or verification call supplies a known `HashAlgorithmName` or a legacy RSA overload's hash name. | A parameter passed through an untraced helper or a call that takes already-hashed bytes without naming the digest. |
| Python | A resolved RSA signing call with the digest named as an argument, or a resolved JOSE signature algorithm. | A receiver of unknown type or a digest obtained only at runtime. |
| Go source | A direct RSA sign or verify call through a resolved import with a `crypto.Hash` argument, or a typed `x509` certificate or request literal naming its signature algorithm. The source reader checks local bindings before attributing a call to an import. | An indirect call, an unresolved package binding, a digest chosen elsewhere, or a choice outside the compiled Go call. |
| Node | A resolved sign or verify call naming a digest, including an OpenSSL RSA digest alias, or a resolved JOSE signature algorithm. | A call with an unresolved argument or a choice that depends on the key. |
| OpenSSL and settings | A known digest in EVP signing or verification initialization with a directly constructed asymmetric key carries direction. A recognized command or setting can also name a signature digest. | An unresolved key or digest, including keys passed through variables, function pointers or runtime providers. |

At an OpenSSH key-exchange list, recognized hybrids mark their classical
component at the occurrence. A standalone offer keeps its own evidence
even when it shares an asset and line with a hybrid. Explicit TLS group
settings record whether the complete list is classical-only. Defaults
and unresolved entries leave the transition answer open. A complete
mixed list also leaves the answer open because the negotiated group is
unknown. An unconditional SSH key-exchange list supplies context for the
other findings in the same configuration file. Standalone fragments
carry their declared lists with unresolved precedence. Shell invocations
keep their command positions. When an expansion leaves the argument
boundary open, the reader records any literal options it can recover
and leaves their precedence unresolved.

When a CBOM carries an aggregate list of allowed TLS groups and separate
group findings, the gate joins their configuration occurrences by location,
line, symbol and context. Unresolved or omitted occurrences leave the offer
open. Known program calls keep their own evidence.

## Comparing scans

![Two bills are compared by call identity and by what each scan could read](compare.svg)

`src/compare.rs` reads bounded CycloneDX JSON. Both `diff` and `scan --baseline`
use the same comparison. Each CLI scan records a bounded list of unread files and
directories as `oyzu-cbom:unread-path` properties on the artifact. The
`oyzu-cbom:unread-paths` property says whether the list is complete. The scanner
merges the paths from parallel image layers and preserves them in `--kept`.
The scan records the reader version and puts the
artifact and caller into each occurrence reference, leaving the human description
in `additionalContext`.

The comparison first groups occurrences by asset name and type, artifact and
archive ancestry, caller and symbol. Single roots of the same kind pair across
renames. The comparison removes package versions and image layer digests from
paths. It pairs occurrences within a group by normalized path and counts repeated
occurrences. Ambiguous paths shared by layers cannot prove a change. Lines and
artifact digests are display data. A complete gap list can prove absence when
neither the file nor a parent is listed. For older oyzu-cbom bills it uses the
available coverage and caller text. For other tools it reads nested cryptographic assets
by name and reports the limits of that comparison. See [Reading the output](output.md#comparing-scans)
for the result states.

Two things can still look gone when they were not read. A place can have a name from
another file, such as the source name of a class from its outer class. If that file is
unread, the place goes by another name. A disk with several APFS volumes names each
volume in its paths and a disk with one does not, so the paths of the two differ. For
the first, the warnings name the unread file.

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
- Scope and expression limits also apply to syntax that adds no settings-tree
  level. Terraform follows up to 128 nested delimiters. C# follows up to 32 levels
  of generic arguments, whether written in a type or inferred from values.
- The parsers for class files, Android's files, .NET metadata, DER, Go tables,
  packages, disks and file systems are written here.
  Each reads only the small part that is needed, and a general library would bring
  more code to trust. Programs are taken apart with `object`, and the names of Rust
  with `rustc-demangle`, which are what the compiler's own tools use.
- `COVERAGE.md` comes from the tests, so it can't promise what they don't show.
