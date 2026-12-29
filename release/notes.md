<!-- 0.2.0 -->
The second release reads more kinds of software, tells you more about what it finds, and
gives you an answer that you can read in the terminal.

### Read the answer right away

`oyzu-cbom scan ARTIFACT` in a terminal now shows a short report: what was read, checks of
certificates that are turned off, and the algorithms, protocols, certificates and keys, with
the old and weak ones first. `--format text` gives you the same report anywhere.

### It reads more

- Erlang and Elixir: compiled modules, Hex packages and OTP applications.
- Browser and editor extensions for Chrome, Firefox and VS Code, with their signatures.
- AWS Lambda functions and layers.
- Many more libraries in Java and Kotlin, for passwords, tokens and SSH among others.
- Programs and source in C and C++ that use NSS, Botan, Crypto++, LibTomCrypt, libssh, GSS-API
  or PKCS #11.
- Go code that hands a hash on to its own functions.
- Certificate checks that are turned off in C, C++ and Rust, and in Apache's settings.

### It tells you more

- **Security levels.** Each algorithm has its strength in bits and its NIST quantum level,
  where one is published, and its object identifier.
- **Chrome's plan for March 2027.** It marks the certificates that
  [Chrome's plan for P-256](https://github.com/oyzuai/cbom/blob/v0.2.0/docs/chrome-p256.md)
  can affect.
- **Libraries.** The CBOM names the cryptography libraries it recognizes, with their versions
  if they are known, and which algorithms come from them.
- **Passwords.** How much work goes into stretching them, such as the rounds of PBKDF2 or the
  memory of Argon2.
- **Random numbers.** Which generators are used to make secrets.
- **Keys.** Each key has an identity of its own, so you can follow it from place to place and
  see which certificate belongs to it.

### Container images

Layers are read at the same time. With `--kept FOLDER`, layers that were read before are
reused the next time. Share that folder only with people and jobs whose results you trust.

### Before you update

- In a terminal, the default is now the short report. Output that goes to a file or a pipe is
  still CycloneDX, so scripts and pipelines keep working. For the document in a terminal, add
  `--format cyclonedx`.
- Keys have new names (`bom-ref`) in the CBOM, and their findings have new fingerprints in
  SARIF. Code scanning can show old alerts on keys as closed and open them again as new ones.
- Paths have forward slashes on Windows too, as everywhere else.

It also has robustness fixes, and the same file now always gives the same report.

How it does next to 20 other tools, and where another one is the better choice, is in
[How oyzu-cbom compares](https://github.com/oyzuai/cbom/blob/v0.2.0/docs/comparison.md).
