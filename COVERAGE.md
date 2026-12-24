# What this tool can find

This file is written by the tests (`UPDATE_COVERAGE=1 cargo test --test corpus`).
Each row is a real artifact in `tests/corpus/built`, with cryptography planted in
it on purpose. A cell says how much of it is found with everything that was
planted: the algorithm, its mode, its key size or curve, and whose code uses it.
A dash means that nothing of the kind was planted, so nothing is known about it.

A sample is not every program. A row says that this kind of artifact is read, and
the lists under the table say what is known to go wrong.

| Stack | Artifact | Read | Encryption | Hashes and MACs | Signatures and their keys | Key exchange | Password and key derivation | TLS | Certificates | Private keys |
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
| Java | Jar without cryptography | Yes | – | – | – | – | – | – | – | – |
| .NET | Assembly | Yes | 7 of 7 | 4 of 4 | 3 of 3 | 1 of 1 | 2 of 2 | 1 of 1 | – | – |
| .NET | NuGet package | Yes | 7 of 7 | 4 of 4 | 3 of 3 | 1 of 1 | 2 of 2 | 1 of 1 | – | – |
| .NET | Single-file program | Yes | 7 of 7 | 4 of 4 | 3 of 3 | 1 of 1 | 2 of 2 | 1 of 1 | – | – |
| .NET | Assembly without cryptography | Yes | – | – | – | – | – | – | – | – |
| Certificates and keys | PEM, DER, OpenSSH, PKCS#12 and JKS files | In part, and it says so | – | – | – | – | – | – | 5 of 6 | 4 of 6, 1 in part |
| Container image | Go program, jar and certificate in gzip and zstd layers | In part, and it says so | 11 of 11 | 12 of 12 | 11 of 12, 1 in part | 3 of 3 | 6 of 6 | 1 of 1 | 1 of 1 | – |
| Container image | C programs in a base image and in a layer on it | In part, and it says so | 2 of 2 | 4 of 5, 1 in part | 2 of 2 | 1 of 1 | 0 of 1, 1 in part | 1 of 1 | – | – |
| Node.js | npm package | **No**, and it says so | – | 0 of 1 | – | – | – | – | – | – |
| Python | Wheel | **No**, and it says so | – | 0 of 1 | – | – | – | – | – | – |
| Rust | Program for Linux on x86-64 | In part, and it says so | – | 0 of 1 | – | – | – | – | – | – |
| C and C++ | Program for Linux on x86-64, with OpenSSL | In part, and it says so | 2 of 2 | 3 of 4, 1 in part | 2 of 2 | 1 of 1 | 0 of 1, 1 in part | 1 of 1 | – | – |
| C and C++ | The same, not optimized and with its names | Yes | 2 of 2 | 3 of 4, 1 in part | 2 of 2 | 1 of 1 | 0 of 1, 1 in part | 1 of 1 | – | – |
| C and C++ | Program for Linux on ARM, with OpenSSL | In part, and it says so | 2 of 2 | 3 of 4, 1 in part | 2 of 2 | 1 of 1 | 0 of 1, 1 in part | 1 of 1 | – | – |
| C and C++ | Program for Windows, with its own interfaces | In part, and it says so | 1 of 1 | 1 of 1 | 1 of 1 | – | – | – | – | – |
| C and C++ | Program for macOS, with CommonCrypto | Yes | – | 3 of 3 | – | – | – | – | – | – |
| C and C++ | Program with its own SHA-256 and no names | In part, and it says so | – | 1 of 1 | – | – | – | – | – | – |
| C and C++ | Static library with its own SHA-256 | Yes | – | 1 of 1 | – | – | – | – | – | – |
| C and C++ | Program without cryptography | Yes | – | – | – | – | – | – | – | – |

## Not found

- CN=ec.example in store.p12. It is behind a password.
  In: Certificates and keys (PEM, DER, OpenSSH, PKCS#12 and JKS files).
- EC-P-256 private key in store.p12. It is behind a password.
  In: Certificates and keys (PEM, DER, OpenSSH, PKCS#12 and JKS files).
- MD5. JavaScript is not read yet.
  In: Node.js (npm package).
- MD5. Python is not read yet.
  In: Python (Wheel).
- SHA-256. Only that it is there is told, and not who uses it.
  In: Rust (Program for Linux on x86-64).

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

## False alarms

None in these artifacts. Algorithms that are only present, such as those that
Go's TLS brings with it, are marked as `linked` or `library-name`, and they are
not counted as used.

## Known limits

These go beyond single artifacts, and the answer doesn't name them each time.

- Files packed inside a program, such as Go's `embed` or assemblies in the
  resources of a .NET assembly, are not opened. A zip in one is reported.
- A tar that ends exactly between two of its files looks like a whole one,
  since some programs write them without an end.
- Libraries that a program loads when it runs, and that are not in the
  artifact, are not looked for.
- An algorithm that a program has its own code for, instead of asking a known
  library for it, is recognised only in native code, by the names of its
  functions or by its fixed tables. RC4 and X25519 have none.
- The arguments of a call in native code are told on x86-64 and 64-bit ARM, and
  only where they are put in place right before the call.
- A name that others give to a public method of a Java library is not known, and
  only the names that are given inside the artifact are listed.
- A program put behind the end of a picture is taken for a part of the picture.
- The small program that starts a .NET one is known by what it says of itself.
  Whether its own native code was changed is not looked at.
