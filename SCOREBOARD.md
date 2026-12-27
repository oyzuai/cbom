# Scoreboard

How much of the cryptography in real projects do the open source tools find? Here three
of them look at the same twelve Java and Python projects, and what they list is held
against what is really there. `scoreboard/scoreboard.py` writes this page. For more tools and
more languages, see [how oyzu-cbom compares](docs/comparison.md).

## Projects that our tool had never seen

These are the fair ones. Nobody had tried `oyzu-cbom` on them before, and the numbers are
those of the very first look, with nothing fixed after it.

| Project | Really there | oyzu-cbom, source | oyzu-cbom, built | CBOMkit | cdxgen |
| --- | ---: | ---: | ---: | ---: | ---: |
| minio 9.0.4 (Java) | 5 | 5 | 5 | 5 | 4 |
| postgresql 42.7.15 (Java) | 3 | 3 | 3 | 2 | 1 |
| mariadb-java-client 4.0.0 (Java) | 8 | 7 | 7 | 7 | 5 |
| zip4j 2.12.0 (Java) | 5 | 4 | 4 | 4 | 2 |
| poi 6.0.1 (Java) | 20 | 16 | 16 | 1 | 0 |
| pypdf 7.4.2 (Python) | 7 | 7 | 7 | 1 | 2 |
| msoffcrypto-tool 6.1.2 (Python) | 10 | 9 | 9 | 0 | 2 |
| **All** | **58** | **51** | **51** | **20** | **16** |

## Projects that our tool was tried on before

It was made better with jsch and xmlsec, and it already knew the other three by name, as
libraries that programs use. So these only say where each tool stands, not which one is better.

| Project | Really there | oyzu-cbom, source | oyzu-cbom, built | CBOMkit | cdxgen |
| --- | ---: | ---: | ---: | ---: | ---: |
| python-jose 3.5.0 (Python) | 8 | 8 | 8 | 2 | 1 |
| jsch 2.28.10 (Java) | 32 | 30 | 30 | 20 | 0 |
| xmlsec 4.0.4 (Java) | 25 | 22 | 22 | 10 | 11 |
| paramiko 5.1.0 (Python) | 16 | 15 | 15 | 4 | 4 |
| asyncssh 2.25.0 (Python) | 29 | 25 | 25 | 7 | 4 |
| **All** | **110** | **100** | **100** | **43** | **20** |

## After we fixed what the first look showed

We then taught `oyzu-cbom` what it had missed, and looked again. So these are no longer
projects that it had never seen, and the numbers above stay as they were. They only show
that a miss gets fixed. The other tools didn't get such a second chance.

What a project wrote itself, such as the PKZIP cipher in zip4j, is listed for the finished
file too, but doesn't count in the last column: there it is only known to be in the file,
and not that the program asks for it.

| Project | Really there | oyzu-cbom, source | oyzu-cbom, built | oyzu-cbom later, source | oyzu-cbom later, built |
| --- | ---: | ---: | ---: | ---: | ---: |
| minio 9.0.4 (Java) | 5 | 5 | 5 | 5 | 5 |
| postgresql 42.7.15 (Java) | 3 | 3 | 3 | 3 | 3 |
| mariadb-java-client 4.0.0 (Java) | 8 | 7 | 7 | 8 | 7 |
| zip4j 2.12.0 (Java) | 5 | 4 | 4 | 5 | 4 |
| poi 6.0.1 (Java) | 20 | 16 | 16 | 19 | 19 |
| pypdf 7.4.2 (Python) | 7 | 7 | 7 | 7 | 7 |
| msoffcrypto-tool 6.1.2 (Python) | 10 | 9 | 9 | 9 | 9 |
| python-jose 3.5.0 (Python) | 8 | 8 | 8 | 8 | 8 |
| jsch 2.28.10 (Java) | 32 | 30 | 30 | 32 | 31 |
| xmlsec 4.0.4 (Java) | 25 | 22 | 22 | 25 | 23 |
| paramiko 5.1.0 (Python) | 16 | 15 | 15 | 16 | 15 |
| asyncssh 2.25.0 (Python) | 29 | 25 | 25 | 29 | 29 |
| **All** | **168** | **151** | **151** | **166** | **160** |

## The tools

- **oyzu-cbom** at commit cb05b07: our own. It got the source and the finished jar or wheel, and the columns count what it saw in each. Only what the code asks for counts, not what is merely named somewhere.
- **oyzu-cbom-later** at commit 5409c69, with all changes up to #101: the same, after it was made better with what the first look showed.
- **cbomkit** 3.0.0-beta.3: `cbomkit scan code`, which got the source. Its `scan dir`, for finished files, found nothing in these projects.
- **cdxgen** 13.12.0: its command `cbom`, which got the source. It works best on a full checkout that it can build, and here it only had the source files, so it may do better on your own project. Until December 27, 2026 this page had its older version 12.9.3, which found 7 of the 58. Its helper `atom` didn't start through its Node.js wrapper on our machine, so `ATOM_CMD` pointed at the same program inside of the npm package. On jsch the helper failed after 21 minutes and nothing was left, where 12.9.3 had found 16.

Only Java and Python are here, since those are what all three read. What our tool can
read besides them, and what it can't, is in [COVERAGE.md](COVERAGE.md).

## How it is counted

- **What is really there** was listed by hand, by reading the source, by the makers of
  `oyzu-cbom`. That is a reason to check it: each algorithm in
  `scoreboard/projects.json` has a file and a text in it to look up. If one is missing
  or wrong, please say so.
- An algorithm counts once for each project, whatever its mode or key size. A name that
  can mean several, such as `EC` or `XDH`, counts for each one that is there.
- It counts if the code can ask for it, even if a setting or a document decides whether it
  does. Ciphers that the project wrote itself count too, however weak they are.
- Random numbers, checksums, Kerberos and the mask function inside of RSA are left out for
  everyone.
- Whether the place that a tool names is right isn't counted.

## What each one misses

### minio 9.0.4

- oyzu-cbom, source: nothing missed
- oyzu-cbom, built: nothing missed
- CBOMkit: nothing missed
- cdxgen: misses TLS
- oyzu-cbom later, source: nothing missed
- oyzu-cbom later, built: nothing missed

### postgresql 42.7.15

Its jar also has a library for SCRAM inside, whose source isn't in it. What that adds (SHA-1, SHA-2, HMAC and PBKDF2) is neither counted nor held against anyone.

- oyzu-cbom, source: nothing missed
- oyzu-cbom, built: nothing missed
- CBOMkit: misses RSA
- cdxgen: misses RSA, TLS
- oyzu-cbom later, source: nothing missed
- oyzu-cbom later, built: nothing missed

### mariadb-java-client 4.0.0

- oyzu-cbom, source: misses Ed25519
- oyzu-cbom, built: misses Ed25519
- CBOMkit: misses Ed25519
- cdxgen: misses Ed25519, HMAC, TLS
- oyzu-cbom later, source: nothing missed
- oyzu-cbom later, built: misses Ed25519

### zip4j 2.12.0

- oyzu-cbom, source: misses PKZIP cipher
- oyzu-cbom, built: misses PKZIP cipher
- CBOMkit: misses PKZIP cipher
- cdxgen: misses AES, PBKDF2, PKZIP cipher
- oyzu-cbom later, source: nothing missed
- oyzu-cbom later, built: misses PKZIP cipher

### poi 6.0.1

Its algorithms are in two lists, and the encrypted document says which one is used. All of them count, since the program does ask for them.

- oyzu-cbom, source: misses RIPEMD-128, RIPEMD-256, Whirlpool, XOR obfuscation
- oyzu-cbom, built: misses RIPEMD-128, RIPEMD-256, Whirlpool, XOR obfuscation
- CBOMkit: misses 3DES, AES, DES, HMAC, MD2, MD4, MD5, RC2, RC4, RIPEMD-128, RIPEMD-160, RIPEMD-256, RSA, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, Whirlpool
- cdxgen: misses 3DES, AES, DES, HMAC, MD2, MD4, MD5, RC2, RC4, RIPEMD-128, RIPEMD-160, RIPEMD-256, RSA, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, Whirlpool, XOR obfuscation
- oyzu-cbom later, source: misses XOR obfuscation
- oyzu-cbom later, built: misses XOR obfuscation

### pypdf 7.4.2

- oyzu-cbom, source: nothing missed
- oyzu-cbom, built: nothing missed
- CBOMkit: misses MD5, RC4, SHA-1, SHA-256, SHA-384, SHA-512
- cdxgen: misses AES, RC4, SHA-1, SHA-384, SHA-512
- oyzu-cbom later, source: nothing missed
- oyzu-cbom later, built: nothing missed

### msoffcrypto-tool 6.1.2

- oyzu-cbom, source: misses XOR obfuscation
- oyzu-cbom, built: misses XOR obfuscation
- CBOMkit: misses AES, HMAC, MD5, RC4, RSA, SHA-1, SHA-256, SHA-384, SHA-512, XOR obfuscation
- cdxgen: misses AES, HMAC, RC4, RSA, SHA-256, SHA-384, SHA-512, XOR obfuscation
- oyzu-cbom later, source: misses XOR obfuscation
- oyzu-cbom later, built: misses XOR obfuscation

### python-jose 3.5.0

- oyzu-cbom, source: nothing missed
- oyzu-cbom, built: nothing missed
- CBOMkit: misses ECDSA, HMAC, SHA-1, SHA-256, SHA-384, SHA-512
- cdxgen: misses AES, HMAC, RSA, SHA-1, SHA-256, SHA-384, SHA-512
- oyzu-cbom later, source: nothing missed
- oyzu-cbom later, built: nothing missed

### jsch 2.28.10

- oyzu-cbom, source: misses bcrypt, SNTRUP761
- oyzu-cbom, built: misses bcrypt, SNTRUP761
- CBOMkit: misses Argon2, bcrypt, CAST5, ChaCha20, HMAC, PBKDF2, Poly1305, RIPEMD-160, scrypt, SEED, SNTRUP761, Twofish
- cdxgen: misses 3DES, AES, Argon2, bcrypt, Blowfish, CAST5, ChaCha20, DH, DSA, ECDH, ECDSA, Ed25519, Ed448, HMAC, MD5, ML-KEM, PBKDF2, Poly1305, RC4, RIPEMD-160, RSA, scrypt, SEED, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, SNTRUP761, Twofish, X25519, X448
- oyzu-cbom later, source: nothing missed
- oyzu-cbom later, built: misses bcrypt

### xmlsec 4.0.4

The document says which algorithm is used, so all that it can ask for count.

- oyzu-cbom, source: misses ConcatKDF, HKDF, Whirlpool
- oyzu-cbom, built: misses ConcatKDF, HKDF, Whirlpool
- CBOMkit: misses 3DES, Camellia, ConcatKDF, DH, Ed25519, Ed448, HKDF, HMAC, MD5, RIPEMD-160, SEED, SHA-3, Whirlpool, X25519, X448
- cdxgen: misses 3DES, AES, Camellia, ConcatKDF, ECDH, Ed25519, Ed448, HKDF, HMAC, MD5, SEED, Whirlpool, X25519, X448
- oyzu-cbom later, source: nothing missed
- oyzu-cbom later, built: misses ConcatKDF, HKDF

### paramiko 5.1.0

- oyzu-cbom, source: misses DH
- oyzu-cbom, built: misses DH
- CBOMkit: misses 3DES, AES, bcrypt, DH, ECDH, ECDSA, HMAC, MD5, ML-KEM, SHA-1, SHA-256, SHA-384; lists what isn't there: Ed448, x448
- cdxgen: misses 3DES, AES, bcrypt, DH, ECDH, Ed25519, HMAC, ML-KEM, RSA, SHA-384, SHA-512, X25519
- oyzu-cbom later, source: nothing missed
- oyzu-cbom later, built: misses DH

### asyncssh 2.25.0

- oyzu-cbom, source: misses Ed25519, Ed448, SNTRUP761, UMAC
- oyzu-cbom, built: misses Ed25519, Ed448, SNTRUP761, UMAC
- CBOMkit: misses 3DES, AES, bcrypt, Blowfish, CAST5, DH, DSA, ECDH, ECDSA, HMAC, MD5, ML-KEM, PBKDF2, Poly1305, RC4, SEED, SHA-1, SHA-224, SHA-256, SHA-384, SNTRUP761, UMAC
- cdxgen: misses 3DES, AES, bcrypt, Blowfish, CAST5, ChaCha20, DH, DSA, ECDH, ECDSA, Ed25519, Ed448, HMAC, ML-KEM, Poly1305, RC4, RSA, SEED, SHA-224, SHA-384, SHA-512, SNTRUP761, UMAC, X25519, X448
- oyzu-cbom later, source: nothing missed
- oyzu-cbom later, built: nothing missed

## Do it again

```
python3 scoreboard/scoreboard.py fetch /tmp/projects
python3 scoreboard/scoreboard.py run /tmp/projects oyzu-cbom target/release/oyzu-cbom
python3 scoreboard/scoreboard.py run /tmp/projects cbomkit PATH/TO/cbomkit
python3 scoreboard/scoreboard.py run /tmp/projects cdxgen PATH/TO/cbom
python3 scoreboard/scoreboard.py write
```

It downloads the projects from Maven Central and PyPI and checks their digests. None of
their code is run. What the tools found is kept in `scoreboard/found.json`, and
`scoreboard/tools.json` says how each one was started.
