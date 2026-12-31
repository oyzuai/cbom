# C and C++ parameter selectors

The counts below compare the named APIs in the stated header releases with
the previous native call tables. A selector counts once, even if the built
symbol has a different spelling. A function counts as known only if it
identified the algorithm, so a runtime-choice note alone does not count.

| Library and selector | Known before | Added | Excluded |
| --- | ---: | ---: | --- |
| liboqs KEM, SIG, SIG_STFL constants | 0 | 29 + 68 + 70 | 0 |
| liboqs constructors taking a name | 0 | 4 | 0 |
| liboqs functions naming a parameter set | 38 | 515 | 0 |
| wolfSSL parameter selectors | 0 | 5 in source, 4 in objects | Multi-argument LMS calls in objects retain a runtime-choice note |
| wolfSSL numeric selectors | 0 | 3 ML-KEM + 3 ML-DSA + 55 LMS | Draft ML-DSA values and older Kyber flags are different algorithms |
| OpenSSL EVP name selectors in scope | 5 | 0 | Other EVP operations do not take these algorithm names |
| OpenSSL algorithm names | 6 | 12 SLH-DSA | Provider aliases outside the standard names |
| OpenSSL hybrid groups | 0 | 3 | Config-dependent aliases and complex group expressions |

## Header references and scope

- [liboqs 0.14.0](https://github.com/open-quantum-safe/liboqs/tree/0.14.0/src)
  supplies the constants in `kem/kem.h`, `sig/sig.h` and `sig_stfl/sig_stfl.h`.
  Each algorithm-specific KEM header declares five operations and each SIG
  header declares six, giving 29 × 5 + 68 × 6 = 553. Four KEM and three SIG
  stems previously matched by prefix. The new table requires an exact suffix.
  The four selectors are KEM, SIG, SIG_STFL and SIG_STFL_SECRET_KEY constructors.
  Count, identifier and enabled queries describe availability only.
- [wolfSSL 5.8.2](https://github.com/wolfSSL/wolfssl/tree/v5.8.2-stable/wolfssl/wolfcrypt)
  defines the selectors in `mlkem.h`, `dilithium.h`, `lms.h` and `xmss.h`.
  Read `wc_MlKemKey_Init`, `wc_MlDsaKey_SetParams` (built as
  `wc_dilithium_set_level`), `wc_LmsKey_SetLmsParm` and
  `wc_XmssKey_SetParamStr`. In C and C++ source the literal levels, height
  and Winternitz values of `wc_LmsKey_SetParameters` must identify one of
  35 `WC_LMS_PARM_L*` names. The enum selector also accepts the 20 explicit
  `WC_LMS_PARM_SHA256_192_*` names (36–55) from the conditional section of
  `lms.h`. Zero means no selection. Computed or unlisted triples remain
  unresolved. Of 71 names using these four Key prefixes, 14
  additional operations identify only the family. The other 52 concern
  lifecycle, lengths, callbacks, storage or representation and do not
  select a set. XMSS text names use the shared catalog.
- [OpenSSL 3.5.0](https://github.com/openssl/openssl/tree/openssl-3.5.0/include/openssl)
  declares `EVP_KEM_fetch`, `EVP_SIGNATURE_fetch`, `EVP_KEYMGMT_fetch`,
  `EVP_PKEY_CTX_new_from_name` and `EVP_PKEY_Q_keygen` in `evp.h`.
  The two group-list macros in `ssl.h.in` become control 92. See the
  [TLS group list](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/)
  and [SLH-DSA names](https://docs.openssl.org/3.5/man7/EVP_PKEY-SLH-DSA/).
  Read up to 32 literal colon-separated names in 512 bytes. Group lists
  retain a partial-reading notice.

The liboqs and wolfSSL additions use direct includes in source and library
dependencies in native objects. They do not follow arbitrary wrapper headers
or infer which runtime choices a key object carries between calls.
The Linux x86-64 fixture can be regenerated with
`sh tests/corpus/native-parameters.sh`. Its shared libraries are empty
link-time stand-ins. No fixture needs to run.

## Explicit names in other languages

These readers inventory the API and the selected name. An older Kyber,
Dilithium or SPHINCS+ identifier remains a separate finding from its
successor. The principal reference points for the planted examples are

- [liboqs-python 0.14.0](https://github.com/open-quantum-safe/liboqs-python/tree/0.14.0/oqs),
  [pqcrypto 0.3.4](https://pypi.org/project/pqcrypto/0.3.4/) and
  [cryptography 47](https://cryptography.io/en/47.0.0/hazmat/primitives/asymmetric/).
  The liboqs selectors use the same catalog as C. The pqcrypto module
  identifies the set at key generation, signature, verification, encryption
  or decryption calls.
- [liboqs-node 0.1.0](https://www.npmjs.com/package/liboqs-node/v/0.1.0),
  [Noble post-quantum](https://github.com/paulmillr/noble-post-quantum/tree/main/src),
  [Node.js 24 WebCrypto](https://nodejs.org/docs/latest-v24.x/api/webcrypto.html)
  and [jose 6](https://github.com/panva/jose/tree/v6.1.0).
  The three named TLS hybrid pairs from RFC 10024 report the pair and
  its two constituents. Other compositions are outside those mappings.
- [Ruby OpenSSL PKey](https://ruby-doc.org/3.4.1/exts/openssl/OpenSSL/PKey.html)
  uses explicit names at key generation. [PHP 8 FFI](https://www.php.net/manual/en/ffi.cdef.php)
  supports direct chained calls naming a libcrypto library and an OpenSSL
  3.5 EVP selector. The compiled-code notice remains. Arbitrary FFI handles,
  dynamic library paths and numeric options are outside this case.
- [RustCrypto SLH-DSA 0.1](https://docs.rs/slh-dsa/0.1.0/slh_dsa/),
  [pqcrypto 0.18](https://docs.rs/pqcrypto/0.18.1/pqcrypto/) and
  [oqs 0.11](https://docs.rs/oqs/0.11.0/oqs/) expose named types and
  variants. The Rust sample exercises source paths. It makes no claim
  about stripped binaries or runtime choices.
