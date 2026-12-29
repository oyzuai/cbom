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
| wolfSSL parameter selectors | 0 | 4 | 1 multi-argument LMS selector gets a runtime-choice note |
| wolfSSL numeric selectors | 0 | 3 ML-KEM + 3 ML-DSA + 35 LMS | Draft ML-DSA values and older Kyber flags are different algorithms |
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
  `wc_XmssKey_SetParamStr`. Of 71 names using these four Key prefixes, 14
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
