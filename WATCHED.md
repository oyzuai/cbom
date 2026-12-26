# What is watched

`watch/watch.py` writes this file. For each of these releases it asked the library itself
for every name that it has, and looked at what its TLS really offers. Then it held that
against what `oyzu-cbom` says. A release only counts as **checked** when nothing is open.

- **Named**: the program says which algorithm it is.
- **Said**: the program says that it doesn't know what this does.
- **Open**: the program says nothing, says something wrong, or it couldn't be tried. Most of
  these are no mistakes: reading the date of a certificate has no algorithm. They stay
  open until someone writes that down in `watch/decided.toml`, or for Go,
  Java and .NET in `knowledge/`.

| Library | Release | Names | Named | Said | Open | Checked |
| --- | --- | --- | --- | --- | --- | --- |
| Go | 1.28rc1 | 381 | 133 | 0 | 0 | yes |
| Go | 1.27.5 | 381 | 133 | 0 | 0 | yes |
| Go | 1.26.12 | 361 | 127 | 0 | 0 | yes |
| Java (Eclipse Temurin) | 27.0.1.1+4 | 853 | 466 | 384 | 0 | yes |
| Java (Eclipse Temurin) | 25.0.5.1+2 | 852 | 466 | 383 | 0 | yes |
| Java (Eclipse Temurin) | 21.0.13.1+2 | 849 | 463 | 383 | 0 | yes |
| Java (Eclipse Temurin) | 17.0.21.1+2 | 816 | 446 | 367 | 0 | yes |
| Java (Eclipse Temurin) | 11.0.33.1+1 | 625 | 363 | 259 | 0 | yes |
| Node.js | 26.15.1 | 437 | 251 | 155 | 26 | no |
| Node.js | 25.9.0 | 372 | 208 | 134 | 25 | no |
| Node.js | 24.24.0 | 437 | 251 | 155 | 26 | no |
| Node.js | 23.11.1 | 364 | 209 | 126 | 24 | no |
| Node.js | 22.24.0 | 368 | 212 | 127 | 24 | no |
| .NET | 11.0.1 | 1764 | 768 | 24 | 0 | yes |
| .NET | 10.0.16 | 1607 | 622 | 24 | 0 | yes |
| .NET | 9.0.23 | 1378 | 434 | 22 | 0 | yes |
| OpenSSL | 4.1.1 | 409 | 208 | 177 | 21 | no |
| OpenSSL | 4.0.4 | 408 | 208 | 176 | 21 | no |
| OpenSSL | 3.6.5 | 397 | 206 | 167 | 21 | no |

They were all measured on Linux for x86-64, with nothing set but what is named here.

## Go 1.28rc1

New since 1.27.5: nothing. No longer there: nothing.

| With this set | TLS offers | Our program says |
| --- | --- | --- |
| nothing | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, P-384, P-521, X25519, P-256 | the same |
| fips140=on | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, P-384, P-521, P-256 | the same |
| fips140=only | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, P-384, P-521, P-256 | the same |
| tlsdemote256ecc=0 | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, P-256, P-384, P-521 | the same |
| tlskex=no256ecc | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, P-384, P-521 | the same |
| tlskex=pq | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 | the same |
| tlsmlkem=0 | P-384, P-521, X25519, P-256 | the same |
| tlssecpmlkem=0 | X25519MLKEM768, P-384, P-521, X25519, P-256 | the same |
| go 1.24 in go.mod | X25519MLKEM768, P-384, P-521, X25519, P-256 | the same |
| go 1.25 in go.mod | X25519MLKEM768, P-384, P-521, X25519, P-256 | the same |
| go 1.26 in go.mod | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, P-384, P-521, X25519, P-256 | the same |
| go 1.27 in go.mod | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, P-384, P-521, X25519, P-256 | the same |

Settings that were tried: `cryptocustomrand`, `dataindependenttiming`, `fips140`, `fips140ems`, `rsa1024min`, `tlsauth`, `tlsdemote256ecc`, `tlsechgrease`, `tlskex`, `tlsmaxrsasize`, `tlsmlkem`, `tlssecpmlkem`, `tlssha1`, `tlssigalgscert`, `tlsupki` and 6 more.

## Go 1.27.5

New since 1.26.12: `crypto/mldsa.(*Options).HashFunc`, `crypto/mldsa.(*PrivateKey).Bytes`, `crypto/mldsa.(*PrivateKey).Equal`, `crypto/mldsa.(*PrivateKey).Public`, `crypto/mldsa.(*PrivateKey).PublicKey`, `crypto/mldsa.(*PrivateKey).Sign`, `crypto/mldsa.(*PrivateKey).SignDeterministic`, `crypto/mldsa.(*PublicKey).Bytes`, `crypto/mldsa.(*PublicKey).Equal`, `crypto/mldsa.(*PublicKey).Parameters`, `crypto/mldsa.GenerateKey`, `crypto/mldsa.MLDSA44`, `crypto/mldsa.MLDSA65`, `crypto/mldsa.MLDSA87`, `crypto/mldsa.NewPrivateKey` and 5 more. No longer there: nothing.

| With this set | TLS offers | Our program says |
| --- | --- | --- |
| nothing | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, P-384, P-521, X25519, P-256 | the same |
| fips140=on | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, P-384, P-521, P-256 | the same |
| fips140=only | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, P-384, P-521, P-256 | the same |
| tlsdemote256ecc=0 | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, P-256, P-384, P-521 | the same |
| tlskex=no256ecc | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, P-384, P-521 | the same |
| tlskex=pq | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 | the same |
| tlsmlkem=0 | P-384, P-521, X25519, P-256 | the same |
| tlssecpmlkem=0 | X25519MLKEM768, P-384, P-521, X25519, P-256 | the same |
| go 1.23 in go.mod | P-384, P-521, X25519, P-256 | the same |
| go 1.24 in go.mod | X25519MLKEM768, P-384, P-521, X25519, P-256 | the same |
| go 1.25 in go.mod | X25519MLKEM768, P-384, P-521, X25519, P-256 | the same |
| go 1.26 in go.mod | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, P-384, P-521, X25519, P-256 | the same |

Settings that were tried: `cryptocustomrand`, `dataindependenttiming`, `fips140`, `fips140ems`, `rsa1024min`, `tlsauth`, `tlsdemote256ecc`, `tlskex`, `tlsmaxrsasize`, `tlsmlkem`, `tlssecpmlkem`, `tlssha1`, `x509negativeserial`, `x509rsacrt`, `x509sha256skid` and 3 more.

## Go 1.26.12

| With this set | TLS offers | Our program says |
| --- | --- | --- |
| nothing | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, P-384, P-521, X25519, P-256 | the same |
| fips140=on | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, P-384, P-521, P-256 | the same |
| fips140=only | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, P-384, P-521, P-256 | the same |
| tlsdemote256ecc=0 | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, P-256, P-384, P-521 | the same |
| tlskex=no256ecc | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, P-384, P-521 | the same |
| tlskex=pq | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 | the same |
| tlsmlkem=0 | P-384, P-521, X25519, P-256 | the same |
| tlssecpmlkem=0 | X25519MLKEM768, P-384, P-521, X25519, P-256 | the same |
| go 1.22 in go.mod | P-384, P-521, X25519, P-256 | the same |
| go 1.23 in go.mod | P-384, P-521, X25519, P-256 | the same |
| go 1.24 in go.mod | X25519MLKEM768, P-384, P-521, X25519, P-256 | the same |
| go 1.25 in go.mod | X25519MLKEM768, P-384, P-521, X25519, P-256 | the same |

Settings that were tried: `cryptocustomrand`, `dataindependenttiming`, `fips140`, `fips140ems`, `rsa1024min`, `tls10server`, `tls3des`, `tlsauth`, `tlsdemote256ecc`, `tlskex`, `tlsmaxrsasize`, `tlsmlkem`, `tlsrsakex`, `tlssecpmlkem`, `tlssha1` and 7 more.

## Java (Eclipse Temurin) 27.0.1.1+4

New since 25.0.5.1+2: `Cipher: HPKE`. No longer there: nothing.

| With this set | TLS offers | Our program says |
| --- | --- | --- |
| nothing | X25519MLKEM768, X25519, P-256, P-384, P-521, X448, ffdhe2048, ffdhe3072, ffdhe4096 | the same |

## Java (Eclipse Temurin) 25.0.5.1+2

New since 21.0.13.1+2: `KDF: HKDF-SHA256`, `KDF: HKDF-SHA384`, `KDF: HKDF-SHA512`. No longer there: nothing.

| With this set | TLS offers | Our program says |
| --- | --- | --- |
| nothing | X25519MLKEM768, X25519, P-256, P-384, P-521, X448, ffdhe2048, ffdhe3072, ffdhe4096, ffdhe6144, ffdhe8192 | the same |

## Java (Eclipse Temurin) 21.0.13.1+2

New since 17.0.21.1+2: `AlgorithmParameters: 1.2.840.113549.1.1.7`, `AlgorithmParameters: OID.1.2.840.113549.1.1.7`, `AlgorithmParameters: PBEWithHmacSHA512/224AndAES_128`, `AlgorithmParameters: PBEWithHmacSHA512/224AndAES_256`, `AlgorithmParameters: PBEWithHmacSHA512/256AndAES_128`, `AlgorithmParameters: PBEWithHmacSHA512/256AndAES_256`, `Cipher: PBEWithHmacSHA512/224AndAES_128`, `Cipher: PBEWithHmacSHA512/224AndAES_256`, `Cipher: PBEWithHmacSHA512/256AndAES_128`, `Cipher: PBEWithHmacSHA512/256AndAES_256`, `KEM: DHKEM`, `KeyFactory: 1.2.840.10045.2.1`, `KeyFactory: 1.2.840.113549.1.9.16.3.17`, `KeyFactory: HSS/LMS`, `KeyFactory: OID.1.2.840.10045.2.1` and 18 more. No longer there: nothing.

| With this set | TLS offers | Our program says |
| --- | --- | --- |
| nothing | X25519, P-256, P-384, P-521, X448, ffdhe2048, ffdhe3072, ffdhe4096, ffdhe6144, ffdhe8192 | the same |

## Java (Eclipse Temurin) 17.0.21.1+2

New since 11.0.33.1+1: `AlgorithmParameters: PSS`, `Cipher: 2.16.840.1.101.3.4.1.28`, `Cipher: 2.16.840.1.101.3.4.1.48`, `Cipher: 2.16.840.1.101.3.4.1.8`, `Cipher: AES/KW/NoPadding`, `Cipher: AES/KW/PKCS5Padding`, `Cipher: AES/KWP/NoPadding`, `Cipher: AESWrapPad`, `Cipher: AESWrapPad_128`, `Cipher: AESWrapPad_192`, `Cipher: AESWrapPad_256`, `Cipher: AES_128/KW/NoPadding`, `Cipher: AES_128/KW/PKCS5Padding`, `Cipher: AES_128/KWP/NoPadding`, `Cipher: AES_192/KW/NoPadding` and 183 more. No longer there: `AlgorithmParameters: Rijndael`, `Cipher: AESWrap/ECB/NoPadding`, `Cipher: AESWrap_128/ECB/NoPadding`, `Cipher: AESWrap_192/ECB/NoPadding`, `Cipher: AESWrap_256/ECB/NoPadding`, `Cipher: Rijndael`, `KeyGenerator: Rijndael`.

| With this set | TLS offers | Our program says |
| --- | --- | --- |
| nothing | X25519, P-256, P-384, P-521, X448, ffdhe2048, ffdhe3072, ffdhe4096, ffdhe6144, ffdhe8192 | the same |

## Java (Eclipse Temurin) 11.0.33.1+1

| With this set | TLS offers | Our program says |
| --- | --- | --- |
| nothing | X25519, P-256, P-384, P-521, X448, ffdhe2048, ffdhe3072, ffdhe4096, ffdhe6144, ffdhe8192 | the same |

## Node.js 26.15.1

New since 25.9.0: `crypto.createCipheriv(aes-128-cbc-cts, a, b)`, `crypto.createCipheriv(aes-128-gcm-siv, a, b)`, `crypto.createCipheriv(aes-128-siv, a, b)`, `crypto.createCipheriv(aes-128-wrap, a, b)`, `crypto.createCipheriv(aes-128-wrap-inv, a, b)`, `crypto.createCipheriv(aes-128-wrap-pad, a, b)`, `crypto.createCipheriv(aes-128-wrap-pad-inv, a, b)`, `crypto.createCipheriv(aes-192-cbc-cts, a, b)`, `crypto.createCipheriv(aes-192-gcm-siv, a, b)`, `crypto.createCipheriv(aes-192-siv, a, b)`, `crypto.createCipheriv(aes-192-wrap, a, b)`, `crypto.createCipheriv(aes-192-wrap-inv, a, b)`, `crypto.createCipheriv(aes-192-wrap-pad, a, b)`, `crypto.createCipheriv(aes-192-wrap-pad-inv, a, b)`, `crypto.createCipheriv(aes-256-cbc-cts, a, b)` and 61 more. No longer there: `crypto.createCipheriv(aes-128-cbc-hmac-sha1, a, b)`, `crypto.createCipheriv(aes-128-cbc-hmac-sha256, a, b)`, `crypto.createCipheriv(aes-256-cbc-hmac-sha1, a, b)`, `crypto.createCipheriv(aes-256-cbc-hmac-sha256, a, b)`, `crypto.createCipheriv(id-aes128-CCM, a, b)`, `crypto.createCipheriv(id-aes128-GCM, a, b)`, `crypto.createCipheriv(id-aes192-CCM, a, b)`, `crypto.createCipheriv(id-aes192-GCM, a, b)`, `crypto.createCipheriv(id-aes256-CCM, a, b)`, `crypto.createCipheriv(id-aes256-GCM, a, b)`, `crypto.createCipheriv(id-smime-alg-CMS3DESwrap, a, b)`.

| With this set | TLS offers | Our program says |
| --- | --- | --- |
| nothing | X25519MLKEM768, X25519, P-256, X448, P-384, P-521, ffdhe2048, ffdhe3072 | nothing |

<details><summary>26 open</summary>

- doesn't say what TLS offers with nothing set
- silent about `crypto.`: `Certificate`, `KeyObject`, `X509Certificate`, `checkPrime`, `checkPrimeSync`, `createPrivateKey`, `createPublicKey`, `createSecretKey`, `generatePrime`, `generatePrimeSync`, `getFips`, `getRandomValues`, `prng`, `pseudoRandomBytes`, `randomBytes` and 10 more

</details>

## Node.js 25.9.0

New since 24.24.0: `crypto.createCipheriv(aes-128-cbc-hmac-sha1, a, b)`, `crypto.createCipheriv(aes-128-cbc-hmac-sha256, a, b)`, `crypto.createCipheriv(aes-256-cbc-hmac-sha1, a, b)`, `crypto.createCipheriv(aes-256-cbc-hmac-sha256, a, b)`, `crypto.createCipheriv(id-aes128-CCM, a, b)`, `crypto.createCipheriv(id-aes128-GCM, a, b)`, `crypto.createCipheriv(id-aes192-CCM, a, b)`, `crypto.createCipheriv(id-aes192-GCM, a, b)`, `crypto.createCipheriv(id-aes256-CCM, a, b)`, `crypto.createCipheriv(id-aes256-GCM, a, b)`, `crypto.createCipheriv(id-smime-alg-CMS3DESwrap, a, b)`. No longer there: `crypto.createCipheriv(aes-128-cbc-cts, a, b)`, `crypto.createCipheriv(aes-128-gcm-siv, a, b)`, `crypto.createCipheriv(aes-128-siv, a, b)`, `crypto.createCipheriv(aes-128-wrap, a, b)`, `crypto.createCipheriv(aes-128-wrap-inv, a, b)`, `crypto.createCipheriv(aes-128-wrap-pad, a, b)`, `crypto.createCipheriv(aes-128-wrap-pad-inv, a, b)`, `crypto.createCipheriv(aes-192-cbc-cts, a, b)`, `crypto.createCipheriv(aes-192-gcm-siv, a, b)`, `crypto.createCipheriv(aes-192-siv, a, b)`, `crypto.createCipheriv(aes-192-wrap, a, b)`, `crypto.createCipheriv(aes-192-wrap-inv, a, b)`, `crypto.createCipheriv(aes-192-wrap-pad, a, b)`, `crypto.createCipheriv(aes-192-wrap-pad-inv, a, b)`, `crypto.createCipheriv(aes-256-cbc-cts, a, b)` and 61 more.

| With this set | TLS offers | Our program says |
| --- | --- | --- |
| nothing | X25519MLKEM768, X25519, P-256, X448, P-384, P-521, ffdhe2048, ffdhe3072 | nothing |

<details><summary>25 open</summary>

- doesn't say what TLS offers with nothing set
- silent about `crypto.`: `Certificate`, `KeyObject`, `X509Certificate`, `checkPrime`, `checkPrimeSync`, `createPrivateKey`, `createPublicKey`, `createSecretKey`, `generatePrime`, `generatePrimeSync`, `getFips`, `getRandomValues`, `prng`, `pseudoRandomBytes`, `randomBytes` and 9 more

</details>

## Node.js 24.24.0

New since 23.11.1: `crypto.argon2`, `crypto.argon2Sync`, `crypto.createCipheriv(aes-128-cbc-cts, a, b)`, `crypto.createCipheriv(aes-128-gcm-siv, a, b)`, `crypto.createCipheriv(aes-128-siv, a, b)`, `crypto.createCipheriv(aes-128-wrap, a, b)`, `crypto.createCipheriv(aes-128-wrap-inv, a, b)`, `crypto.createCipheriv(aes-128-wrap-pad, a, b)`, `crypto.createCipheriv(aes-128-wrap-pad-inv, a, b)`, `crypto.createCipheriv(aes-192-cbc-cts, a, b)`, `crypto.createCipheriv(aes-192-gcm-siv, a, b)`, `crypto.createCipheriv(aes-192-siv, a, b)`, `crypto.createCipheriv(aes-192-wrap, a, b)`, `crypto.createCipheriv(aes-192-wrap-inv, a, b)`, `crypto.createCipheriv(aes-192-wrap-pad, a, b)` and 74 more. No longer there: `crypto.createCipheriv(aes-128-cbc-hmac-sha1, a, b)`, `crypto.createCipheriv(aes-128-cbc-hmac-sha256, a, b)`, `crypto.createCipheriv(aes-256-cbc-hmac-sha1, a, b)`, `crypto.createCipheriv(aes-256-cbc-hmac-sha256, a, b)`, `crypto.createCipheriv(id-aes128-CCM, a, b)`, `crypto.createCipheriv(id-aes128-GCM, a, b)`, `crypto.createCipheriv(id-aes192-CCM, a, b)`, `crypto.createCipheriv(id-aes192-GCM, a, b)`, `crypto.createCipheriv(id-aes256-CCM, a, b)`, `crypto.createCipheriv(id-aes256-GCM, a, b)`, `crypto.createCipheriv(id-smime-alg-CMS3DESwrap, a, b)`, `crypto.generateKeyPairSync(ed25519, a)`, `crypto.generateKeyPairSync(ed448, a)`, `crypto.generateKeyPairSync(x25519, a)`, `crypto.generateKeyPairSync(x448, a)` and 1 more.

| With this set | TLS offers | Our program says |
| --- | --- | --- |
| nothing | X25519MLKEM768, X25519, P-256, X448, P-384, P-521, ffdhe2048, ffdhe3072 | nothing |

<details><summary>26 open</summary>

- doesn't say what TLS offers with nothing set
- silent about `crypto.`: `Certificate`, `KeyObject`, `X509Certificate`, `checkPrime`, `checkPrimeSync`, `createPrivateKey`, `createPublicKey`, `createSecretKey`, `generatePrime`, `generatePrimeSync`, `getFips`, `getRandomValues`, `prng`, `pseudoRandomBytes`, `randomBytes` and 10 more

</details>

## Node.js 23.11.1

New since 22.24.0: nothing. No longer there: `crypto.createCipheriv(aes128-wrap-pad, a, b)`, `crypto.createCipheriv(aes192-wrap-pad, a, b)`, `crypto.createCipheriv(aes256-wrap-pad, a, b)`, `tls.setDefaultCACertificates`.

| With this set | TLS offers | Our program says |
| --- | --- | --- |
| nothing | X25519, P-256, X448, P-521, P-384, ffdhe2048, ffdhe3072, ffdhe4096, ffdhe6144, ffdhe8192 | nothing |

<details><summary>24 open</summary>

- doesn't say what TLS offers with nothing set
- silent about `crypto.`: `Certificate`, `KeyObject`, `X509Certificate`, `checkPrime`, `checkPrimeSync`, `createPrivateKey`, `createPublicKey`, `createSecretKey`, `generatePrime`, `generatePrimeSync`, `getFips`, `getRandomValues`, `prng`, `pseudoRandomBytes`, `randomBytes` and 8 more

</details>

## Node.js 22.24.0

| With this set | TLS offers | Our program says |
| --- | --- | --- |
| nothing | X25519MLKEM768, X25519, P-256, X448, P-384, P-521, ffdhe2048, ffdhe3072 | nothing |

<details><summary>24 open</summary>

- doesn't say what TLS offers with nothing set
- silent about `crypto.`: `Certificate`, `KeyObject`, `X509Certificate`, `checkPrime`, `checkPrimeSync`, `createPrivateKey`, `createPublicKey`, `createSecretKey`, `generatePrime`, `generatePrimeSync`, `getFips`, `getRandomValues`, `prng`, `pseudoRandomBytes`, `randomBytes` and 8 more

</details>

## .NET 11.0.1

New since 10.0.16: `System.Security.Cryptography.Aes.DecryptKeyWrap`, `System.Security.Cryptography.Aes.EncryptKeyWrap`, `System.Security.Cryptography.Aes.GetKeyWrapLength`, `System.Security.Cryptography.Aes.TryDecryptKeyWrap`, `System.Security.Cryptography.AesCcm.KeySizeInBytes`, `System.Security.Cryptography.AesGcm.KeySizeInBytes`, `System.Security.Cryptography.CngAlgorithm.CompositeMLDsa`, `System.Security.Cryptography.CngAlgorithm.CompositeMLKem`, `System.Security.Cryptography.CngAlgorithmGroup.CompositeMLDsa`, `System.Security.Cryptography.CngAlgorithmGroup.CompositeMLKem`, `System.Security.Cryptography.CompositeMLKem.Algorithm`, `System.Security.Cryptography.CompositeMLKem.Decapsulate`, `System.Security.Cryptography.CompositeMLKem.Dispose`, `System.Security.Cryptography.CompositeMLKem.Encapsulate`, `System.Security.Cryptography.CompositeMLKem.ExportDecapsulationKey` and 142 more. No longer there: nothing.

What TLS offers was not measured: on Linux it is up to the OpenSSL of the machine.

## .NET 10.0.16

New since 9.0.23: `System.Security.Cryptography.Aes.DecryptKeyWrapPadded`, `System.Security.Cryptography.Aes.EncryptKeyWrapPadded`, `System.Security.Cryptography.Aes.GetKeyWrapPaddedLength`, `System.Security.Cryptography.Aes.TryDecryptKeyWrapPadded`, `System.Security.Cryptography.CngAlgorithm.MLDsa`, `System.Security.Cryptography.CngAlgorithm.MLKem`, `System.Security.Cryptography.CngAlgorithm.SlhDsa`, `System.Security.Cryptography.CngAlgorithmGroup.MLDsa`, `System.Security.Cryptography.CngAlgorithmGroup.MLKem`, `System.Security.Cryptography.CngAlgorithmGroup.SlhDsa`, `System.Security.Cryptography.CngKeyBlobFormat.MLKemPrivateBlob`, `System.Security.Cryptography.CngKeyBlobFormat.MLKemPrivateSeedBlob`, `System.Security.Cryptography.CngKeyBlobFormat.MLKemPublicBlob`, `System.Security.Cryptography.CngKeyBlobFormat.PQDsaPrivateBlob`, `System.Security.Cryptography.CngKeyBlobFormat.PQDsaPrivateSeedBlob` and 214 more. No longer there: nothing.

What TLS offers was not measured: on Linux it is up to the OpenSSL of the machine.

## .NET 9.0.23

What TLS offers was not measured: on Linux it is up to the OpenSSL of the machine.

## OpenSSL 4.1.1

New since 4.0.4: `openssl kdf -keylen 32 IKEV2KDF`. No longer there: nothing.

| With this set | TLS offers | Our program says |
| --- | --- | --- |
| nothing | X25519MLKEM768, SecP256r1MLKEM768, SM2MLKEM768, X25519, P-256, X448, P-384, P-521, SM2, ffdhe2048, ffdhe3072 | nothing |

<details><summary>21 open</summary>

- doesn't say what TLS offers with nothing set
- silent about `openssl asn1parse`, `openssl ciphers`, `openssl crl`, `openssl crl2pkcs7`, `openssl dhparam`, `openssl dsa`, `openssl ec`, `openssl ecparam`, `openssl ocsp`, `openssl pkcs12`, `openssl pkcs7`, `openssl pkcs8`, `openssl pkey`, `openssl prime`, `openssl rand` and 5 more

</details>

## OpenSSL 4.0.4

New since 3.6.5: `openssl dgst -CSHAKE-128 file`, `openssl dgst -CSHAKE-256 file`, `openssl dgst -CSHAKE-KECCAK-128 file`, `openssl dgst -CSHAKE-KECCAK-256 file`, `openssl dgst -CSHAKE128 file`, `openssl dgst -CSHAKE256 file`, `openssl dgst -ML-DSA-MU file`, `openssl ech`, `openssl kdf -keylen 32 SNMPKDF`, `openssl kdf -keylen 32 SRTPKDF`, `openssl s_client -connect host:443 -groups curveSM2`, `openssl s_client -connect host:443 -groups curveSM2MLKEM768`. No longer there: `openssl engine`.

| With this set | TLS offers | Our program says |
| --- | --- | --- |
| nothing | X25519MLKEM768, SecP256r1MLKEM768, SM2MLKEM768, X25519, P-256, X448, P-384, P-521, SM2, ffdhe2048, ffdhe3072 | nothing |

<details><summary>21 open</summary>

- doesn't say what TLS offers with nothing set
- silent about `openssl asn1parse`, `openssl ciphers`, `openssl crl`, `openssl crl2pkcs7`, `openssl dhparam`, `openssl dsa`, `openssl ec`, `openssl ecparam`, `openssl ocsp`, `openssl pkcs12`, `openssl pkcs7`, `openssl pkcs8`, `openssl pkey`, `openssl prime`, `openssl rand` and 5 more

</details>

## OpenSSL 3.6.5

| With this set | TLS offers | Our program says |
| --- | --- | --- |
| nothing | X25519MLKEM768, X25519, P-256, X448, P-384, P-521, ffdhe2048, ffdhe3072 | nothing |

<details><summary>21 open</summary>

- doesn't say what TLS offers with nothing set
- silent about `openssl asn1parse`, `openssl ciphers`, `openssl crl`, `openssl crl2pkcs7`, `openssl dhparam`, `openssl dsa`, `openssl ec`, `openssl ecparam`, `openssl ocsp`, `openssl pkcs12`, `openssl pkcs7`, `openssl pkcs8`, `openssl pkey`, `openssl prime`, `openssl rand` and 5 more

</details>
