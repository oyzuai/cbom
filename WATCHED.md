# What is watched

`watch/watch.py` writes this file. For each of these releases it asked the library itself
for every name that it has, and looked at what its TLS really offers. Then it held that
against what `oyzu-cbom` says. A release only counts as **checked** when nothing is open.

- **Named**: the program says which algorithm it is.
- **Said**: the program says that it doesn't know what this does.
- **Open**: the program says nothing, says something wrong, or it couldn't be tried. Most of
  these are no mistakes: reading the date of a certificate has no algorithm. They stay
  open until someone writes that down in `watch/decided.toml`.

| Library | Release | Names | Named | Said | Open | Checked |
| --- | --- | --- | --- | --- | --- | --- |
| Go | 1.28rc1 | 381 | 85 | 0 | 260 | no |
| Go | 1.27.5 | 381 | 85 | 0 | 260 | no |
| Go | 1.26.12 | 361 | 82 | 0 | 244 | no |
| Java (Eclipse Temurin) | 27.0.1.1+4 | 853 | 420 | 349 | 85 | no |
| Java (Eclipse Temurin) | 25.0.5.1+2 | 852 | 420 | 348 | 85 | no |
| Java (Eclipse Temurin) | 21.0.13.1+2 | 849 | 420 | 348 | 82 | no |
| Java (Eclipse Temurin) | 17.0.21.1+2 | 816 | 407 | 334 | 76 | no |
| Node.js | 26.15.1 | 437 | 251 | 155 | 26 | no |
| Node.js | 25.9.0 | 372 | 208 | 134 | 25 | no |
| Node.js | 24.24.0 | 437 | 251 | 155 | 26 | no |
| Node.js | 23.11.1 | 364 | 209 | 126 | 24 | no |
| Node.js | 22.24.0 | 368 | 212 | 127 | 24 | no |
| .NET | 11.0.1 | 1764 | 512 | 0 | 1117 | no |
| .NET | 10.0.16 | 1607 | 490 | 0 | 993 | no |
| .NET | 9.0.23 | 1378 | 390 | 0 | 877 | no |
| OpenSSL | 4.1.1 | 409 | 208 | 177 | 21 | no |
| OpenSSL | 4.0.4 | 408 | 208 | 176 | 21 | no |
| OpenSSL | 3.6.5 | 397 | 206 | 167 | 21 | no |

They were all measured on Linux for x86-64, with nothing set but what is named here.

## Go 1.28rc1

New since 1.27.5: nothing. No longer there: nothing.

| With this set | TLS offers | Our program says |
| --- | --- | --- |
| nothing | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, P-384, P-521, X25519, P-256 | the same |
| fips140=on | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, P-384, P-521, P-256 | P-256, P-384, P-521, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, X25519MLKEM768 |
| fips140=only | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, P-384, P-521, P-256 | P-256, P-384, P-521, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, X25519MLKEM768 |
| tlsdemote256ecc=0 | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, P-256, P-384, P-521 | the same |
| tlskex=no256ecc | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, P-384, P-521 | P-256, P-384, P-521, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, X25519MLKEM768 |
| tlskex=pq | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 | P-256, P-384, P-521, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, X25519MLKEM768 |
| tlsmlkem=0 | P-384, P-521, X25519, P-256 | the same |
| tlssecpmlkem=0 | X25519MLKEM768, P-384, P-521, X25519, P-256 | the same |
| go 1.24 in go.mod | X25519MLKEM768, P-384, P-521, X25519, P-256 | the same |
| go 1.25 in go.mod | X25519MLKEM768, P-384, P-521, X25519, P-256 | the same |
| go 1.26 in go.mod | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, P-384, P-521, X25519, P-256 | the same |
| go 1.27 in go.mod | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, P-384, P-521, X25519, P-256 | the same |

Settings that were tried: `cryptocustomrand`, `dataindependenttiming`, `fips140`, `fips140ems`, `rsa1024min`, `tlsauth`, `tlsdemote256ecc`, `tlsechgrease`, `tlskex`, `tlsmaxrsasize`, `tlsmlkem`, `tlssecpmlkem`, `tlssha1`, `tlssigalgscert`, `tlsupki` and 6 more.

<details><summary>260 open</summary>

- wrong about what TLS offers with fips140=on set: X25519
- wrong about what TLS offers with fips140=only set: X25519
- wrong about what TLS offers with tlskex=no256ecc set: P-256, X25519
- wrong about what TLS offers with tlskex=pq set: P-256, P-384, P-521, X25519
- silent about `crypto.`: `Hash.Available`, `Hash.HashFunc`, `Hash.New`, `RegisterHash`, `SignMessage`
- silent about `crypto/cipher.`: `StreamReader.Read`, `StreamWriter.Close`, `StreamWriter.Write`
- silent about `crypto/dsa.`: `GenerateParameters`
- silent about `crypto/ecdh.`: `(*PrivateKey).Bytes`, `(*PrivateKey).Curve`, `(*PrivateKey).Equal`, `(*PrivateKey).Public`, `(*PrivateKey).PublicKey`, `(*PublicKey).Bytes`, `(*PublicKey).Curve`, `(*PublicKey).Equal`
- silent about `crypto/ecdsa.`: `(*PrivateKey).Bytes`, `(*PrivateKey).ECDH`, `(*PrivateKey).Equal`, `(*PrivateKey).Public`, `(*PrivateKey).Sign`, `(*PublicKey).Bytes`, `(*PublicKey).ECDH`, `(*PublicKey).Equal`, `ParseRawPrivateKey`, `ParseUncompressedPublicKey`
- silent about `crypto/ed25519.`: `(*Options).HashFunc`, `NewKeyFromSeed`, `PrivateKey.Equal`, `PrivateKey.Public`, `PrivateKey.Seed`, `PublicKey.Equal`
- silent about `crypto/elliptic.`: `(*CurveParams).Add`, `(*CurveParams).Double`, `(*CurveParams).IsOnCurve`, `(*CurveParams).Params`, `(*CurveParams).ScalarBaseMult`, `(*CurveParams).ScalarMult`, `GenerateKey`, `Marshal`, `MarshalCompressed`, `P224`, `P256`, `P384`, `P521`, `Unmarshal`, `UnmarshalCompressed`
- silent about `crypto/fips140.`: `Enabled`, `Enforced`, `Version`, `WithoutEnforcement`
- silent about `crypto/hkdf.`: `Extract`
- silent about `crypto/hmac.`: `Equal`
- silent about `crypto/hpke.`: `(*Recipient).Export`, `(*Recipient).Open`, `(*Sender).Export`, `(*Sender).Seal`, `AES128GCM`, `AES256GCM`, `ChaCha20Poly1305`, `DHKEM`, `ExportOnly`, `HKDFSHA256`, `HKDFSHA384`, `HKDFSHA512`, `MLKEM1024`, `MLKEM1024P384`, `MLKEM768` and 15 more
- silent about `crypto/mldsa.`: `(*Options).HashFunc`, `(*PrivateKey).Bytes`, `(*PrivateKey).Equal`, `(*PrivateKey).Public`, `(*PrivateKey).PublicKey`, `(*PrivateKey).SignDeterministic`, `(*PublicKey).Bytes`, `(*PublicKey).Equal`, `(*PublicKey).Parameters`, `MLDSA44`, `MLDSA65`, `MLDSA87`, `NewPrivateKey`, `NewPublicKey`, `Parameters.PublicKeySize` and 1 more
- silent about `crypto/mlkem.`: `(*DecapsulationKey1024).Bytes`, `(*DecapsulationKey1024).EncapsulationKey`, `(*DecapsulationKey1024).Encapsulator`, `(*DecapsulationKey768).Bytes`, `(*DecapsulationKey768).EncapsulationKey`, `(*DecapsulationKey768).Encapsulator`, `(*EncapsulationKey1024).Bytes`, `(*EncapsulationKey768).Bytes`, `NewDecapsulationKey1024`, `NewDecapsulationKey768`, `NewEncapsulationKey1024`, `NewEncapsulationKey768`
- silent about `crypto/mlkem/mlkemtest.`: `Encapsulate1024`, `Encapsulate768`
- silent about `crypto/rand.`: `Int`, `Prime`, `Read`, `Text`
- silent about `crypto/rc4.`: `(*Cipher).Reset`, `(*Cipher).XORKeyStream`
- silent about `crypto/rsa.`: `(*PSSOptions).HashFunc`, `(*PrivateKey).Decrypt`, `(*PrivateKey).Equal`, `(*PrivateKey).Precompute`, `(*PrivateKey).Public`, `(*PrivateKey).Sign`, `(*PrivateKey).Validate`, `(*PublicKey).Equal`, `EncryptOAEPWithOptions`, `GenerateMultiPrimeKey`
- silent about `crypto/sha3.`: `(*SHA3).AppendBinary`, `(*SHA3).Clone`, `(*SHA3).MarshalBinary`, `(*SHA3).Reset`, `(*SHA3).Sum`, `(*SHA3).UnmarshalBinary`, `(*SHA3).Write`, `(*SHAKE).AppendBinary`, `(*SHAKE).MarshalBinary`, `(*SHAKE).Read`, `(*SHAKE).Reset`, `(*SHAKE).UnmarshalBinary`, `(*SHAKE).Write`, `NewCSHAKE128`, `NewCSHAKE256` and 5 more
- silent about `crypto/sha512.`: `Sum512_224`, `Sum512_256`
- silent about `crypto/tls.`: `(*CertificateRequestInfo).Context`, `(*CertificateRequestInfo).SupportsCertificate`, `(*ClientHelloInfo).Context`, `(*ClientHelloInfo).SupportsCertificate`, `(*ClientSessionState).ResumptionState`, `(*Config).BuildNameToCertificate`, `(*Config).Clone`, `(*Config).DecryptTicket`, `(*Config).EncryptTicket`, `(*Config).SetSessionTicketKeys`, `(*Conn).Close`, `(*Conn).CloseWrite`, `(*Conn).ConnectionState`, `(*Conn).Handshake`, `(*Conn).HandshakeContext` and 32 more
- silent about `crypto/x509.`: `(*CertPool).AddCert`, `(*CertPool).AddCertWithConstraint`, `(*CertPool).AppendCertsFromPEM`, `(*CertPool).Clone`, `(*CertPool).Equal`, `(*CertPool).Subjects`, `(*Certificate).CheckCRLSignature`, `(*Certificate).CheckSignature`, `(*Certificate).CheckSignatureFrom`, `(*Certificate).CreateCRL`, `(*Certificate).Equal`, `(*Certificate).Verify`, `(*Certificate).VerifyHostname`, `(*CertificateRequest).CheckSignature`, `(*OID).UnmarshalBinary` and 37 more
- silent about `crypto/x509/pkix.`: `(*CertificateList).HasExpired`, `(*Name).FillFromRDNSequence`, `Name.ToRDNSequence`
- couldn't try `crypto/boring`, because: no buildable Go source files in src/crypto/boring
- couldn't try `crypto/tls/fipsonly`, because: no buildable Go source files in src/crypto/tls/fipsonly

</details>

## Go 1.27.5

New since 1.26.12: `crypto/mldsa.(*Options).HashFunc`, `crypto/mldsa.(*PrivateKey).Bytes`, `crypto/mldsa.(*PrivateKey).Equal`, `crypto/mldsa.(*PrivateKey).Public`, `crypto/mldsa.(*PrivateKey).PublicKey`, `crypto/mldsa.(*PrivateKey).Sign`, `crypto/mldsa.(*PrivateKey).SignDeterministic`, `crypto/mldsa.(*PublicKey).Bytes`, `crypto/mldsa.(*PublicKey).Equal`, `crypto/mldsa.(*PublicKey).Parameters`, `crypto/mldsa.GenerateKey`, `crypto/mldsa.MLDSA44`, `crypto/mldsa.MLDSA65`, `crypto/mldsa.MLDSA87`, `crypto/mldsa.NewPrivateKey` and 5 more. No longer there: nothing.

| With this set | TLS offers | Our program says |
| --- | --- | --- |
| nothing | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, P-384, P-521, X25519, P-256 | the same |
| fips140=on | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, P-384, P-521, P-256 | P-256, P-384, P-521, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, X25519MLKEM768 |
| fips140=only | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, P-384, P-521, P-256 | P-256, P-384, P-521, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, X25519MLKEM768 |
| tlsdemote256ecc=0 | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, P-256, P-384, P-521 | the same |
| tlskex=no256ecc | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, P-384, P-521 | P-256, P-384, P-521, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, X25519MLKEM768 |
| tlskex=pq | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 | P-256, P-384, P-521, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, X25519MLKEM768 |
| tlsmlkem=0 | P-384, P-521, X25519, P-256 | the same |
| tlssecpmlkem=0 | X25519MLKEM768, P-384, P-521, X25519, P-256 | the same |
| go 1.23 in go.mod | P-384, P-521, X25519, P-256 | the same |
| go 1.24 in go.mod | X25519MLKEM768, P-384, P-521, X25519, P-256 | the same |
| go 1.25 in go.mod | X25519MLKEM768, P-384, P-521, X25519, P-256 | the same |
| go 1.26 in go.mod | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, P-384, P-521, X25519, P-256 | the same |

Settings that were tried: `cryptocustomrand`, `dataindependenttiming`, `fips140`, `fips140ems`, `rsa1024min`, `tlsauth`, `tlsdemote256ecc`, `tlskex`, `tlsmaxrsasize`, `tlsmlkem`, `tlssecpmlkem`, `tlssha1`, `x509negativeserial`, `x509rsacrt`, `x509sha256skid` and 3 more.

<details><summary>260 open</summary>

- wrong about what TLS offers with fips140=on set: X25519
- wrong about what TLS offers with fips140=only set: X25519
- wrong about what TLS offers with tlskex=no256ecc set: P-256, X25519
- wrong about what TLS offers with tlskex=pq set: P-256, P-384, P-521, X25519
- silent about `crypto.`: `Hash.Available`, `Hash.HashFunc`, `Hash.New`, `RegisterHash`, `SignMessage`
- silent about `crypto/cipher.`: `StreamReader.Read`, `StreamWriter.Close`, `StreamWriter.Write`
- silent about `crypto/dsa.`: `GenerateParameters`
- silent about `crypto/ecdh.`: `(*PrivateKey).Bytes`, `(*PrivateKey).Curve`, `(*PrivateKey).Equal`, `(*PrivateKey).Public`, `(*PrivateKey).PublicKey`, `(*PublicKey).Bytes`, `(*PublicKey).Curve`, `(*PublicKey).Equal`
- silent about `crypto/ecdsa.`: `(*PrivateKey).Bytes`, `(*PrivateKey).ECDH`, `(*PrivateKey).Equal`, `(*PrivateKey).Public`, `(*PrivateKey).Sign`, `(*PublicKey).Bytes`, `(*PublicKey).ECDH`, `(*PublicKey).Equal`, `ParseRawPrivateKey`, `ParseUncompressedPublicKey`
- silent about `crypto/ed25519.`: `(*Options).HashFunc`, `NewKeyFromSeed`, `PrivateKey.Equal`, `PrivateKey.Public`, `PrivateKey.Seed`, `PublicKey.Equal`
- silent about `crypto/elliptic.`: `(*CurveParams).Add`, `(*CurveParams).Double`, `(*CurveParams).IsOnCurve`, `(*CurveParams).Params`, `(*CurveParams).ScalarBaseMult`, `(*CurveParams).ScalarMult`, `GenerateKey`, `Marshal`, `MarshalCompressed`, `P224`, `P256`, `P384`, `P521`, `Unmarshal`, `UnmarshalCompressed`
- silent about `crypto/fips140.`: `Enabled`, `Enforced`, `Version`, `WithoutEnforcement`
- silent about `crypto/hkdf.`: `Extract`
- silent about `crypto/hmac.`: `Equal`
- silent about `crypto/hpke.`: `(*Recipient).Export`, `(*Recipient).Open`, `(*Sender).Export`, `(*Sender).Seal`, `AES128GCM`, `AES256GCM`, `ChaCha20Poly1305`, `DHKEM`, `ExportOnly`, `HKDFSHA256`, `HKDFSHA384`, `HKDFSHA512`, `MLKEM1024`, `MLKEM1024P384`, `MLKEM768` and 15 more
- silent about `crypto/mldsa.`: `(*Options).HashFunc`, `(*PrivateKey).Bytes`, `(*PrivateKey).Equal`, `(*PrivateKey).Public`, `(*PrivateKey).PublicKey`, `(*PrivateKey).SignDeterministic`, `(*PublicKey).Bytes`, `(*PublicKey).Equal`, `(*PublicKey).Parameters`, `MLDSA44`, `MLDSA65`, `MLDSA87`, `NewPrivateKey`, `NewPublicKey`, `Parameters.PublicKeySize` and 1 more
- silent about `crypto/mlkem.`: `(*DecapsulationKey1024).Bytes`, `(*DecapsulationKey1024).EncapsulationKey`, `(*DecapsulationKey1024).Encapsulator`, `(*DecapsulationKey768).Bytes`, `(*DecapsulationKey768).EncapsulationKey`, `(*DecapsulationKey768).Encapsulator`, `(*EncapsulationKey1024).Bytes`, `(*EncapsulationKey768).Bytes`, `NewDecapsulationKey1024`, `NewDecapsulationKey768`, `NewEncapsulationKey1024`, `NewEncapsulationKey768`
- silent about `crypto/mlkem/mlkemtest.`: `Encapsulate1024`, `Encapsulate768`
- silent about `crypto/rand.`: `Int`, `Prime`, `Read`, `Text`
- silent about `crypto/rc4.`: `(*Cipher).Reset`, `(*Cipher).XORKeyStream`
- silent about `crypto/rsa.`: `(*PSSOptions).HashFunc`, `(*PrivateKey).Decrypt`, `(*PrivateKey).Equal`, `(*PrivateKey).Precompute`, `(*PrivateKey).Public`, `(*PrivateKey).Sign`, `(*PrivateKey).Validate`, `(*PublicKey).Equal`, `EncryptOAEPWithOptions`, `GenerateMultiPrimeKey`
- silent about `crypto/sha3.`: `(*SHA3).AppendBinary`, `(*SHA3).Clone`, `(*SHA3).MarshalBinary`, `(*SHA3).Reset`, `(*SHA3).Sum`, `(*SHA3).UnmarshalBinary`, `(*SHA3).Write`, `(*SHAKE).AppendBinary`, `(*SHAKE).MarshalBinary`, `(*SHAKE).Read`, `(*SHAKE).Reset`, `(*SHAKE).UnmarshalBinary`, `(*SHAKE).Write`, `NewCSHAKE128`, `NewCSHAKE256` and 5 more
- silent about `crypto/sha512.`: `Sum512_224`, `Sum512_256`
- silent about `crypto/tls.`: `(*CertificateRequestInfo).Context`, `(*CertificateRequestInfo).SupportsCertificate`, `(*ClientHelloInfo).Context`, `(*ClientHelloInfo).SupportsCertificate`, `(*ClientSessionState).ResumptionState`, `(*Config).BuildNameToCertificate`, `(*Config).Clone`, `(*Config).DecryptTicket`, `(*Config).EncryptTicket`, `(*Config).SetSessionTicketKeys`, `(*Conn).Close`, `(*Conn).CloseWrite`, `(*Conn).ConnectionState`, `(*Conn).Handshake`, `(*Conn).HandshakeContext` and 32 more
- silent about `crypto/x509.`: `(*CertPool).AddCert`, `(*CertPool).AddCertWithConstraint`, `(*CertPool).AppendCertsFromPEM`, `(*CertPool).Clone`, `(*CertPool).Equal`, `(*CertPool).Subjects`, `(*Certificate).CheckCRLSignature`, `(*Certificate).CheckSignature`, `(*Certificate).CheckSignatureFrom`, `(*Certificate).CreateCRL`, `(*Certificate).Equal`, `(*Certificate).Verify`, `(*Certificate).VerifyHostname`, `(*CertificateRequest).CheckSignature`, `(*OID).UnmarshalBinary` and 37 more
- silent about `crypto/x509/pkix.`: `(*CertificateList).HasExpired`, `(*Name).FillFromRDNSequence`, `Name.ToRDNSequence`
- couldn't try `crypto/boring`, because: no buildable Go source files in src/crypto/boring
- couldn't try `crypto/tls/fipsonly`, because: no buildable Go source files in src/crypto/tls/fipsonly

</details>

## Go 1.26.12

| With this set | TLS offers | Our program says |
| --- | --- | --- |
| nothing | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, P-384, P-521, X25519, P-256 | the same |
| fips140=on | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, P-384, P-521, P-256 | P-256, P-384, P-521, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, X25519MLKEM768 |
| fips140=only | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, P-384, P-521, P-256 | P-256, P-384, P-521, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, X25519MLKEM768 |
| tlsdemote256ecc=0 | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, P-256, P-384, P-521 | the same |
| tlskex=no256ecc | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, P-384, P-521 | P-256, P-384, P-521, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, X25519MLKEM768 |
| tlskex=pq | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 | P-256, P-384, P-521, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, X25519MLKEM768 |
| tlsmlkem=0 | P-384, P-521, X25519, P-256 | the same |
| tlssecpmlkem=0 | X25519MLKEM768, P-384, P-521, X25519, P-256 | the same |
| go 1.22 in go.mod | P-384, P-521, X25519, P-256 | the same |
| go 1.23 in go.mod | P-384, P-521, X25519, P-256 | the same |
| go 1.24 in go.mod | X25519MLKEM768, P-384, P-521, X25519, P-256 | the same |
| go 1.25 in go.mod | X25519MLKEM768, P-384, P-521, X25519, P-256 | the same |

Settings that were tried: `cryptocustomrand`, `dataindependenttiming`, `fips140`, `fips140ems`, `rsa1024min`, `tls10server`, `tls3des`, `tlsauth`, `tlsdemote256ecc`, `tlskex`, `tlsmaxrsasize`, `tlsmlkem`, `tlsrsakex`, `tlssecpmlkem`, `tlssha1` and 7 more.

<details><summary>244 open</summary>

- wrong about what TLS offers with fips140=on set: X25519
- wrong about what TLS offers with fips140=only set: X25519
- wrong about what TLS offers with tlskex=no256ecc set: P-256, X25519
- wrong about what TLS offers with tlskex=pq set: P-256, P-384, P-521, X25519
- silent about `crypto.`: `Hash.Available`, `Hash.HashFunc`, `Hash.New`, `RegisterHash`, `SignMessage`
- silent about `crypto/cipher.`: `StreamReader.Read`, `StreamWriter.Close`, `StreamWriter.Write`
- silent about `crypto/dsa.`: `GenerateParameters`
- silent about `crypto/ecdh.`: `(*PrivateKey).Bytes`, `(*PrivateKey).Curve`, `(*PrivateKey).Equal`, `(*PrivateKey).Public`, `(*PrivateKey).PublicKey`, `(*PublicKey).Bytes`, `(*PublicKey).Curve`, `(*PublicKey).Equal`
- silent about `crypto/ecdsa.`: `(*PrivateKey).Bytes`, `(*PrivateKey).ECDH`, `(*PrivateKey).Equal`, `(*PrivateKey).Public`, `(*PrivateKey).Sign`, `(*PublicKey).Bytes`, `(*PublicKey).ECDH`, `(*PublicKey).Equal`, `ParseRawPrivateKey`, `ParseUncompressedPublicKey`
- silent about `crypto/ed25519.`: `(*Options).HashFunc`, `NewKeyFromSeed`, `PrivateKey.Equal`, `PrivateKey.Public`, `PrivateKey.Seed`, `PublicKey.Equal`
- silent about `crypto/elliptic.`: `(*CurveParams).Add`, `(*CurveParams).Double`, `(*CurveParams).IsOnCurve`, `(*CurveParams).Params`, `(*CurveParams).ScalarBaseMult`, `(*CurveParams).ScalarMult`, `GenerateKey`, `Marshal`, `MarshalCompressed`, `P224`, `P256`, `P384`, `P521`, `Unmarshal`, `UnmarshalCompressed`
- silent about `crypto/fips140.`: `Enabled`, `Enforced`, `Version`, `WithoutEnforcement`
- silent about `crypto/hkdf.`: `Extract`
- silent about `crypto/hmac.`: `Equal`
- silent about `crypto/hpke.`: `(*Recipient).Export`, `(*Recipient).Open`, `(*Sender).Export`, `(*Sender).Seal`, `AES128GCM`, `AES256GCM`, `ChaCha20Poly1305`, `DHKEM`, `ExportOnly`, `HKDFSHA256`, `HKDFSHA384`, `HKDFSHA512`, `MLKEM1024`, `MLKEM1024P384`, `MLKEM768` and 15 more
- silent about `crypto/mlkem.`: `(*DecapsulationKey1024).Bytes`, `(*DecapsulationKey1024).EncapsulationKey`, `(*DecapsulationKey1024).Encapsulator`, `(*DecapsulationKey768).Bytes`, `(*DecapsulationKey768).EncapsulationKey`, `(*DecapsulationKey768).Encapsulator`, `(*EncapsulationKey1024).Bytes`, `(*EncapsulationKey768).Bytes`, `NewDecapsulationKey1024`, `NewDecapsulationKey768`, `NewEncapsulationKey1024`, `NewEncapsulationKey768`
- silent about `crypto/mlkem/mlkemtest.`: `Encapsulate1024`, `Encapsulate768`
- silent about `crypto/rand.`: `Int`, `Prime`, `Read`, `Text`
- silent about `crypto/rc4.`: `(*Cipher).Reset`, `(*Cipher).XORKeyStream`
- silent about `crypto/rsa.`: `(*PSSOptions).HashFunc`, `(*PrivateKey).Decrypt`, `(*PrivateKey).Equal`, `(*PrivateKey).Precompute`, `(*PrivateKey).Public`, `(*PrivateKey).Sign`, `(*PrivateKey).Validate`, `(*PublicKey).Equal`, `EncryptOAEPWithOptions`, `GenerateMultiPrimeKey`
- silent about `crypto/sha3.`: `(*SHA3).AppendBinary`, `(*SHA3).Clone`, `(*SHA3).MarshalBinary`, `(*SHA3).Reset`, `(*SHA3).Sum`, `(*SHA3).UnmarshalBinary`, `(*SHA3).Write`, `(*SHAKE).AppendBinary`, `(*SHAKE).MarshalBinary`, `(*SHAKE).Read`, `(*SHAKE).Reset`, `(*SHAKE).UnmarshalBinary`, `(*SHAKE).Write`, `NewCSHAKE128`, `NewCSHAKE256` and 5 more
- silent about `crypto/sha512.`: `Sum512_224`, `Sum512_256`
- silent about `crypto/tls.`: `(*CertificateRequestInfo).Context`, `(*CertificateRequestInfo).SupportsCertificate`, `(*ClientHelloInfo).Context`, `(*ClientHelloInfo).SupportsCertificate`, `(*ClientSessionState).ResumptionState`, `(*Config).BuildNameToCertificate`, `(*Config).Clone`, `(*Config).DecryptTicket`, `(*Config).EncryptTicket`, `(*Config).SetSessionTicketKeys`, `(*Conn).Close`, `(*Conn).CloseWrite`, `(*Conn).ConnectionState`, `(*Conn).Handshake`, `(*Conn).HandshakeContext` and 32 more
- silent about `crypto/x509.`: `(*CertPool).AddCert`, `(*CertPool).AddCertWithConstraint`, `(*CertPool).AppendCertsFromPEM`, `(*CertPool).Clone`, `(*CertPool).Equal`, `(*CertPool).Subjects`, `(*Certificate).CheckCRLSignature`, `(*Certificate).CheckSignature`, `(*Certificate).CheckSignatureFrom`, `(*Certificate).CreateCRL`, `(*Certificate).Equal`, `(*Certificate).Verify`, `(*Certificate).VerifyHostname`, `(*CertificateRequest).CheckSignature`, `(*OID).UnmarshalBinary` and 37 more
- silent about `crypto/x509/pkix.`: `(*CertificateList).HasExpired`, `(*Name).FillFromRDNSequence`, `Name.ToRDNSequence`
- couldn't try `crypto/boring`, because: no buildable Go source files in src/crypto/boring
- couldn't try `crypto/tls/fipsonly`, because: no buildable Go source files in src/crypto/tls/fipsonly

</details>

## Java (Eclipse Temurin) 27.0.1.1+4

New since 25.0.5.1+2: `Cipher: HPKE`. No longer there: nothing.

| With this set | TLS offers | Our program says |
| --- | --- | --- |
| nothing | X25519MLKEM768, X25519, P-256, P-384, P-521, X448, ffdhe2048, ffdhe3072, ffdhe4096 | nothing |

<details><summary>85 open</summary>

- doesn't say what TLS offers with nothing set
- silent about `AlgorithmParameterGenerator: `: `1.2.840.10040.4.1`, `1.2.840.113549.1.3.1`, `1.3.14.3.2.12`, `DH`, `DSA`, `DiffieHellman`, `OID.1.2.840.10040.4.1`, `OID.1.2.840.113549.1.3.1`
- silent about `AlgorithmParameters: `: `1.2.840.10040.4.1`, `1.2.840.10045.2.1`, `1.2.840.113549.1.1.10`, `1.2.840.113549.1.1.7`, `1.2.840.113549.1.12.1.1`, `1.2.840.113549.1.12.1.2`, `1.2.840.113549.1.12.1.3`, `1.2.840.113549.1.12.1.5`, `1.2.840.113549.1.12.1.6`, `1.2.840.113549.1.3.1`, `1.2.840.113549.1.5.13`, `1.2.840.113549.1.5.3`, `1.2.840.113549.1.9.16.3.18`, `1.3.14.3.2.12`, `2.16.840.1.101.3.4.1` and 53 more
- silent about `KDF: `: `HKDF-SHA256`, `HKDF-SHA384`, `HKDF-SHA512`
- silent about `SecureRandom: `: `DRBG`, `NativePRNG`, `NativePRNGBlocking`, `NativePRNGNonBlocking`, `SHA1PRNG`

</details>

## Java (Eclipse Temurin) 25.0.5.1+2

New since 21.0.13.1+2: `KDF: HKDF-SHA256`, `KDF: HKDF-SHA384`, `KDF: HKDF-SHA512`. No longer there: nothing.

| With this set | TLS offers | Our program says |
| --- | --- | --- |
| nothing | X25519MLKEM768, X25519, P-256, P-384, P-521, X448, ffdhe2048, ffdhe3072, ffdhe4096, ffdhe6144, ffdhe8192 | nothing |

<details><summary>85 open</summary>

- doesn't say what TLS offers with nothing set
- silent about `AlgorithmParameterGenerator: `: `1.2.840.10040.4.1`, `1.2.840.113549.1.3.1`, `1.3.14.3.2.12`, `DH`, `DSA`, `DiffieHellman`, `OID.1.2.840.10040.4.1`, `OID.1.2.840.113549.1.3.1`
- silent about `AlgorithmParameters: `: `1.2.840.10040.4.1`, `1.2.840.10045.2.1`, `1.2.840.113549.1.1.10`, `1.2.840.113549.1.1.7`, `1.2.840.113549.1.12.1.1`, `1.2.840.113549.1.12.1.2`, `1.2.840.113549.1.12.1.3`, `1.2.840.113549.1.12.1.5`, `1.2.840.113549.1.12.1.6`, `1.2.840.113549.1.3.1`, `1.2.840.113549.1.5.13`, `1.2.840.113549.1.5.3`, `1.2.840.113549.1.9.16.3.18`, `1.3.14.3.2.12`, `2.16.840.1.101.3.4.1` and 53 more
- silent about `KDF: `: `HKDF-SHA256`, `HKDF-SHA384`, `HKDF-SHA512`
- silent about `SecureRandom: `: `DRBG`, `NativePRNG`, `NativePRNGBlocking`, `NativePRNGNonBlocking`, `SHA1PRNG`

</details>

## Java (Eclipse Temurin) 21.0.13.1+2

New since 17.0.21.1+2: `AlgorithmParameters: 1.2.840.113549.1.1.7`, `AlgorithmParameters: OID.1.2.840.113549.1.1.7`, `AlgorithmParameters: PBEWithHmacSHA512/224AndAES_128`, `AlgorithmParameters: PBEWithHmacSHA512/224AndAES_256`, `AlgorithmParameters: PBEWithHmacSHA512/256AndAES_128`, `AlgorithmParameters: PBEWithHmacSHA512/256AndAES_256`, `Cipher: PBEWithHmacSHA512/224AndAES_128`, `Cipher: PBEWithHmacSHA512/224AndAES_256`, `Cipher: PBEWithHmacSHA512/256AndAES_128`, `Cipher: PBEWithHmacSHA512/256AndAES_256`, `KEM: DHKEM`, `KeyFactory: 1.2.840.10045.2.1`, `KeyFactory: 1.2.840.113549.1.9.16.3.17`, `KeyFactory: HSS/LMS`, `KeyFactory: OID.1.2.840.10045.2.1` and 18 more. No longer there: nothing.

| With this set | TLS offers | Our program says |
| --- | --- | --- |
| nothing | X25519, P-256, P-384, P-521, X448, ffdhe2048, ffdhe3072, ffdhe4096, ffdhe6144, ffdhe8192 | nothing |

<details><summary>82 open</summary>

- doesn't say what TLS offers with nothing set
- silent about `AlgorithmParameterGenerator: `: `1.2.840.10040.4.1`, `1.2.840.113549.1.3.1`, `1.3.14.3.2.12`, `DH`, `DSA`, `DiffieHellman`, `OID.1.2.840.10040.4.1`, `OID.1.2.840.113549.1.3.1`
- silent about `AlgorithmParameters: `: `1.2.840.10040.4.1`, `1.2.840.10045.2.1`, `1.2.840.113549.1.1.10`, `1.2.840.113549.1.1.7`, `1.2.840.113549.1.12.1.1`, `1.2.840.113549.1.12.1.2`, `1.2.840.113549.1.12.1.3`, `1.2.840.113549.1.12.1.5`, `1.2.840.113549.1.12.1.6`, `1.2.840.113549.1.3.1`, `1.2.840.113549.1.5.13`, `1.2.840.113549.1.5.3`, `1.2.840.113549.1.9.16.3.18`, `1.3.14.3.2.12`, `2.16.840.1.101.3.4.1` and 53 more
- silent about `SecureRandom: `: `DRBG`, `NativePRNG`, `NativePRNGBlocking`, `NativePRNGNonBlocking`, `SHA1PRNG`

</details>

## Java (Eclipse Temurin) 17.0.21.1+2

| With this set | TLS offers | Our program says |
| --- | --- | --- |
| nothing | X25519, P-256, P-384, P-521, X448, ffdhe2048, ffdhe3072, ffdhe4096, ffdhe6144, ffdhe8192 | nothing |

<details><summary>76 open</summary>

- doesn't say what TLS offers with nothing set
- silent about `AlgorithmParameterGenerator: `: `1.2.840.10040.4.1`, `1.2.840.113549.1.3.1`, `1.3.14.3.2.12`, `DH`, `DSA`, `DiffieHellman`, `OID.1.2.840.10040.4.1`, `OID.1.2.840.113549.1.3.1`
- silent about `AlgorithmParameters: `: `1.2.840.10040.4.1`, `1.2.840.10045.2.1`, `1.2.840.113549.1.1.10`, `1.2.840.113549.1.12.1.1`, `1.2.840.113549.1.12.1.2`, `1.2.840.113549.1.12.1.3`, `1.2.840.113549.1.12.1.5`, `1.2.840.113549.1.12.1.6`, `1.2.840.113549.1.3.1`, `1.2.840.113549.1.5.13`, `1.2.840.113549.1.5.3`, `1.2.840.113549.1.9.16.3.18`, `1.3.14.3.2.12`, `2.16.840.1.101.3.4.1`, `AES` and 47 more
- silent about `SecureRandom: `: `DRBG`, `NativePRNG`, `NativePRNGBlocking`, `NativePRNGNonBlocking`, `SHA1PRNG`

</details>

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

<details><summary>1117 open</summary>

- silent about `System.Net.Security.SslStream.`: `BeginRead`, `BeginWrite`, `CanRead`, `CanSeek`, `CanTimeout`, `CanWrite`, `DisposeAsync`, `EndRead`, `EndWrite`, `Flush`, `FlushAsync`, `IsAuthenticated`, `IsEncrypted`, `IsMutuallyAuthenticated`, `IsServer` and 13 more
- silent about `System.Security.Cryptography.AesCng.`: `CreateDecryptor`, `CreateEncryptor`, `GenerateIV`, `GenerateKey`
- silent about `System.Security.Cryptography.AesCryptoServiceProvider.`: `BlockSize`, `CreateDecryptor`, `CreateEncryptor`, `FeedbackSize`, `GenerateIV`, `GenerateKey`, `IV`, `Key`, `KeySize`, `Mode`, `Padding`
- silent about `System.Security.Cryptography.AesManaged.`: `BlockSize`, `CreateDecryptor`, `CreateEncryptor`, `FeedbackSize`, `GenerateIV`, `GenerateKey`, `IV`, `Key`, `KeySize`, `Mode`, `Padding`
- silent about `System.Security.Cryptography.AsnEncodedData.`: `CopyFrom`, `Format`, `Oid`, `RawData`, `new`
- silent about `System.Security.Cryptography.AsnEncodedDataCollection.`: `Add`, `Count`, `IsSynchronized`, `Item`, `Remove`, `SyncRoot`, `new`
- silent about `System.Security.Cryptography.AsymmetricAlgorithm.`: `Clear`, `ExportEncryptedPkcs8PrivateKey`, `ExportEncryptedPkcs8PrivateKeyPem`, `ExportPkcs8PrivateKey`, `ExportPkcs8PrivateKeyPem`, `ExportSubjectPublicKeyInfo`, `ExportSubjectPublicKeyInfoPem`, `FromXmlString`, `ImportEncryptedPkcs8PrivateKey`, `ImportFromEncryptedPem`, `ImportFromPem`, `ImportPkcs8PrivateKey`, `ImportSubjectPublicKeyInfo`, `KeyExchangeAlgorithm`, `KeySize` and 8 more
- silent about `System.Security.Cryptography.AsymmetricKeyExchangeDeformatter.`: `DecryptKeyExchange`, `Parameters`, `SetKey`
- silent about `System.Security.Cryptography.AsymmetricKeyExchangeFormatter.`: `CreateKeyExchange`, `Parameters`, `SetKey`
- silent about `System.Security.Cryptography.AsymmetricSignatureDeformatter.`: `SetHashAlgorithm`, `SetKey`, `VerifySignature`
- silent about `System.Security.Cryptography.AsymmetricSignatureFormatter.`: `CreateSignature`, `SetHashAlgorithm`, `SetKey`
- silent about `System.Security.Cryptography.AuthenticationTagMismatchException.`: `new`
- silent about `System.Security.Cryptography.CngAlgorithm.`: `Algorithm`, `CompositeMLDsa`, `CompositeMLKem`, `SlhDsa`, `new`
- silent about `System.Security.Cryptography.CngAlgorithmGroup.`: `AlgorithmGroup`, `CompositeMLDsa`, `CompositeMLKem`, `DiffieHellman`, `Dsa`, `ECDiffieHellman`, `ECDsa`, `MLDsa`, `MLKem`, `Rsa`, `SlhDsa`, `new`
- silent about `System.Security.Cryptography.CngKey.`: `Algorithm`, `AlgorithmGroup`, `Create`, `Delete`, `Exists`, `Export`, `ExportPolicy`, `GetProperty`, `Handle`, `HasProperty`, `Import`, `IsEphemeral`, `IsMachineKey`, `KeyName`, `KeySize` and 8 more
- silent about `System.Security.Cryptography.CngKeyBlobFormat.`: `EccFullPrivateBlob`, `EccFullPublicBlob`, `EccPrivateBlob`, `EccPublicBlob`, `Format`, `GenericPrivateBlob`, `GenericPublicBlob`, `MLKemPrivateBlob`, `MLKemPrivateSeedBlob`, `MLKemPublicBlob`, `OpaqueTransportBlob`, `PQDsaPrivateBlob`, `PQDsaPrivateSeedBlob`, `PQDsaPublicBlob`, `Pkcs8PrivateBlob` and 1 more
- silent about `System.Security.Cryptography.CngKeyCreationParameters.`: `ExportPolicy`, `KeyCreationOptions`, `KeyUsage`, `Parameters`, `ParentWindowHandle`, `Provider`, `UIPolicy`, `new`
- silent about `System.Security.Cryptography.CngProperty.`: `GetValue`, `Name`, `Options`, `new`
- silent about `System.Security.Cryptography.CngPropertyCollection.`: `new`
- silent about `System.Security.Cryptography.CngProvider.`: `MicrosoftPlatformCryptoProvider`, `MicrosoftSmartCardKeyStorageProvider`, `MicrosoftSoftwareKeyStorageProvider`, `Provider`, `new`
- silent about `System.Security.Cryptography.CngUIPolicy.`: `CreationTitle`, `Description`, `FriendlyName`, `ProtectionLevel`, `UseContext`, `new`
- silent about `System.Security.Cryptography.CompositeMLDsa.`: `Algorithm`, `ExportCompositeMLDsaPrivateKey`, `ExportCompositeMLDsaPublicKey`, `ExportEncryptedPkcs8PrivateKey`, `ExportEncryptedPkcs8PrivateKeyPem`, `ExportPkcs8PrivateKey`, `ExportPkcs8PrivateKeyPem`, `ExportSubjectPublicKeyInfo`, `ExportSubjectPublicKeyInfoPem`, `GenerateKey`, `ImportCompositeMLDsaPrivateKey`, `ImportCompositeMLDsaPublicKey`, `ImportEncryptedPkcs8PrivateKey`, `ImportFromEncryptedPem`, `ImportFromPem` and 11 more
- silent about `System.Security.Cryptography.CompositeMLDsaAlgorithm.`: `MLDsa44WithECDsaP256`, `MLDsa44WithEd25519`, `MLDsa44WithRSA2048Pkcs15`, `MLDsa44WithRSA2048Pss`, `MLDsa65WithECDsaBrainpoolP256r1`, `MLDsa65WithECDsaP256`, `MLDsa65WithECDsaP384`, `MLDsa65WithEd25519`, `MLDsa65WithRSA3072Pkcs15`, `MLDsa65WithRSA3072Pss`, `MLDsa65WithRSA4096Pkcs15`, `MLDsa65WithRSA4096Pss`, `MLDsa87WithECDsaBrainpoolP384r1`, `MLDsa87WithECDsaP384`, `MLDsa87WithECDsaP521` and 5 more
- silent about `System.Security.Cryptography.CompositeMLDsaCng.`: `GetKey`, `new`
- silent about `System.Security.Cryptography.CompositeMLKem.`: `Algorithm`, `Decapsulate`, `Encapsulate`, `ExportDecapsulationKey`, `ExportEncapsulationKey`, `ExportEncryptedPkcs8PrivateKey`, `ExportEncryptedPkcs8PrivateKeyPem`, `ExportPkcs8PrivateKey`, `ExportPkcs8PrivateKeyPem`, `ExportSubjectPublicKeyInfo`, `ExportSubjectPublicKeyInfoPem`, `GenerateKey`, `ImportDecapsulationKey`, `ImportEncapsulationKey`, `ImportEncryptedPkcs8PrivateKey` and 10 more
- silent about `System.Security.Cryptography.CompositeMLKemAlgorithm.`: `CiphertextSizeInBytes`, `MLKem1024WithECDiffieHellmanBrainpoolP384r1`, `MLKem1024WithECDiffieHellmanP384`, `MLKem1024WithECDiffieHellmanP521`, `MLKem1024WithRsaOaep3072`, `MLKem1024WithX448`, `MLKem768WithECDiffieHellmanBrainpoolP256r1`, `MLKem768WithECDiffieHellmanP256`, `MLKem768WithECDiffieHellmanP384`, `MLKem768WithRsaOaep2048`, `MLKem768WithRsaOaep3072`, `MLKem768WithRsaOaep4096`, `MLKem768WithX25519`, `Name`, `SharedSecretSizeInBytes`
- silent about `System.Security.Cryptography.CompositeMLKemCng.`: `GetKey`, `new`
- silent about `System.Security.Cryptography.CryptoConfig.`: `AddAlgorithm`, `AddOID`, `AllowOnlyFipsAlgorithms`, `CreateFromName`, `EncodeOID`, `MapNameToOID`, `new`
- silent about `System.Security.Cryptography.CryptoStream.`: `BeginRead`, `BeginWrite`, `CanRead`, `CanSeek`, `CanWrite`, `Clear`, `CopyToAsync`, `DisposeAsync`, `EndRead`, `EndWrite`, `Flush`, `FlushAsync`, `FlushFinalBlock`, `FlushFinalBlockAsync`, `HasFlushedFinalBlock` and 11 more
- silent about `System.Security.Cryptography.CryptographicOperations.`: `FixedTimeEquals`, `HashData`, `HashDataAsync`, `HmacData`, `HmacDataAsync`, `TryHashData`, `TryHmacData`, `VerifyHmac`, `VerifyHmacAsync`, `ZeroMemory`
- silent about `System.Security.Cryptography.CryptographicUnexpectedOperationException.`: `new`
- silent about `System.Security.Cryptography.CspKeyContainerInfo.`: `Accessible`, `Exportable`, `HardwareDevice`, `KeyContainerName`, `KeyNumber`, `MachineKeyStore`, `Protected`, `ProviderName`, `ProviderType`, `RandomlyGenerated`, `Removable`, `UniqueKeyContainerName`, `new`
- silent about `System.Security.Cryptography.CspParameters.`: `Flags`, `KeyPassword`, `ParentWindowHandle`, `new`
- silent about `System.Security.Cryptography.DES.`: `Key`
- silent about `System.Security.Cryptography.DESCryptoServiceProvider.`: `BlockSize`, `CreateDecryptor`, `CreateEncryptor`, `FeedbackSize`, `GenerateIV`, `GenerateKey`, `IV`, `Key`, `KeySize`, `Mode`, `Padding`
- silent about `System.Security.Cryptography.DSA.`: `FromXmlString`, `ImportEncryptedPkcs8PrivateKey`, `ImportFromEncryptedPem`, `ImportFromPem`, `ImportPkcs8PrivateKey`, `ImportSubjectPublicKeyInfo`, `ToXmlString`, `TryExportEncryptedPkcs8PrivateKey`, `TryExportPkcs8PrivateKey`, `TryExportSubjectPublicKeyInfo`
- silent about `System.Security.Cryptography.DSACryptoServiceProvider.`: `FromXmlString`, `ImportEncryptedPkcs8PrivateKey`, `KeyExchangeAlgorithm`, `KeySize`, `SignatureAlgorithm`, `ToXmlString`
- silent about `System.Security.Cryptography.DSAOpenSsl.`: `ImportEncryptedPkcs8PrivateKey`, `KeySize`
- silent about `System.Security.Cryptography.DSASignatureDeformatter.`: `SetHashAlgorithm`, `SetKey`, `VerifySignature`
- silent about `System.Security.Cryptography.DSASignatureFormatter.`: `CreateSignature`, `SetHashAlgorithm`, `SetKey`
- silent about `System.Security.Cryptography.DeriveBytes.`: `GetBytes`, `Reset`
- silent about `System.Security.Cryptography.ECAlgorithm.`: `ExportECPrivateKey`, `ExportECPrivateKeyPem`, `ExportExplicitParameters`, `ExportParameters`, `GenerateKey`, `ImportECPrivateKey`, `ImportEncryptedPkcs8PrivateKey`, `ImportFromEncryptedPem`, `ImportFromPem`, `ImportParameters`, `ImportPkcs8PrivateKey`, `ImportSubjectPublicKeyInfo`, `TryExportECPrivateKey`, `TryExportECPrivateKeyPem`, `TryExportEncryptedPkcs8PrivateKey` and 2 more
- silent about `System.Security.Cryptography.ECCurve.`: `CreateFromFriendlyName`, `CreateFromOid`, `CreateFromValue`, `IsCharacteristic2`, `IsExplicit`, `IsNamed`, `IsPrime`, `Oid`, `Validate`
- silent about `System.Security.Cryptography.ECCurve.NamedCurves.`: `brainpoolP160r1`, `brainpoolP160t1`, `brainpoolP192r1`, `brainpoolP192t1`, `brainpoolP224r1`, `brainpoolP224t1`, `brainpoolP256r1`, `brainpoolP256t1`, `brainpoolP320r1`, `brainpoolP320t1`, `brainpoolP384r1`, `brainpoolP384t1`, `brainpoolP512r1`, `brainpoolP512t1`, `nistP256` and 2 more
- silent about `System.Security.Cryptography.ECDiffieHellman.`: `FromXmlString`, `KeyExchangeAlgorithm`, `SignatureAlgorithm`, `ToXmlString`
- silent about `System.Security.Cryptography.ECDiffieHellmanCngPublicKey.`: `BlobFormat`, `FromByteArray`, `FromXmlString`, `Import`, `ToXmlString`
- silent about `System.Security.Cryptography.ECDiffieHellmanOpenSsl.`: `ExportExplicitParameters`, `ExportParameters`, `GenerateKey`, `ImportEncryptedPkcs8PrivateKey`, `ImportParameters`, `KeySize`
- silent about `System.Security.Cryptography.ECDiffieHellmanPublicKey.`: `ExportExplicitParameters`, `ExportParameters`, `ExportSubjectPublicKeyInfo`, `ToByteArray`, `ToXmlString`, `TryExportSubjectPublicKeyInfo`
- silent about `System.Security.Cryptography.ECDsa.`: `FromXmlString`, `KeyExchangeAlgorithm`, `SignatureAlgorithm`, `ToXmlString`
- silent about `System.Security.Cryptography.ECDsaOpenSsl.`: `ExportExplicitParameters`, `ExportParameters`, `GenerateKey`, `ImportEncryptedPkcs8PrivateKey`, `ImportParameters`, `KeySize`
- silent about `System.Security.Cryptography.ECParameters.`: `Validate`
- silent about `System.Security.Cryptography.HMAC.`: `HashName`, `Initialize`, `Key`
- silent about `System.Security.Cryptography.HMACMD5.`: `Initialize`, `Key`
- silent about `System.Security.Cryptography.HMACSHA1.`: `Initialize`, `Key`
- silent about `System.Security.Cryptography.HMACSHA256.`: `Initialize`, `Key`
- silent about `System.Security.Cryptography.HMACSHA384.`: `Initialize`, `Key`
- silent about `System.Security.Cryptography.HMACSHA3_256.`: `Initialize`, `Key`
- silent about `System.Security.Cryptography.HMACSHA3_384.`: `Initialize`, `Key`
- silent about `System.Security.Cryptography.HMACSHA3_512.`: `Initialize`, `Key`
- silent about `System.Security.Cryptography.HMACSHA512.`: `Initialize`, `Key`
- silent about `System.Security.Cryptography.HashAlgorithm.`: `CanReuseTransform`, `CanTransformMultipleBlocks`, `Clear`, `ComputeHash`, `ComputeHashAsync`, `Hash`, `HashSize`, `Initialize`, `InputBlockSize`, `OutputBlockSize`, `TransformBlock`, `TransformFinalBlock`, `TryComputeHash`
- silent about `System.Security.Cryptography.HashAlgorithmName.`: `FromOid`, `Name`, `TryFromOid`, `new`
- silent about `System.Security.Cryptography.Hpke.`: `CreatePskRecipient`, `CreatePskSender`, `CreateRecipient`, `CreateSender`, `DeriveKey`, `ExportDecapsulationKey`, `ExportEncapsulationKey`, `GenerateKey`, `ImportDecapsulationKey`, `ImportEncapsulationKey`, `IsSupported`, `Open`, `Seal`, `Suite`
- silent about `System.Security.Cryptography.HpkeRecipient.`: `Export`, `Open`, `Suite`
- silent about `System.Security.Cryptography.HpkeSender.`: `Export`, `Seal`, `Suite`
- silent about `System.Security.Cryptography.HpkeSuite.`: `AeadAlgorithm`, `AeadTagSizeInBytes`, `DecapsulationKeySizeInBytes`, `EncapsulatedSecretSizeInBytes`, `EncapsulationKeySizeInBytes`, `GetCiphertextLength`, `KdfAlgorithm`, `KemAlgorithm`, `Name`, `new`
- silent about `System.Security.Cryptography.IncrementalHash.`: `AlgorithmName`, `AppendData`, `Clone`, `CreateHMAC`, `CreateHash`, `GetCurrentHash`, `GetHashAndReset`, `HashLengthInBytes`, `TryGetCurrentHash`, `TryGetHashAndReset`, `VerifyCurrentHash`, `VerifyHashAndReset`
- silent about `System.Security.Cryptography.KeySizes.`: `MaxSize`, `MinSize`, `SkipSize`, `new`
- silent about `System.Security.Cryptography.KeyedHashAlgorithm.`: `Key`
- silent about `System.Security.Cryptography.Kmac128.`: `AppendData`, `Clone`, `GetCurrentHash`, `GetHashAndReset`, `HashData`, `HashDataAsync`, `IsSupported`, `Verify`, `VerifyAsync`, `VerifyCurrentHash`, `VerifyHashAndReset`, `new`
- silent about `System.Security.Cryptography.Kmac256.`: `AppendData`, `Clone`, `GetCurrentHash`, `GetHashAndReset`, `HashData`, `HashDataAsync`, `IsSupported`, `Verify`, `VerifyAsync`, `VerifyCurrentHash`, `VerifyHashAndReset`, `new`
- silent about `System.Security.Cryptography.KmacXof128.`: `AppendData`, `Clone`, `GetCurrentHash`, `GetHashAndReset`, `HashData`, `HashDataAsync`, `IsSupported`, `Verify`, `VerifyAsync`, `VerifyCurrentHash`, `VerifyHashAndReset`, `new`
- silent about `System.Security.Cryptography.KmacXof256.`: `AppendData`, `Clone`, `GetCurrentHash`, `GetHashAndReset`, `HashData`, `HashDataAsync`, `IsSupported`, `Verify`, `VerifyAsync`, `VerifyCurrentHash`, `VerifyHashAndReset`, `new`
- silent about `System.Security.Cryptography.MD5CryptoServiceProvider.`: `Initialize`
- silent about `System.Security.Cryptography.MLDsaAlgorithm.`: `MLDsa44`, `MLDsa65`, `MLDsa87`, `MuSizeInBytes`, `Name`, `PrivateKeySizeInBytes`, `PrivateSeedSizeInBytes`, `PublicKeySizeInBytes`, `SignatureSizeInBytes`
- silent about `System.Security.Cryptography.MLKemAlgorithm.`: `CiphertextSizeInBytes`, `DecapsulationKeySizeInBytes`, `EncapsulationKeySizeInBytes`, `MLKem1024`, `MLKem512`, `MLKem768`, `Name`, `PrivateSeedSizeInBytes`, `SharedSecretSizeInBytes`
- silent about `System.Security.Cryptography.MaskGenerationMethod.`: `GenerateMask`
- silent about `System.Security.Cryptography.Oid.`: `FriendlyName`, `FromFriendlyName`, `FromOidValue`, `Value`, `new`
- silent about `System.Security.Cryptography.OidCollection.`: `Add`, `Count`, `IsSynchronized`, `Item`, `SyncRoot`, `new`
- silent about `System.Security.Cryptography.PKCS1MaskGenerationMethod.`: `GenerateMask`, `HashName`, `new`
- silent about `System.Security.Cryptography.PasswordDeriveBytes.`: `GetBytes`, `Reset`
- silent about `System.Security.Cryptography.PbeParameters.`: `EncryptionAlgorithm`, `HashAlgorithm`, `IterationCount`, `new`
- silent about `System.Security.Cryptography.PemEncoding.`: `Find`, `FindUtf8`, `GetEncodedSize`, `TryFind`, `TryFindUtf8`, `TryWrite`, `TryWriteUtf8`, `Write`, `WriteString`, `WriteUtf8`
- silent about `System.Security.Cryptography.PemFields.`: `Base64Data`, `DecodedDataLength`, `Label`, `Location`
- silent about `System.Security.Cryptography.RC2.`: `KeySize`
- silent about `System.Security.Cryptography.RC2CryptoServiceProvider.`: `BlockSize`, `CreateDecryptor`, `CreateEncryptor`, `FeedbackSize`, `GenerateIV`, `GenerateKey`, `IV`, `Key`, `KeySize`, `Mode`, `Padding`
- silent about `System.Security.Cryptography.RNGCryptoServiceProvider.`: `GetBytes`, `GetNonZeroBytes`, `new`
- silent about `System.Security.Cryptography.RSA.`: `FromXmlString`, `ImportEncryptedPkcs8PrivateKey`, `ImportFromEncryptedPem`, `ImportFromPem`, `ImportPkcs8PrivateKey`, `ImportSubjectPublicKeyInfo`, `KeyExchangeAlgorithm`, `SignatureAlgorithm`, `ToXmlString`, `TryExportEncryptedPkcs8PrivateKey`, `TryExportPkcs8PrivateKey`, `TryExportSubjectPublicKeyInfo`
- silent about `System.Security.Cryptography.RSACryptoServiceProvider.`: `FromXmlString`, `ImportEncryptedPkcs8PrivateKey`, `KeyExchangeAlgorithm`, `KeySize`, `SignatureAlgorithm`, `ToXmlString`
- silent about `System.Security.Cryptography.RSAEncryptionPadding.`: `Mode`
- silent about `System.Security.Cryptography.RSAOAEPKeyExchangeDeformatter.`: `DecryptKeyExchange`, `Parameters`, `SetKey`
- silent about `System.Security.Cryptography.RSAOAEPKeyExchangeFormatter.`: `CreateKeyExchange`, `Parameters`, `SetKey`
- silent about `System.Security.Cryptography.RSAOpenSsl.`: `ExportPkcs8PrivateKey`, `ExportSubjectPublicKeyInfo`, `ImportEncryptedPkcs8PrivateKey`, `ImportPkcs8PrivateKey`, `ImportSubjectPublicKeyInfo`, `KeySize`, `TryExportPkcs8PrivateKey`, `TryExportSubjectPublicKeyInfo`
- silent about `System.Security.Cryptography.RSAPKCS1KeyExchangeDeformatter.`: `DecryptKeyExchange`, `Parameters`, `SetKey`
- silent about `System.Security.Cryptography.RSAPKCS1KeyExchangeFormatter.`: `CreateKeyExchange`, `Parameters`, `SetKey`
- silent about `System.Security.Cryptography.RSAPKCS1SignatureDeformatter.`: `SetHashAlgorithm`, `SetKey`, `VerifySignature`
- silent about `System.Security.Cryptography.RSAPKCS1SignatureFormatter.`: `CreateSignature`, `SetHashAlgorithm`, `SetKey`
- silent about `System.Security.Cryptography.RSASignaturePadding.`: `Mode`
- silent about `System.Security.Cryptography.RandomNumberGenerator.`: `Create`, `Fill`, `GetBytes`, `GetHexString`, `GetInt32`, `GetNonZeroBytes`, `GetString`
- silent about `System.Security.Cryptography.Rfc2898DeriveBytes.`: `GetBytes`, `Reset`
- silent about `System.Security.Cryptography.RijndaelManaged.`: `BlockSize`, `CreateDecryptor`, `CreateEncryptor`, `FeedbackSize`, `GenerateIV`, `GenerateKey`, `IV`, `Key`, `KeySize`, `Mode`, `Padding`
- silent about `System.Security.Cryptography.SHA1CryptoServiceProvider.`: `Initialize`
- silent about `System.Security.Cryptography.SHA1Managed.`: `Initialize`
- silent about `System.Security.Cryptography.SHA256CryptoServiceProvider.`: `Initialize`
- silent about `System.Security.Cryptography.SHA256Managed.`: `Initialize`
- silent about `System.Security.Cryptography.SHA384CryptoServiceProvider.`: `Initialize`
- silent about `System.Security.Cryptography.SHA384Managed.`: `Initialize`
- silent about `System.Security.Cryptography.SHA512CryptoServiceProvider.`: `Initialize`
- silent about `System.Security.Cryptography.SHA512Managed.`: `Initialize`
- silent about `System.Security.Cryptography.SP800108HmacCounterKdf.`: `DeriveBytes`, `DeriveKey`, `new`
- silent about `System.Security.Cryptography.SafeEvpPKeyHandle.`: `DuplicateHandle`, `IsInvalid`, `OpenKeyFromProvider`, `OpenPrivateKeyFromEngine`, `OpenPublicKeyFromEngine`, `OpenSslVersion`, `new`
- silent about `System.Security.Cryptography.SignatureDescription.`: `CreateDeformatter`, `CreateDigest`, `CreateFormatter`, `DeformatterAlgorithm`, `DigestAlgorithm`, `FormatterAlgorithm`, `KeyAlgorithm`, `new`
- silent about `System.Security.Cryptography.SlhDsaAlgorithm.`: `Name`, `PrivateKeySizeInBytes`, `PublicKeySizeInBytes`, `SignatureSizeInBytes`, `SlhDsaSha2_128f`, `SlhDsaSha2_128s`, `SlhDsaSha2_192f`, `SlhDsaSha2_192s`, `SlhDsaSha2_256f`, `SlhDsaSha2_256s`, `SlhDsaShake128f`, `SlhDsaShake128s`, `SlhDsaShake192f`, `SlhDsaShake192s`, `SlhDsaShake256f` and 1 more
- silent about `System.Security.Cryptography.SymmetricAlgorithm.`: `BlockSize`, `Clear`, `CreateDecryptor`, `CreateEncryptor`, `DecryptCbc`, `DecryptCfb`, `DecryptEcb`, `EncryptCbc`, `EncryptCfb`, `EncryptEcb`, `FeedbackSize`, `GenerateIV`, `GenerateKey`, `GetCiphertextLengthCbc`, `GetCiphertextLengthCfb` and 14 more
- silent about `System.Security.Cryptography.TripleDES.`: `Key`
- silent about `System.Security.Cryptography.TripleDESCng.`: `CreateDecryptor`, `CreateEncryptor`, `GenerateIV`, `GenerateKey`
- silent about `System.Security.Cryptography.TripleDESCryptoServiceProvider.`: `BlockSize`, `CreateDecryptor`, `CreateEncryptor`, `FeedbackSize`, `GenerateIV`, `GenerateKey`, `IV`, `Key`, `KeySize`, `Mode`, `Padding`
- silent about `System.Security.Cryptography.X25519DiffieHellman.`: `DeriveRawSecretAgreement`, `ExportEncryptedPkcs8PrivateKey`, `ExportEncryptedPkcs8PrivateKeyPem`, `ExportPkcs8PrivateKey`, `ExportPkcs8PrivateKeyPem`, `ExportPrivateKey`, `ExportPublicKey`, `ExportSubjectPublicKeyInfo`, `ExportSubjectPublicKeyInfoPem`, `GenerateKey`, `ImportEncryptedPkcs8PrivateKey`, `ImportFromEncryptedPem`, `ImportFromPem`, `ImportPkcs8PrivateKey`, `ImportPrivateKey` and 6 more
- silent about `System.Security.Cryptography.X25519DiffieHellmanCng.`: `GetKey`, `new`
- silent about `System.Security.Cryptography.X25519DiffieHellmanOpenSsl.`: `DuplicateKeyHandle`, `new`
- silent about `System.Security.Cryptography.X509Certificates.CertificateRequest.`: `CertificateExtensions`, `Create`, `CreateSelfSigned`, `CreateSigningRequest`, `CreateSigningRequestPem`, `HashAlgorithm`, `LoadSigningRequest`, `LoadSigningRequestPem`, `OtherRequestAttributes`, `PublicKey`, `SubjectName`, `new`
- silent about `System.Security.Cryptography.X509Certificates.CertificateRevocationListBuilder.`: `AddEntry`, `Build`, `BuildCrlDistributionPointExtension`, `Load`, `LoadPem`, `RemoveEntry`, `new`
- silent about `System.Security.Cryptography.X509Certificates.DSACertificateExtensions.`: `CopyWithPrivateKey`, `GetDSAPrivateKey`, `GetDSAPublicKey`
- silent about `System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions.`: `CopyWithPrivateKey`, `GetECDsaPrivateKey`, `GetECDsaPublicKey`
- silent about `System.Security.Cryptography.X509Certificates.Pkcs12LoadLimitExceededException.`: `new`
- silent about `System.Security.Cryptography.X509Certificates.Pkcs12LoaderLimits.`: `AllowDuplicateAttributes`, `DangerousNoLimits`, `Defaults`, `IgnoreEncryptedAuthSafes`, `IgnorePrivateKeys`, `IndividualKdfIterationLimit`, `IsReadOnly`, `MacIterationLimit`, `MakeReadOnly`, `MaxCertificates`, `MaxKeys`, `PreserveCertificateAlias`, `PreserveKeyName`, `PreserveStorageProvider`, `PreserveUnknownAttributes` and 2 more
- silent about `System.Security.Cryptography.X509Certificates.PublicKey.`: `CreateFromSubjectPublicKeyInfo`, `EncodedKeyValue`, `EncodedParameters`, `ExportSubjectPublicKeyInfo`, `GetCompositeMLDsaPublicKey`, `GetDSAPublicKey`, `GetECDiffieHellmanPublicKey`, `GetECDsaPublicKey`, `GetMLDsaPublicKey`, `GetMLKemPublicKey`, `GetRSAPublicKey`, `GetSlhDsaPublicKey`, `Key`, `Oid`, `TryExportSubjectPublicKeyInfo` and 1 more
- silent about `System.Security.Cryptography.X509Certificates.RSACertificateExtensions.`: `CopyWithPrivateKey`, `GetRSAPrivateKey`, `GetRSAPublicKey`
- silent about `System.Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder.`: `AddDnsName`, `AddEmailAddress`, `AddIpAddress`, `AddRegisteredId`, `AddUri`, `AddUserPrincipalName`, `Build`, `new`
- silent about `System.Security.Cryptography.X509Certificates.X500DistinguishedName.`: `Decode`, `EnumerateRelativeDistinguishedNames`, `Format`, `Name`, `new`
- silent about `System.Security.Cryptography.X509Certificates.X500DistinguishedNameBuilder.`: `Add`, `AddCommonName`, `AddCountryOrRegion`, `AddDomainComponent`, `AddEmailAddress`, `AddLocalityName`, `AddOrganizationName`, `AddOrganizationalUnitName`, `AddStateOrProvinceName`, `Build`, `new`
- silent about `System.Security.Cryptography.X509Certificates.X500RelativeDistinguishedName.`: `GetSingleElementType`, `GetSingleElementValue`, `HasMultipleElements`, `RawData`
- silent about `System.Security.Cryptography.X509Certificates.X509AuthorityInformationAccessExtension.`: `CopyFrom`, `EnumerateCAIssuersUris`, `EnumerateOcspUris`, `EnumerateUris`, `new`
- silent about `System.Security.Cryptography.X509Certificates.X509AuthorityKeyIdentifierExtension.`: `CopyFrom`, `Create`, `CreateFromCertificate`, `CreateFromIssuerNameAndSerialNumber`, `CreateFromSubjectKeyIdentifier`, `KeyIdentifier`, `NamedIssuer`, `RawIssuer`, `SerialNumber`, `new`
- silent about `System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension.`: `CertificateAuthority`, `CopyFrom`, `CreateForCertificateAuthority`, `CreateForEndEntity`, `HasPathLengthConstraint`, `PathLengthConstraint`, `new`
- silent about `System.Security.Cryptography.X509Certificates.X509Certificate.`: `CreateFromCertFile`, `CreateFromSignedFile`, `Export`, `ExportPkcs12`, `GetCertHash`, `GetCertHashString`, `GetEffectiveDateString`, `GetExpirationDateString`, `GetFormat`, `GetIssuerName`, `GetKeyAlgorithm`, `GetKeyAlgorithmParameters`, `GetKeyAlgorithmParametersString`, `GetName`, `GetPublicKey` and 13 more
- silent about `System.Security.Cryptography.X509Certificates.X509Certificate2.`: `Archived`, `CopyWithPrivateKey`, `CreateFromEncryptedPem`, `CreateFromEncryptedPemFile`, `CreateFromPem`, `CreateFromPemFile`, `ExportCertificatePem`, `Extensions`, `FriendlyName`, `GetCertContentType`, `GetCompositeMLDsaPrivateKey`, `GetCompositeMLDsaPublicKey`, `GetCompositeMLKemPrivateKey`, `GetCompositeMLKemPublicKey`, `GetECDiffieHellmanPrivateKey` and 27 more
- silent about `System.Security.Cryptography.X509Certificates.X509Certificate2Collection.`: `Add`, `AddRange`, `Contains`, `Export`, `ExportCertificatePems`, `ExportPkcs12`, `ExportPkcs7Pem`, `Find`, `FindByThumbprint`, `Import`, `ImportFromPem`, `ImportFromPemFile`, `Insert`, `Item`, `Remove` and 4 more
- silent about `System.Security.Cryptography.X509Certificates.X509CertificateCollection.`: `Add`, `AddRange`, `Contains`, `IndexOf`, `Insert`, `Item`, `Remove`, `new`
- silent about `System.Security.Cryptography.X509Certificates.X509CertificateLoader.`: `LoadCertificate`, `LoadCertificateFromFile`, `LoadPkcs12`, `LoadPkcs12Collection`, `LoadPkcs12CollectionFromFile`, `LoadPkcs12FromFile`
- silent about `System.Security.Cryptography.X509Certificates.X509Chain.`: `Build`, `ChainContext`, `ChainElements`, `ChainPolicy`, `ChainStatus`, `Create`, `Reset`, `SafeHandle`, `new`
- silent about `System.Security.Cryptography.X509Certificates.X509ChainElement.`: `Certificate`, `ChainElementStatus`, `Information`
- silent about `System.Security.Cryptography.X509Certificates.X509ChainElementCollection.`: `Count`, `IsSynchronized`, `Item`, `SyncRoot`
- silent about `System.Security.Cryptography.X509Certificates.X509ChainPolicy.`: `ApplicationPolicy`, `CertificatePolicy`, `Clone`, `CustomTrustStore`, `DisableCertificateDownloads`, `ExtraStore`, `Reset`, `RevocationFlag`, `RevocationMode`, `TrustMode`, `UrlRetrievalTimeout`, `VerificationFlags`, `VerificationTime`, `VerificationTimeIgnored`, `new`
- silent about `System.Security.Cryptography.X509Certificates.X509ChainStatus.`: `Status`, `StatusInformation`
- silent about `System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension.`: `CopyFrom`, `EnhancedKeyUsages`, `new`
- silent about `System.Security.Cryptography.X509Certificates.X509Extension.`: `CopyFrom`, `Critical`, `new`
- silent about `System.Security.Cryptography.X509Certificates.X509ExtensionCollection.`: `Add`, `Count`, `IsSynchronized`, `Item`, `SyncRoot`, `new`
- silent about `System.Security.Cryptography.X509Certificates.X509KeyUsageExtension.`: `CopyFrom`, `KeyUsages`, `new`
- silent about `System.Security.Cryptography.X509Certificates.X509SignatureGenerator.`: `CreateForCompositeMLDsa`, `CreateForECDsa`, `CreateForMLDsa`, `CreateForRSA`, `CreateForSlhDsa`, `GetSignatureAlgorithmIdentifier`, `PublicKey`, `SignData`
- silent about `System.Security.Cryptography.X509Certificates.X509Store.`: `Add`, `AddRange`, `Certificates`, `Close`, `IsOpen`, `Location`, `Name`, `Open`, `Remove`, `RemoveRange`, `StoreHandle`, `new`
- silent about `System.Security.Cryptography.X509Certificates.X509SubjectAlternativeNameExtension.`: `CopyFrom`, `EnumerateDnsNames`, `EnumerateIPAddresses`, `new`
- silent about `System.Security.Cryptography.X509Certificates.X509SubjectKeyIdentifierExtension.`: `CopyFrom`, `SubjectKeyIdentifier`, `SubjectKeyIdentifierBytes`, `new`
- couldn't try `System.Security.Cryptography.RandomNumberGenerator.GetItems`, `System.Security.Cryptography.RandomNumberGenerator.Shuffle`, because: takes types

</details>

## .NET 10.0.16

New since 9.0.23: `System.Security.Cryptography.Aes.DecryptKeyWrapPadded`, `System.Security.Cryptography.Aes.EncryptKeyWrapPadded`, `System.Security.Cryptography.Aes.GetKeyWrapPaddedLength`, `System.Security.Cryptography.Aes.TryDecryptKeyWrapPadded`, `System.Security.Cryptography.CngAlgorithm.MLDsa`, `System.Security.Cryptography.CngAlgorithm.MLKem`, `System.Security.Cryptography.CngAlgorithm.SlhDsa`, `System.Security.Cryptography.CngAlgorithmGroup.MLDsa`, `System.Security.Cryptography.CngAlgorithmGroup.MLKem`, `System.Security.Cryptography.CngAlgorithmGroup.SlhDsa`, `System.Security.Cryptography.CngKeyBlobFormat.MLKemPrivateBlob`, `System.Security.Cryptography.CngKeyBlobFormat.MLKemPrivateSeedBlob`, `System.Security.Cryptography.CngKeyBlobFormat.MLKemPublicBlob`, `System.Security.Cryptography.CngKeyBlobFormat.PQDsaPrivateBlob`, `System.Security.Cryptography.CngKeyBlobFormat.PQDsaPrivateSeedBlob` and 214 more. No longer there: nothing.

What TLS offers was not measured: on Linux it is up to the OpenSSL of the machine.

<details><summary>993 open</summary>

- silent about `System.Net.Security.SslStream.`: `BeginRead`, `BeginWrite`, `CanRead`, `CanSeek`, `CanTimeout`, `CanWrite`, `DisposeAsync`, `EndRead`, `EndWrite`, `Flush`, `FlushAsync`, `IsAuthenticated`, `IsEncrypted`, `IsMutuallyAuthenticated`, `IsServer` and 13 more
- silent about `System.Security.Cryptography.AesCng.`: `CreateDecryptor`, `CreateEncryptor`, `GenerateIV`, `GenerateKey`
- silent about `System.Security.Cryptography.AesCryptoServiceProvider.`: `BlockSize`, `CreateDecryptor`, `CreateEncryptor`, `FeedbackSize`, `GenerateIV`, `GenerateKey`, `IV`, `Key`, `KeySize`, `Mode`, `Padding`
- silent about `System.Security.Cryptography.AesManaged.`: `BlockSize`, `CreateDecryptor`, `CreateEncryptor`, `FeedbackSize`, `GenerateIV`, `GenerateKey`, `IV`, `Key`, `KeySize`, `Mode`, `Padding`
- silent about `System.Security.Cryptography.AsnEncodedData.`: `CopyFrom`, `Format`, `Oid`, `RawData`, `new`
- silent about `System.Security.Cryptography.AsnEncodedDataCollection.`: `Add`, `Count`, `IsSynchronized`, `Item`, `Remove`, `SyncRoot`, `new`
- silent about `System.Security.Cryptography.AsymmetricAlgorithm.`: `Clear`, `ExportEncryptedPkcs8PrivateKey`, `ExportEncryptedPkcs8PrivateKeyPem`, `ExportPkcs8PrivateKey`, `ExportPkcs8PrivateKeyPem`, `ExportSubjectPublicKeyInfo`, `ExportSubjectPublicKeyInfoPem`, `FromXmlString`, `ImportEncryptedPkcs8PrivateKey`, `ImportFromEncryptedPem`, `ImportFromPem`, `ImportPkcs8PrivateKey`, `ImportSubjectPublicKeyInfo`, `KeyExchangeAlgorithm`, `KeySize` and 8 more
- silent about `System.Security.Cryptography.AsymmetricKeyExchangeDeformatter.`: `DecryptKeyExchange`, `Parameters`, `SetKey`
- silent about `System.Security.Cryptography.AsymmetricKeyExchangeFormatter.`: `CreateKeyExchange`, `Parameters`, `SetKey`
- silent about `System.Security.Cryptography.AsymmetricSignatureDeformatter.`: `SetHashAlgorithm`, `SetKey`, `VerifySignature`
- silent about `System.Security.Cryptography.AsymmetricSignatureFormatter.`: `CreateSignature`, `SetHashAlgorithm`, `SetKey`
- silent about `System.Security.Cryptography.AuthenticationTagMismatchException.`: `new`
- silent about `System.Security.Cryptography.CngAlgorithm.`: `Algorithm`, `SlhDsa`, `new`
- silent about `System.Security.Cryptography.CngAlgorithmGroup.`: `AlgorithmGroup`, `DiffieHellman`, `Dsa`, `ECDiffieHellman`, `ECDsa`, `MLDsa`, `MLKem`, `Rsa`, `SlhDsa`, `new`
- silent about `System.Security.Cryptography.CngKey.`: `Algorithm`, `AlgorithmGroup`, `Create`, `Delete`, `Exists`, `Export`, `ExportPolicy`, `GetProperty`, `Handle`, `HasProperty`, `Import`, `IsEphemeral`, `IsMachineKey`, `KeyName`, `KeySize` and 8 more
- silent about `System.Security.Cryptography.CngKeyBlobFormat.`: `EccFullPrivateBlob`, `EccFullPublicBlob`, `EccPrivateBlob`, `EccPublicBlob`, `Format`, `GenericPrivateBlob`, `GenericPublicBlob`, `MLKemPrivateBlob`, `MLKemPrivateSeedBlob`, `MLKemPublicBlob`, `OpaqueTransportBlob`, `PQDsaPrivateBlob`, `PQDsaPrivateSeedBlob`, `PQDsaPublicBlob`, `Pkcs8PrivateBlob` and 1 more
- silent about `System.Security.Cryptography.CngKeyCreationParameters.`: `ExportPolicy`, `KeyCreationOptions`, `KeyUsage`, `Parameters`, `ParentWindowHandle`, `Provider`, `UIPolicy`, `new`
- silent about `System.Security.Cryptography.CngProperty.`: `GetValue`, `Name`, `Options`, `new`
- silent about `System.Security.Cryptography.CngPropertyCollection.`: `new`
- silent about `System.Security.Cryptography.CngProvider.`: `MicrosoftPlatformCryptoProvider`, `MicrosoftSmartCardKeyStorageProvider`, `MicrosoftSoftwareKeyStorageProvider`, `Provider`, `new`
- silent about `System.Security.Cryptography.CngUIPolicy.`: `CreationTitle`, `Description`, `FriendlyName`, `ProtectionLevel`, `UseContext`, `new`
- silent about `System.Security.Cryptography.CompositeMLDsa.`: `Algorithm`, `ExportCompositeMLDsaPrivateKey`, `ExportCompositeMLDsaPublicKey`, `ExportEncryptedPkcs8PrivateKey`, `ExportEncryptedPkcs8PrivateKeyPem`, `ExportPkcs8PrivateKey`, `ExportPkcs8PrivateKeyPem`, `ExportSubjectPublicKeyInfo`, `ExportSubjectPublicKeyInfoPem`, `GenerateKey`, `ImportCompositeMLDsaPrivateKey`, `ImportCompositeMLDsaPublicKey`, `ImportEncryptedPkcs8PrivateKey`, `ImportFromEncryptedPem`, `ImportFromPem` and 11 more
- silent about `System.Security.Cryptography.CompositeMLDsaAlgorithm.`: `MLDsa44WithECDsaP256`, `MLDsa44WithEd25519`, `MLDsa44WithRSA2048Pkcs15`, `MLDsa44WithRSA2048Pss`, `MLDsa65WithECDsaBrainpoolP256r1`, `MLDsa65WithECDsaP256`, `MLDsa65WithECDsaP384`, `MLDsa65WithEd25519`, `MLDsa65WithRSA3072Pkcs15`, `MLDsa65WithRSA3072Pss`, `MLDsa65WithRSA4096Pkcs15`, `MLDsa65WithRSA4096Pss`, `MLDsa87WithECDsaBrainpoolP384r1`, `MLDsa87WithECDsaP384`, `MLDsa87WithECDsaP521` and 5 more
- silent about `System.Security.Cryptography.CompositeMLDsaCng.`: `GetKey`, `new`
- silent about `System.Security.Cryptography.CryptoConfig.`: `AddAlgorithm`, `AddOID`, `AllowOnlyFipsAlgorithms`, `CreateFromName`, `EncodeOID`, `MapNameToOID`, `new`
- silent about `System.Security.Cryptography.CryptoStream.`: `BeginRead`, `BeginWrite`, `CanRead`, `CanSeek`, `CanWrite`, `Clear`, `CopyToAsync`, `DisposeAsync`, `EndRead`, `EndWrite`, `Flush`, `FlushAsync`, `FlushFinalBlock`, `FlushFinalBlockAsync`, `HasFlushedFinalBlock` and 11 more
- silent about `System.Security.Cryptography.CryptographicOperations.`: `FixedTimeEquals`, `HashData`, `HashDataAsync`, `HmacData`, `HmacDataAsync`, `TryHashData`, `TryHmacData`, `ZeroMemory`
- silent about `System.Security.Cryptography.CryptographicUnexpectedOperationException.`: `new`
- silent about `System.Security.Cryptography.CspKeyContainerInfo.`: `Accessible`, `Exportable`, `HardwareDevice`, `KeyContainerName`, `KeyNumber`, `MachineKeyStore`, `Protected`, `ProviderName`, `ProviderType`, `RandomlyGenerated`, `Removable`, `UniqueKeyContainerName`, `new`
- silent about `System.Security.Cryptography.CspParameters.`: `Flags`, `KeyPassword`, `ParentWindowHandle`, `new`
- silent about `System.Security.Cryptography.DES.`: `Key`
- silent about `System.Security.Cryptography.DESCryptoServiceProvider.`: `BlockSize`, `CreateDecryptor`, `CreateEncryptor`, `FeedbackSize`, `GenerateIV`, `GenerateKey`, `IV`, `Key`, `KeySize`, `Mode`, `Padding`
- silent about `System.Security.Cryptography.DSA.`: `FromXmlString`, `ImportEncryptedPkcs8PrivateKey`, `ImportFromEncryptedPem`, `ImportFromPem`, `ImportPkcs8PrivateKey`, `ImportSubjectPublicKeyInfo`, `ToXmlString`, `TryExportEncryptedPkcs8PrivateKey`, `TryExportPkcs8PrivateKey`, `TryExportSubjectPublicKeyInfo`
- silent about `System.Security.Cryptography.DSACryptoServiceProvider.`: `FromXmlString`, `ImportEncryptedPkcs8PrivateKey`, `KeyExchangeAlgorithm`, `KeySize`, `SignatureAlgorithm`, `ToXmlString`
- silent about `System.Security.Cryptography.DSAOpenSsl.`: `ImportEncryptedPkcs8PrivateKey`, `KeySize`
- silent about `System.Security.Cryptography.DSASignatureDeformatter.`: `SetHashAlgorithm`, `SetKey`, `VerifySignature`
- silent about `System.Security.Cryptography.DSASignatureFormatter.`: `CreateSignature`, `SetHashAlgorithm`, `SetKey`
- silent about `System.Security.Cryptography.DeriveBytes.`: `GetBytes`, `Reset`
- silent about `System.Security.Cryptography.ECAlgorithm.`: `ExportECPrivateKey`, `ExportECPrivateKeyPem`, `ExportExplicitParameters`, `ExportParameters`, `GenerateKey`, `ImportECPrivateKey`, `ImportEncryptedPkcs8PrivateKey`, `ImportFromEncryptedPem`, `ImportFromPem`, `ImportParameters`, `ImportPkcs8PrivateKey`, `ImportSubjectPublicKeyInfo`, `TryExportECPrivateKey`, `TryExportECPrivateKeyPem`, `TryExportEncryptedPkcs8PrivateKey` and 2 more
- silent about `System.Security.Cryptography.ECCurve.`: `CreateFromFriendlyName`, `CreateFromOid`, `CreateFromValue`, `IsCharacteristic2`, `IsExplicit`, `IsNamed`, `IsPrime`, `Oid`, `Validate`
- silent about `System.Security.Cryptography.ECCurve.NamedCurves.`: `brainpoolP160r1`, `brainpoolP160t1`, `brainpoolP192r1`, `brainpoolP192t1`, `brainpoolP224r1`, `brainpoolP224t1`, `brainpoolP256r1`, `brainpoolP256t1`, `brainpoolP320r1`, `brainpoolP320t1`, `brainpoolP384r1`, `brainpoolP384t1`, `brainpoolP512r1`, `brainpoolP512t1`, `nistP256` and 2 more
- silent about `System.Security.Cryptography.ECDiffieHellman.`: `FromXmlString`, `KeyExchangeAlgorithm`, `SignatureAlgorithm`, `ToXmlString`
- silent about `System.Security.Cryptography.ECDiffieHellmanCngPublicKey.`: `BlobFormat`, `FromByteArray`, `FromXmlString`, `Import`, `ToXmlString`
- silent about `System.Security.Cryptography.ECDiffieHellmanOpenSsl.`: `ExportExplicitParameters`, `ExportParameters`, `GenerateKey`, `ImportEncryptedPkcs8PrivateKey`, `ImportParameters`, `KeySize`
- silent about `System.Security.Cryptography.ECDiffieHellmanPublicKey.`: `ExportExplicitParameters`, `ExportParameters`, `ExportSubjectPublicKeyInfo`, `ToByteArray`, `ToXmlString`, `TryExportSubjectPublicKeyInfo`
- silent about `System.Security.Cryptography.ECDsa.`: `FromXmlString`, `KeyExchangeAlgorithm`, `SignatureAlgorithm`, `ToXmlString`
- silent about `System.Security.Cryptography.ECDsaOpenSsl.`: `ExportExplicitParameters`, `ExportParameters`, `GenerateKey`, `ImportEncryptedPkcs8PrivateKey`, `ImportParameters`, `KeySize`
- silent about `System.Security.Cryptography.ECParameters.`: `Validate`
- silent about `System.Security.Cryptography.HMAC.`: `HashName`, `Initialize`, `Key`
- silent about `System.Security.Cryptography.HMACMD5.`: `Initialize`, `Key`
- silent about `System.Security.Cryptography.HMACSHA1.`: `Initialize`, `Key`
- silent about `System.Security.Cryptography.HMACSHA256.`: `Initialize`, `Key`
- silent about `System.Security.Cryptography.HMACSHA384.`: `Initialize`, `Key`
- silent about `System.Security.Cryptography.HMACSHA3_256.`: `Initialize`, `Key`
- silent about `System.Security.Cryptography.HMACSHA3_384.`: `Initialize`, `Key`
- silent about `System.Security.Cryptography.HMACSHA3_512.`: `Initialize`, `Key`
- silent about `System.Security.Cryptography.HMACSHA512.`: `Initialize`, `Key`
- silent about `System.Security.Cryptography.HashAlgorithm.`: `CanReuseTransform`, `CanTransformMultipleBlocks`, `Clear`, `ComputeHash`, `ComputeHashAsync`, `Hash`, `HashSize`, `Initialize`, `InputBlockSize`, `OutputBlockSize`, `TransformBlock`, `TransformFinalBlock`, `TryComputeHash`
- silent about `System.Security.Cryptography.HashAlgorithmName.`: `FromOid`, `Name`, `TryFromOid`, `new`
- silent about `System.Security.Cryptography.IncrementalHash.`: `AlgorithmName`, `AppendData`, `Clone`, `CreateHMAC`, `CreateHash`, `GetCurrentHash`, `GetHashAndReset`, `HashLengthInBytes`, `TryGetCurrentHash`, `TryGetHashAndReset`
- silent about `System.Security.Cryptography.KeySizes.`: `MaxSize`, `MinSize`, `SkipSize`, `new`
- silent about `System.Security.Cryptography.KeyedHashAlgorithm.`: `Key`
- silent about `System.Security.Cryptography.Kmac128.`: `AppendData`, `Clone`, `GetCurrentHash`, `GetHashAndReset`, `HashData`, `HashDataAsync`, `IsSupported`, `new`
- silent about `System.Security.Cryptography.Kmac256.`: `AppendData`, `Clone`, `GetCurrentHash`, `GetHashAndReset`, `HashData`, `HashDataAsync`, `IsSupported`, `new`
- silent about `System.Security.Cryptography.KmacXof128.`: `AppendData`, `Clone`, `GetCurrentHash`, `GetHashAndReset`, `HashData`, `HashDataAsync`, `IsSupported`, `new`
- silent about `System.Security.Cryptography.KmacXof256.`: `AppendData`, `Clone`, `GetCurrentHash`, `GetHashAndReset`, `HashData`, `HashDataAsync`, `IsSupported`, `new`
- silent about `System.Security.Cryptography.MD5CryptoServiceProvider.`: `Initialize`
- silent about `System.Security.Cryptography.MLDsaAlgorithm.`: `MLDsa44`, `MLDsa65`, `MLDsa87`, `MuSizeInBytes`, `Name`, `PrivateKeySizeInBytes`, `PrivateSeedSizeInBytes`, `PublicKeySizeInBytes`, `SignatureSizeInBytes`
- silent about `System.Security.Cryptography.MLKemAlgorithm.`: `CiphertextSizeInBytes`, `DecapsulationKeySizeInBytes`, `EncapsulationKeySizeInBytes`, `MLKem1024`, `MLKem512`, `MLKem768`, `Name`, `PrivateSeedSizeInBytes`, `SharedSecretSizeInBytes`
- silent about `System.Security.Cryptography.MaskGenerationMethod.`: `GenerateMask`
- silent about `System.Security.Cryptography.Oid.`: `FriendlyName`, `FromFriendlyName`, `FromOidValue`, `Value`, `new`
- silent about `System.Security.Cryptography.OidCollection.`: `Add`, `Count`, `IsSynchronized`, `Item`, `SyncRoot`, `new`
- silent about `System.Security.Cryptography.PKCS1MaskGenerationMethod.`: `GenerateMask`, `HashName`, `new`
- silent about `System.Security.Cryptography.PasswordDeriveBytes.`: `GetBytes`, `Reset`
- silent about `System.Security.Cryptography.PbeParameters.`: `EncryptionAlgorithm`, `HashAlgorithm`, `IterationCount`, `new`
- silent about `System.Security.Cryptography.PemEncoding.`: `Find`, `FindUtf8`, `GetEncodedSize`, `TryFind`, `TryFindUtf8`, `TryWrite`, `TryWriteUtf8`, `Write`, `WriteString`, `WriteUtf8`
- silent about `System.Security.Cryptography.PemFields.`: `Base64Data`, `DecodedDataLength`, `Label`, `Location`
- silent about `System.Security.Cryptography.RC2.`: `KeySize`
- silent about `System.Security.Cryptography.RC2CryptoServiceProvider.`: `BlockSize`, `CreateDecryptor`, `CreateEncryptor`, `FeedbackSize`, `GenerateIV`, `GenerateKey`, `IV`, `Key`, `KeySize`, `Mode`, `Padding`
- silent about `System.Security.Cryptography.RNGCryptoServiceProvider.`: `GetBytes`, `GetNonZeroBytes`, `new`
- silent about `System.Security.Cryptography.RSA.`: `FromXmlString`, `ImportEncryptedPkcs8PrivateKey`, `ImportFromEncryptedPem`, `ImportFromPem`, `ImportPkcs8PrivateKey`, `ImportSubjectPublicKeyInfo`, `KeyExchangeAlgorithm`, `SignatureAlgorithm`, `ToXmlString`, `TryExportEncryptedPkcs8PrivateKey`, `TryExportPkcs8PrivateKey`, `TryExportSubjectPublicKeyInfo`
- silent about `System.Security.Cryptography.RSACryptoServiceProvider.`: `FromXmlString`, `ImportEncryptedPkcs8PrivateKey`, `KeyExchangeAlgorithm`, `KeySize`, `SignatureAlgorithm`, `ToXmlString`
- silent about `System.Security.Cryptography.RSAEncryptionPadding.`: `Mode`
- silent about `System.Security.Cryptography.RSAOAEPKeyExchangeDeformatter.`: `DecryptKeyExchange`, `Parameters`, `SetKey`
- silent about `System.Security.Cryptography.RSAOAEPKeyExchangeFormatter.`: `CreateKeyExchange`, `Parameters`, `SetKey`
- silent about `System.Security.Cryptography.RSAOpenSsl.`: `ExportPkcs8PrivateKey`, `ExportSubjectPublicKeyInfo`, `ImportEncryptedPkcs8PrivateKey`, `ImportPkcs8PrivateKey`, `ImportSubjectPublicKeyInfo`, `KeySize`, `TryExportPkcs8PrivateKey`, `TryExportSubjectPublicKeyInfo`
- silent about `System.Security.Cryptography.RSAPKCS1KeyExchangeDeformatter.`: `DecryptKeyExchange`, `Parameters`, `SetKey`
- silent about `System.Security.Cryptography.RSAPKCS1KeyExchangeFormatter.`: `CreateKeyExchange`, `Parameters`, `SetKey`
- silent about `System.Security.Cryptography.RSAPKCS1SignatureDeformatter.`: `SetHashAlgorithm`, `SetKey`, `VerifySignature`
- silent about `System.Security.Cryptography.RSAPKCS1SignatureFormatter.`: `CreateSignature`, `SetHashAlgorithm`, `SetKey`
- silent about `System.Security.Cryptography.RSASignaturePadding.`: `Mode`
- silent about `System.Security.Cryptography.RandomNumberGenerator.`: `Create`, `Fill`, `GetBytes`, `GetHexString`, `GetInt32`, `GetNonZeroBytes`, `GetString`
- silent about `System.Security.Cryptography.Rfc2898DeriveBytes.`: `GetBytes`, `Reset`
- silent about `System.Security.Cryptography.RijndaelManaged.`: `BlockSize`, `CreateDecryptor`, `CreateEncryptor`, `FeedbackSize`, `GenerateIV`, `GenerateKey`, `IV`, `Key`, `KeySize`, `Mode`, `Padding`
- silent about `System.Security.Cryptography.SHA1CryptoServiceProvider.`: `Initialize`
- silent about `System.Security.Cryptography.SHA1Managed.`: `Initialize`
- silent about `System.Security.Cryptography.SHA256CryptoServiceProvider.`: `Initialize`
- silent about `System.Security.Cryptography.SHA256Managed.`: `Initialize`
- silent about `System.Security.Cryptography.SHA384CryptoServiceProvider.`: `Initialize`
- silent about `System.Security.Cryptography.SHA384Managed.`: `Initialize`
- silent about `System.Security.Cryptography.SHA512CryptoServiceProvider.`: `Initialize`
- silent about `System.Security.Cryptography.SHA512Managed.`: `Initialize`
- silent about `System.Security.Cryptography.SP800108HmacCounterKdf.`: `DeriveBytes`, `DeriveKey`, `new`
- silent about `System.Security.Cryptography.SafeEvpPKeyHandle.`: `DuplicateHandle`, `IsInvalid`, `OpenKeyFromProvider`, `OpenPrivateKeyFromEngine`, `OpenPublicKeyFromEngine`, `OpenSslVersion`, `new`
- silent about `System.Security.Cryptography.SignatureDescription.`: `CreateDeformatter`, `CreateDigest`, `CreateFormatter`, `DeformatterAlgorithm`, `DigestAlgorithm`, `FormatterAlgorithm`, `KeyAlgorithm`, `new`
- silent about `System.Security.Cryptography.SlhDsaAlgorithm.`: `Name`, `PrivateKeySizeInBytes`, `PublicKeySizeInBytes`, `SignatureSizeInBytes`, `SlhDsaSha2_128f`, `SlhDsaSha2_128s`, `SlhDsaSha2_192f`, `SlhDsaSha2_192s`, `SlhDsaSha2_256f`, `SlhDsaSha2_256s`, `SlhDsaShake128f`, `SlhDsaShake128s`, `SlhDsaShake192f`, `SlhDsaShake192s`, `SlhDsaShake256f` and 1 more
- silent about `System.Security.Cryptography.SymmetricAlgorithm.`: `BlockSize`, `Clear`, `CreateDecryptor`, `CreateEncryptor`, `DecryptCbc`, `DecryptCfb`, `DecryptEcb`, `EncryptCbc`, `EncryptCfb`, `EncryptEcb`, `FeedbackSize`, `GenerateIV`, `GenerateKey`, `GetCiphertextLengthCbc`, `GetCiphertextLengthCfb` and 14 more
- silent about `System.Security.Cryptography.TripleDES.`: `Key`
- silent about `System.Security.Cryptography.TripleDESCng.`: `CreateDecryptor`, `CreateEncryptor`, `GenerateIV`, `GenerateKey`
- silent about `System.Security.Cryptography.TripleDESCryptoServiceProvider.`: `BlockSize`, `CreateDecryptor`, `CreateEncryptor`, `FeedbackSize`, `GenerateIV`, `GenerateKey`, `IV`, `Key`, `KeySize`, `Mode`, `Padding`
- silent about `System.Security.Cryptography.X509Certificates.CertificateRequest.`: `CertificateExtensions`, `Create`, `CreateSelfSigned`, `CreateSigningRequest`, `CreateSigningRequestPem`, `HashAlgorithm`, `LoadSigningRequest`, `LoadSigningRequestPem`, `OtherRequestAttributes`, `PublicKey`, `SubjectName`, `new`
- silent about `System.Security.Cryptography.X509Certificates.CertificateRevocationListBuilder.`: `AddEntry`, `Build`, `BuildCrlDistributionPointExtension`, `Load`, `LoadPem`, `RemoveEntry`, `new`
- silent about `System.Security.Cryptography.X509Certificates.DSACertificateExtensions.`: `CopyWithPrivateKey`, `GetDSAPrivateKey`, `GetDSAPublicKey`
- silent about `System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions.`: `CopyWithPrivateKey`, `GetECDsaPrivateKey`, `GetECDsaPublicKey`
- silent about `System.Security.Cryptography.X509Certificates.Pkcs12LoadLimitExceededException.`: `new`
- silent about `System.Security.Cryptography.X509Certificates.Pkcs12LoaderLimits.`: `AllowDuplicateAttributes`, `DangerousNoLimits`, `Defaults`, `IgnoreEncryptedAuthSafes`, `IgnorePrivateKeys`, `IndividualKdfIterationLimit`, `IsReadOnly`, `MacIterationLimit`, `MakeReadOnly`, `MaxCertificates`, `MaxKeys`, `PreserveCertificateAlias`, `PreserveKeyName`, `PreserveStorageProvider`, `PreserveUnknownAttributes` and 2 more
- silent about `System.Security.Cryptography.X509Certificates.PublicKey.`: `CreateFromSubjectPublicKeyInfo`, `EncodedKeyValue`, `EncodedParameters`, `ExportSubjectPublicKeyInfo`, `GetCompositeMLDsaPublicKey`, `GetDSAPublicKey`, `GetECDiffieHellmanPublicKey`, `GetECDsaPublicKey`, `GetMLDsaPublicKey`, `GetMLKemPublicKey`, `GetRSAPublicKey`, `GetSlhDsaPublicKey`, `Key`, `Oid`, `TryExportSubjectPublicKeyInfo` and 1 more
- silent about `System.Security.Cryptography.X509Certificates.RSACertificateExtensions.`: `CopyWithPrivateKey`, `GetRSAPrivateKey`, `GetRSAPublicKey`
- silent about `System.Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder.`: `AddDnsName`, `AddEmailAddress`, `AddIpAddress`, `AddUri`, `AddUserPrincipalName`, `Build`, `new`
- silent about `System.Security.Cryptography.X509Certificates.X500DistinguishedName.`: `Decode`, `EnumerateRelativeDistinguishedNames`, `Format`, `Name`, `new`
- silent about `System.Security.Cryptography.X509Certificates.X500DistinguishedNameBuilder.`: `Add`, `AddCommonName`, `AddCountryOrRegion`, `AddDomainComponent`, `AddEmailAddress`, `AddLocalityName`, `AddOrganizationName`, `AddOrganizationalUnitName`, `AddStateOrProvinceName`, `Build`, `new`
- silent about `System.Security.Cryptography.X509Certificates.X500RelativeDistinguishedName.`: `GetSingleElementType`, `GetSingleElementValue`, `HasMultipleElements`, `RawData`
- silent about `System.Security.Cryptography.X509Certificates.X509AuthorityInformationAccessExtension.`: `CopyFrom`, `EnumerateCAIssuersUris`, `EnumerateOcspUris`, `EnumerateUris`, `new`
- silent about `System.Security.Cryptography.X509Certificates.X509AuthorityKeyIdentifierExtension.`: `CopyFrom`, `Create`, `CreateFromCertificate`, `CreateFromIssuerNameAndSerialNumber`, `CreateFromSubjectKeyIdentifier`, `KeyIdentifier`, `NamedIssuer`, `RawIssuer`, `SerialNumber`, `new`
- silent about `System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension.`: `CertificateAuthority`, `CopyFrom`, `CreateForCertificateAuthority`, `CreateForEndEntity`, `HasPathLengthConstraint`, `PathLengthConstraint`, `new`
- silent about `System.Security.Cryptography.X509Certificates.X509Certificate.`: `CreateFromCertFile`, `CreateFromSignedFile`, `Export`, `ExportPkcs12`, `GetCertHash`, `GetCertHashString`, `GetEffectiveDateString`, `GetExpirationDateString`, `GetFormat`, `GetIssuerName`, `GetKeyAlgorithm`, `GetKeyAlgorithmParameters`, `GetKeyAlgorithmParametersString`, `GetName`, `GetPublicKey` and 13 more
- silent about `System.Security.Cryptography.X509Certificates.X509Certificate2.`: `Archived`, `CopyWithPrivateKey`, `CreateFromEncryptedPem`, `CreateFromEncryptedPemFile`, `CreateFromPem`, `CreateFromPemFile`, `ExportCertificatePem`, `Extensions`, `FriendlyName`, `GetCertContentType`, `GetCompositeMLDsaPrivateKey`, `GetCompositeMLDsaPublicKey`, `GetECDiffieHellmanPrivateKey`, `GetECDiffieHellmanPublicKey`, `GetMLDsaPrivateKey` and 25 more
- silent about `System.Security.Cryptography.X509Certificates.X509Certificate2Collection.`: `Add`, `AddRange`, `Contains`, `Export`, `ExportCertificatePems`, `ExportPkcs12`, `ExportPkcs7Pem`, `Find`, `FindByThumbprint`, `Import`, `ImportFromPem`, `ImportFromPemFile`, `Insert`, `Item`, `Remove` and 4 more
- silent about `System.Security.Cryptography.X509Certificates.X509CertificateCollection.`: `Add`, `AddRange`, `Contains`, `IndexOf`, `Insert`, `Item`, `Remove`, `new`
- silent about `System.Security.Cryptography.X509Certificates.X509CertificateLoader.`: `LoadCertificate`, `LoadCertificateFromFile`, `LoadPkcs12`, `LoadPkcs12Collection`, `LoadPkcs12CollectionFromFile`, `LoadPkcs12FromFile`
- silent about `System.Security.Cryptography.X509Certificates.X509Chain.`: `Build`, `ChainContext`, `ChainElements`, `ChainPolicy`, `ChainStatus`, `Create`, `Reset`, `SafeHandle`, `new`
- silent about `System.Security.Cryptography.X509Certificates.X509ChainElement.`: `Certificate`, `ChainElementStatus`, `Information`
- silent about `System.Security.Cryptography.X509Certificates.X509ChainElementCollection.`: `Count`, `IsSynchronized`, `Item`, `SyncRoot`
- silent about `System.Security.Cryptography.X509Certificates.X509ChainPolicy.`: `ApplicationPolicy`, `CertificatePolicy`, `Clone`, `CustomTrustStore`, `DisableCertificateDownloads`, `ExtraStore`, `Reset`, `RevocationFlag`, `RevocationMode`, `TrustMode`, `UrlRetrievalTimeout`, `VerificationFlags`, `VerificationTime`, `VerificationTimeIgnored`, `new`
- silent about `System.Security.Cryptography.X509Certificates.X509ChainStatus.`: `Status`, `StatusInformation`
- silent about `System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension.`: `CopyFrom`, `EnhancedKeyUsages`, `new`
- silent about `System.Security.Cryptography.X509Certificates.X509Extension.`: `CopyFrom`, `Critical`, `new`
- silent about `System.Security.Cryptography.X509Certificates.X509ExtensionCollection.`: `Add`, `Count`, `IsSynchronized`, `Item`, `SyncRoot`, `new`
- silent about `System.Security.Cryptography.X509Certificates.X509KeyUsageExtension.`: `CopyFrom`, `KeyUsages`, `new`
- silent about `System.Security.Cryptography.X509Certificates.X509SignatureGenerator.`: `CreateForCompositeMLDsa`, `CreateForECDsa`, `CreateForMLDsa`, `CreateForRSA`, `CreateForSlhDsa`, `GetSignatureAlgorithmIdentifier`, `PublicKey`, `SignData`
- silent about `System.Security.Cryptography.X509Certificates.X509Store.`: `Add`, `AddRange`, `Certificates`, `Close`, `IsOpen`, `Location`, `Name`, `Open`, `Remove`, `RemoveRange`, `StoreHandle`, `new`
- silent about `System.Security.Cryptography.X509Certificates.X509SubjectAlternativeNameExtension.`: `CopyFrom`, `EnumerateDnsNames`, `EnumerateIPAddresses`, `new`
- silent about `System.Security.Cryptography.X509Certificates.X509SubjectKeyIdentifierExtension.`: `CopyFrom`, `SubjectKeyIdentifier`, `SubjectKeyIdentifierBytes`, `new`
- couldn't try `System.Security.Cryptography.RandomNumberGenerator.GetItems`, `System.Security.Cryptography.RandomNumberGenerator.Shuffle`, because: takes types

</details>

## .NET 9.0.23

What TLS offers was not measured: on Linux it is up to the OpenSSL of the machine.

<details><summary>877 open</summary>

- silent about `System.Net.Security.SslStream.`: `BeginRead`, `BeginWrite`, `CanRead`, `CanSeek`, `CanTimeout`, `CanWrite`, `DisposeAsync`, `EndRead`, `EndWrite`, `Flush`, `FlushAsync`, `IsAuthenticated`, `IsEncrypted`, `IsMutuallyAuthenticated`, `IsServer` and 13 more
- silent about `System.Security.Cryptography.AesCng.`: `CreateDecryptor`, `CreateEncryptor`, `GenerateIV`, `GenerateKey`
- silent about `System.Security.Cryptography.AesCryptoServiceProvider.`: `BlockSize`, `CreateDecryptor`, `CreateEncryptor`, `FeedbackSize`, `GenerateIV`, `GenerateKey`, `IV`, `Key`, `KeySize`, `Mode`, `Padding`
- silent about `System.Security.Cryptography.AesManaged.`: `BlockSize`, `CreateDecryptor`, `CreateEncryptor`, `FeedbackSize`, `GenerateIV`, `GenerateKey`, `IV`, `Key`, `KeySize`, `Mode`, `Padding`
- silent about `System.Security.Cryptography.AsnEncodedData.`: `CopyFrom`, `Format`, `Oid`, `RawData`, `new`
- silent about `System.Security.Cryptography.AsnEncodedDataCollection.`: `Add`, `Count`, `IsSynchronized`, `Item`, `Remove`, `SyncRoot`, `new`
- silent about `System.Security.Cryptography.AsymmetricAlgorithm.`: `Clear`, `ExportEncryptedPkcs8PrivateKey`, `ExportEncryptedPkcs8PrivateKeyPem`, `ExportPkcs8PrivateKey`, `ExportPkcs8PrivateKeyPem`, `ExportSubjectPublicKeyInfo`, `ExportSubjectPublicKeyInfoPem`, `FromXmlString`, `ImportEncryptedPkcs8PrivateKey`, `ImportFromEncryptedPem`, `ImportFromPem`, `ImportPkcs8PrivateKey`, `ImportSubjectPublicKeyInfo`, `KeyExchangeAlgorithm`, `KeySize` and 8 more
- silent about `System.Security.Cryptography.AsymmetricKeyExchangeDeformatter.`: `DecryptKeyExchange`, `Parameters`, `SetKey`
- silent about `System.Security.Cryptography.AsymmetricKeyExchangeFormatter.`: `CreateKeyExchange`, `Parameters`, `SetKey`
- silent about `System.Security.Cryptography.AsymmetricSignatureDeformatter.`: `SetHashAlgorithm`, `SetKey`, `VerifySignature`
- silent about `System.Security.Cryptography.AsymmetricSignatureFormatter.`: `CreateSignature`, `SetHashAlgorithm`, `SetKey`
- silent about `System.Security.Cryptography.AuthenticationTagMismatchException.`: `new`
- silent about `System.Security.Cryptography.CngAlgorithm.`: `Algorithm`, `new`
- silent about `System.Security.Cryptography.CngAlgorithmGroup.`: `AlgorithmGroup`, `DiffieHellman`, `Dsa`, `ECDiffieHellman`, `ECDsa`, `Rsa`, `new`
- silent about `System.Security.Cryptography.CngKey.`: `Algorithm`, `AlgorithmGroup`, `Create`, `Delete`, `Exists`, `Export`, `ExportPolicy`, `GetProperty`, `Handle`, `HasProperty`, `Import`, `IsEphemeral`, `IsMachineKey`, `KeyName`, `KeySize` and 8 more
- silent about `System.Security.Cryptography.CngKeyBlobFormat.`: `EccFullPrivateBlob`, `EccFullPublicBlob`, `EccPrivateBlob`, `EccPublicBlob`, `Format`, `GenericPrivateBlob`, `GenericPublicBlob`, `OpaqueTransportBlob`, `Pkcs8PrivateBlob`, `new`
- silent about `System.Security.Cryptography.CngKeyCreationParameters.`: `ExportPolicy`, `KeyCreationOptions`, `KeyUsage`, `Parameters`, `ParentWindowHandle`, `Provider`, `UIPolicy`, `new`
- silent about `System.Security.Cryptography.CngProperty.`: `GetValue`, `Name`, `Options`, `new`
- silent about `System.Security.Cryptography.CngPropertyCollection.`: `new`
- silent about `System.Security.Cryptography.CngProvider.`: `MicrosoftPlatformCryptoProvider`, `MicrosoftSmartCardKeyStorageProvider`, `MicrosoftSoftwareKeyStorageProvider`, `Provider`, `new`
- silent about `System.Security.Cryptography.CngUIPolicy.`: `CreationTitle`, `Description`, `FriendlyName`, `ProtectionLevel`, `UseContext`, `new`
- silent about `System.Security.Cryptography.CryptoConfig.`: `AddAlgorithm`, `AddOID`, `AllowOnlyFipsAlgorithms`, `CreateFromName`, `EncodeOID`, `MapNameToOID`, `new`
- silent about `System.Security.Cryptography.CryptoStream.`: `BeginRead`, `BeginWrite`, `CanRead`, `CanSeek`, `CanWrite`, `Clear`, `CopyToAsync`, `DisposeAsync`, `EndRead`, `EndWrite`, `Flush`, `FlushAsync`, `FlushFinalBlock`, `FlushFinalBlockAsync`, `HasFlushedFinalBlock` and 11 more
- silent about `System.Security.Cryptography.CryptographicOperations.`: `FixedTimeEquals`, `HashData`, `HashDataAsync`, `HmacData`, `HmacDataAsync`, `TryHashData`, `TryHmacData`, `ZeroMemory`
- silent about `System.Security.Cryptography.CryptographicUnexpectedOperationException.`: `new`
- silent about `System.Security.Cryptography.CspKeyContainerInfo.`: `Accessible`, `Exportable`, `HardwareDevice`, `KeyContainerName`, `KeyNumber`, `MachineKeyStore`, `Protected`, `ProviderName`, `ProviderType`, `RandomlyGenerated`, `Removable`, `UniqueKeyContainerName`, `new`
- silent about `System.Security.Cryptography.CspParameters.`: `Flags`, `KeyPassword`, `ParentWindowHandle`, `new`
- silent about `System.Security.Cryptography.DES.`: `Key`
- silent about `System.Security.Cryptography.DESCryptoServiceProvider.`: `BlockSize`, `CreateDecryptor`, `CreateEncryptor`, `FeedbackSize`, `GenerateIV`, `GenerateKey`, `IV`, `Key`, `KeySize`, `Mode`, `Padding`
- silent about `System.Security.Cryptography.DSA.`: `FromXmlString`, `ImportEncryptedPkcs8PrivateKey`, `ImportFromEncryptedPem`, `ImportFromPem`, `ImportPkcs8PrivateKey`, `ImportSubjectPublicKeyInfo`, `ToXmlString`, `TryExportEncryptedPkcs8PrivateKey`, `TryExportPkcs8PrivateKey`, `TryExportSubjectPublicKeyInfo`
- silent about `System.Security.Cryptography.DSACryptoServiceProvider.`: `FromXmlString`, `ImportEncryptedPkcs8PrivateKey`, `KeyExchangeAlgorithm`, `KeySize`, `SignatureAlgorithm`, `ToXmlString`
- silent about `System.Security.Cryptography.DSAOpenSsl.`: `ImportEncryptedPkcs8PrivateKey`, `KeySize`
- silent about `System.Security.Cryptography.DSASignatureDeformatter.`: `SetHashAlgorithm`, `SetKey`, `VerifySignature`
- silent about `System.Security.Cryptography.DSASignatureFormatter.`: `CreateSignature`, `SetHashAlgorithm`, `SetKey`
- silent about `System.Security.Cryptography.DeriveBytes.`: `GetBytes`, `Reset`
- silent about `System.Security.Cryptography.ECAlgorithm.`: `ExportECPrivateKey`, `ExportECPrivateKeyPem`, `ExportExplicitParameters`, `ExportParameters`, `GenerateKey`, `ImportECPrivateKey`, `ImportEncryptedPkcs8PrivateKey`, `ImportFromEncryptedPem`, `ImportFromPem`, `ImportParameters`, `ImportPkcs8PrivateKey`, `ImportSubjectPublicKeyInfo`, `TryExportECPrivateKey`, `TryExportECPrivateKeyPem`, `TryExportEncryptedPkcs8PrivateKey` and 2 more
- silent about `System.Security.Cryptography.ECCurve.`: `CreateFromFriendlyName`, `CreateFromOid`, `CreateFromValue`, `IsCharacteristic2`, `IsExplicit`, `IsNamed`, `IsPrime`, `Oid`, `Validate`
- silent about `System.Security.Cryptography.ECCurve.NamedCurves.`: `brainpoolP160r1`, `brainpoolP160t1`, `brainpoolP192r1`, `brainpoolP192t1`, `brainpoolP224r1`, `brainpoolP224t1`, `brainpoolP256r1`, `brainpoolP256t1`, `brainpoolP320r1`, `brainpoolP320t1`, `brainpoolP384r1`, `brainpoolP384t1`, `brainpoolP512r1`, `brainpoolP512t1`, `nistP256` and 2 more
- silent about `System.Security.Cryptography.ECDiffieHellman.`: `FromXmlString`, `KeyExchangeAlgorithm`, `SignatureAlgorithm`, `ToXmlString`
- silent about `System.Security.Cryptography.ECDiffieHellmanCngPublicKey.`: `BlobFormat`, `FromByteArray`, `FromXmlString`, `Import`, `ToXmlString`
- silent about `System.Security.Cryptography.ECDiffieHellmanOpenSsl.`: `ExportExplicitParameters`, `ExportParameters`, `GenerateKey`, `ImportEncryptedPkcs8PrivateKey`, `ImportParameters`, `KeySize`
- silent about `System.Security.Cryptography.ECDiffieHellmanPublicKey.`: `ExportExplicitParameters`, `ExportParameters`, `ExportSubjectPublicKeyInfo`, `ToByteArray`, `ToXmlString`, `TryExportSubjectPublicKeyInfo`
- silent about `System.Security.Cryptography.ECDsa.`: `FromXmlString`, `KeyExchangeAlgorithm`, `SignatureAlgorithm`, `ToXmlString`
- silent about `System.Security.Cryptography.ECDsaOpenSsl.`: `ExportExplicitParameters`, `ExportParameters`, `GenerateKey`, `ImportEncryptedPkcs8PrivateKey`, `ImportParameters`, `KeySize`
- silent about `System.Security.Cryptography.ECParameters.`: `Validate`
- silent about `System.Security.Cryptography.HMAC.`: `HashName`, `Initialize`, `Key`
- silent about `System.Security.Cryptography.HMACMD5.`: `Initialize`, `Key`
- silent about `System.Security.Cryptography.HMACSHA1.`: `Initialize`, `Key`
- silent about `System.Security.Cryptography.HMACSHA256.`: `Initialize`, `Key`
- silent about `System.Security.Cryptography.HMACSHA384.`: `Initialize`, `Key`
- silent about `System.Security.Cryptography.HMACSHA3_256.`: `Initialize`, `Key`
- silent about `System.Security.Cryptography.HMACSHA3_384.`: `Initialize`, `Key`
- silent about `System.Security.Cryptography.HMACSHA3_512.`: `Initialize`, `Key`
- silent about `System.Security.Cryptography.HMACSHA512.`: `Initialize`, `Key`
- silent about `System.Security.Cryptography.HashAlgorithm.`: `CanReuseTransform`, `CanTransformMultipleBlocks`, `Clear`, `ComputeHash`, `ComputeHashAsync`, `Hash`, `HashSize`, `Initialize`, `InputBlockSize`, `OutputBlockSize`, `TransformBlock`, `TransformFinalBlock`, `TryComputeHash`
- silent about `System.Security.Cryptography.HashAlgorithmName.`: `FromOid`, `Name`, `TryFromOid`, `new`
- silent about `System.Security.Cryptography.IncrementalHash.`: `AlgorithmName`, `AppendData`, `Clone`, `CreateHMAC`, `CreateHash`, `GetCurrentHash`, `GetHashAndReset`, `HashLengthInBytes`, `TryGetCurrentHash`, `TryGetHashAndReset`
- silent about `System.Security.Cryptography.KeySizes.`: `MaxSize`, `MinSize`, `SkipSize`, `new`
- silent about `System.Security.Cryptography.KeyedHashAlgorithm.`: `Key`
- silent about `System.Security.Cryptography.Kmac128.`: `AppendData`, `Clone`, `GetCurrentHash`, `GetHashAndReset`, `HashData`, `HashDataAsync`, `IsSupported`, `new`
- silent about `System.Security.Cryptography.Kmac256.`: `AppendData`, `Clone`, `GetCurrentHash`, `GetHashAndReset`, `HashData`, `HashDataAsync`, `IsSupported`, `new`
- silent about `System.Security.Cryptography.KmacXof128.`: `AppendData`, `Clone`, `GetCurrentHash`, `GetHashAndReset`, `HashData`, `HashDataAsync`, `IsSupported`, `new`
- silent about `System.Security.Cryptography.KmacXof256.`: `AppendData`, `Clone`, `GetCurrentHash`, `GetHashAndReset`, `HashData`, `HashDataAsync`, `IsSupported`, `new`
- silent about `System.Security.Cryptography.MD5CryptoServiceProvider.`: `Initialize`
- silent about `System.Security.Cryptography.MaskGenerationMethod.`: `GenerateMask`
- silent about `System.Security.Cryptography.Oid.`: `FriendlyName`, `FromFriendlyName`, `FromOidValue`, `Value`, `new`
- silent about `System.Security.Cryptography.OidCollection.`: `Add`, `Count`, `IsSynchronized`, `Item`, `SyncRoot`, `new`
- silent about `System.Security.Cryptography.PKCS1MaskGenerationMethod.`: `GenerateMask`, `HashName`, `new`
- silent about `System.Security.Cryptography.PasswordDeriveBytes.`: `GetBytes`, `Reset`
- silent about `System.Security.Cryptography.PbeParameters.`: `EncryptionAlgorithm`, `HashAlgorithm`, `IterationCount`, `new`
- silent about `System.Security.Cryptography.PemEncoding.`: `Find`, `GetEncodedSize`, `TryFind`, `TryWrite`, `Write`, `WriteString`
- silent about `System.Security.Cryptography.PemFields.`: `Base64Data`, `DecodedDataLength`, `Label`, `Location`
- silent about `System.Security.Cryptography.RC2.`: `KeySize`
- silent about `System.Security.Cryptography.RC2CryptoServiceProvider.`: `BlockSize`, `CreateDecryptor`, `CreateEncryptor`, `FeedbackSize`, `GenerateIV`, `GenerateKey`, `IV`, `Key`, `KeySize`, `Mode`, `Padding`
- silent about `System.Security.Cryptography.RNGCryptoServiceProvider.`: `GetBytes`, `GetNonZeroBytes`, `new`
- silent about `System.Security.Cryptography.RSA.`: `FromXmlString`, `ImportEncryptedPkcs8PrivateKey`, `ImportFromEncryptedPem`, `ImportFromPem`, `ImportPkcs8PrivateKey`, `ImportSubjectPublicKeyInfo`, `KeyExchangeAlgorithm`, `SignatureAlgorithm`, `ToXmlString`, `TryExportEncryptedPkcs8PrivateKey`, `TryExportPkcs8PrivateKey`, `TryExportSubjectPublicKeyInfo`
- silent about `System.Security.Cryptography.RSACryptoServiceProvider.`: `FromXmlString`, `ImportEncryptedPkcs8PrivateKey`, `KeyExchangeAlgorithm`, `KeySize`, `SignatureAlgorithm`, `ToXmlString`
- silent about `System.Security.Cryptography.RSAEncryptionPadding.`: `Mode`
- silent about `System.Security.Cryptography.RSAOAEPKeyExchangeDeformatter.`: `DecryptKeyExchange`, `Parameters`, `SetKey`
- silent about `System.Security.Cryptography.RSAOAEPKeyExchangeFormatter.`: `CreateKeyExchange`, `Parameters`, `SetKey`
- silent about `System.Security.Cryptography.RSAOpenSsl.`: `ExportPkcs8PrivateKey`, `ExportSubjectPublicKeyInfo`, `ImportEncryptedPkcs8PrivateKey`, `ImportPkcs8PrivateKey`, `ImportSubjectPublicKeyInfo`, `KeySize`, `TryExportPkcs8PrivateKey`, `TryExportSubjectPublicKeyInfo`
- silent about `System.Security.Cryptography.RSAPKCS1KeyExchangeDeformatter.`: `DecryptKeyExchange`, `Parameters`, `SetKey`
- silent about `System.Security.Cryptography.RSAPKCS1KeyExchangeFormatter.`: `CreateKeyExchange`, `Parameters`, `SetKey`
- silent about `System.Security.Cryptography.RSAPKCS1SignatureDeformatter.`: `SetHashAlgorithm`, `SetKey`, `VerifySignature`
- silent about `System.Security.Cryptography.RSAPKCS1SignatureFormatter.`: `CreateSignature`, `SetHashAlgorithm`, `SetKey`
- silent about `System.Security.Cryptography.RSASignaturePadding.`: `Mode`
- silent about `System.Security.Cryptography.RandomNumberGenerator.`: `Create`, `Fill`, `GetBytes`, `GetHexString`, `GetInt32`, `GetNonZeroBytes`, `GetString`
- silent about `System.Security.Cryptography.Rfc2898DeriveBytes.`: `GetBytes`, `Reset`
- silent about `System.Security.Cryptography.RijndaelManaged.`: `BlockSize`, `CreateDecryptor`, `CreateEncryptor`, `FeedbackSize`, `GenerateIV`, `GenerateKey`, `IV`, `Key`, `KeySize`, `Mode`, `Padding`
- silent about `System.Security.Cryptography.SHA1CryptoServiceProvider.`: `Initialize`
- silent about `System.Security.Cryptography.SHA1Managed.`: `Initialize`
- silent about `System.Security.Cryptography.SHA256CryptoServiceProvider.`: `Initialize`
- silent about `System.Security.Cryptography.SHA256Managed.`: `Initialize`
- silent about `System.Security.Cryptography.SHA384CryptoServiceProvider.`: `Initialize`
- silent about `System.Security.Cryptography.SHA384Managed.`: `Initialize`
- silent about `System.Security.Cryptography.SHA512CryptoServiceProvider.`: `Initialize`
- silent about `System.Security.Cryptography.SHA512Managed.`: `Initialize`
- silent about `System.Security.Cryptography.SP800108HmacCounterKdf.`: `DeriveBytes`, `DeriveKey`, `new`
- silent about `System.Security.Cryptography.SafeEvpPKeyHandle.`: `DuplicateHandle`, `IsInvalid`, `OpenKeyFromProvider`, `OpenPrivateKeyFromEngine`, `OpenPublicKeyFromEngine`, `OpenSslVersion`, `new`
- silent about `System.Security.Cryptography.SignatureDescription.`: `CreateDeformatter`, `CreateDigest`, `CreateFormatter`, `DeformatterAlgorithm`, `DigestAlgorithm`, `FormatterAlgorithm`, `KeyAlgorithm`, `new`
- silent about `System.Security.Cryptography.SymmetricAlgorithm.`: `BlockSize`, `Clear`, `CreateDecryptor`, `CreateEncryptor`, `DecryptCbc`, `DecryptCfb`, `DecryptEcb`, `EncryptCbc`, `EncryptCfb`, `EncryptEcb`, `FeedbackSize`, `GenerateIV`, `GenerateKey`, `GetCiphertextLengthCbc`, `GetCiphertextLengthCfb` and 13 more
- silent about `System.Security.Cryptography.TripleDES.`: `Key`
- silent about `System.Security.Cryptography.TripleDESCng.`: `CreateDecryptor`, `CreateEncryptor`, `GenerateIV`, `GenerateKey`
- silent about `System.Security.Cryptography.TripleDESCryptoServiceProvider.`: `BlockSize`, `CreateDecryptor`, `CreateEncryptor`, `FeedbackSize`, `GenerateIV`, `GenerateKey`, `IV`, `Key`, `KeySize`, `Mode`, `Padding`
- silent about `System.Security.Cryptography.X509Certificates.CertificateRequest.`: `CertificateExtensions`, `Create`, `CreateSelfSigned`, `CreateSigningRequest`, `CreateSigningRequestPem`, `HashAlgorithm`, `LoadSigningRequest`, `LoadSigningRequestPem`, `OtherRequestAttributes`, `PublicKey`, `SubjectName`, `new`
- silent about `System.Security.Cryptography.X509Certificates.CertificateRevocationListBuilder.`: `AddEntry`, `Build`, `BuildCrlDistributionPointExtension`, `Load`, `LoadPem`, `RemoveEntry`, `new`
- silent about `System.Security.Cryptography.X509Certificates.DSACertificateExtensions.`: `CopyWithPrivateKey`, `GetDSAPrivateKey`, `GetDSAPublicKey`
- silent about `System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions.`: `CopyWithPrivateKey`, `GetECDsaPrivateKey`, `GetECDsaPublicKey`
- silent about `System.Security.Cryptography.X509Certificates.Pkcs12LoadLimitExceededException.`: `new`
- silent about `System.Security.Cryptography.X509Certificates.Pkcs12LoaderLimits.`: `DangerousNoLimits`, `Defaults`, `IgnoreEncryptedAuthSafes`, `IgnorePrivateKeys`, `IndividualKdfIterationLimit`, `IsReadOnly`, `MacIterationLimit`, `MakeReadOnly`, `MaxCertificates`, `MaxKeys`, `PreserveCertificateAlias`, `PreserveKeyName`, `PreserveStorageProvider`, `PreserveUnknownAttributes`, `TotalKdfIterationLimit` and 1 more
- silent about `System.Security.Cryptography.X509Certificates.PublicKey.`: `CreateFromSubjectPublicKeyInfo`, `EncodedKeyValue`, `EncodedParameters`, `ExportSubjectPublicKeyInfo`, `GetDSAPublicKey`, `GetECDiffieHellmanPublicKey`, `GetECDsaPublicKey`, `GetRSAPublicKey`, `Key`, `Oid`, `TryExportSubjectPublicKeyInfo`, `new`
- silent about `System.Security.Cryptography.X509Certificates.RSACertificateExtensions.`: `CopyWithPrivateKey`, `GetRSAPrivateKey`, `GetRSAPublicKey`
- silent about `System.Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder.`: `AddDnsName`, `AddEmailAddress`, `AddIpAddress`, `AddUri`, `AddUserPrincipalName`, `Build`, `new`
- silent about `System.Security.Cryptography.X509Certificates.X500DistinguishedName.`: `Decode`, `EnumerateRelativeDistinguishedNames`, `Format`, `Name`, `new`
- silent about `System.Security.Cryptography.X509Certificates.X500DistinguishedNameBuilder.`: `Add`, `AddCommonName`, `AddCountryOrRegion`, `AddDomainComponent`, `AddEmailAddress`, `AddLocalityName`, `AddOrganizationName`, `AddOrganizationalUnitName`, `AddStateOrProvinceName`, `Build`, `new`
- silent about `System.Security.Cryptography.X509Certificates.X500RelativeDistinguishedName.`: `GetSingleElementType`, `GetSingleElementValue`, `HasMultipleElements`, `RawData`
- silent about `System.Security.Cryptography.X509Certificates.X509AuthorityInformationAccessExtension.`: `CopyFrom`, `EnumerateCAIssuersUris`, `EnumerateOcspUris`, `EnumerateUris`, `new`
- silent about `System.Security.Cryptography.X509Certificates.X509AuthorityKeyIdentifierExtension.`: `CopyFrom`, `Create`, `CreateFromCertificate`, `CreateFromIssuerNameAndSerialNumber`, `CreateFromSubjectKeyIdentifier`, `KeyIdentifier`, `NamedIssuer`, `RawIssuer`, `SerialNumber`, `new`
- silent about `System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension.`: `CertificateAuthority`, `CopyFrom`, `CreateForCertificateAuthority`, `CreateForEndEntity`, `HasPathLengthConstraint`, `PathLengthConstraint`, `new`
- silent about `System.Security.Cryptography.X509Certificates.X509Certificate.`: `CreateFromCertFile`, `CreateFromSignedFile`, `Export`, `GetCertHash`, `GetCertHashString`, `GetEffectiveDateString`, `GetExpirationDateString`, `GetFormat`, `GetIssuerName`, `GetKeyAlgorithm`, `GetKeyAlgorithmParameters`, `GetKeyAlgorithmParametersString`, `GetName`, `GetPublicKey`, `GetPublicKeyString` and 12 more
- silent about `System.Security.Cryptography.X509Certificates.X509Certificate2.`: `Archived`, `CopyWithPrivateKey`, `CreateFromEncryptedPem`, `CreateFromEncryptedPemFile`, `CreateFromPem`, `CreateFromPemFile`, `ExportCertificatePem`, `Extensions`, `FriendlyName`, `GetCertContentType`, `GetECDiffieHellmanPrivateKey`, `GetECDiffieHellmanPublicKey`, `GetNameInfo`, `HasPrivateKey`, `Import` and 17 more
- silent about `System.Security.Cryptography.X509Certificates.X509Certificate2Collection.`: `Add`, `AddRange`, `Contains`, `Export`, `ExportCertificatePems`, `ExportPkcs7Pem`, `Find`, `Import`, `ImportFromPem`, `ImportFromPemFile`, `Insert`, `Item`, `Remove`, `RemoveRange`, `TryExportCertificatePems` and 2 more
- silent about `System.Security.Cryptography.X509Certificates.X509CertificateCollection.`: `Add`, `AddRange`, `Contains`, `IndexOf`, `Insert`, `Item`, `Remove`, `new`
- silent about `System.Security.Cryptography.X509Certificates.X509CertificateLoader.`: `LoadCertificate`, `LoadCertificateFromFile`, `LoadPkcs12`, `LoadPkcs12Collection`, `LoadPkcs12CollectionFromFile`, `LoadPkcs12FromFile`
- silent about `System.Security.Cryptography.X509Certificates.X509Chain.`: `Build`, `ChainContext`, `ChainElements`, `ChainPolicy`, `ChainStatus`, `Create`, `Reset`, `SafeHandle`, `new`
- silent about `System.Security.Cryptography.X509Certificates.X509ChainElement.`: `Certificate`, `ChainElementStatus`, `Information`
- silent about `System.Security.Cryptography.X509Certificates.X509ChainElementCollection.`: `Count`, `IsSynchronized`, `Item`, `SyncRoot`
- silent about `System.Security.Cryptography.X509Certificates.X509ChainPolicy.`: `ApplicationPolicy`, `CertificatePolicy`, `Clone`, `CustomTrustStore`, `DisableCertificateDownloads`, `ExtraStore`, `Reset`, `RevocationFlag`, `RevocationMode`, `TrustMode`, `UrlRetrievalTimeout`, `VerificationFlags`, `VerificationTime`, `VerificationTimeIgnored`, `new`
- silent about `System.Security.Cryptography.X509Certificates.X509ChainStatus.`: `Status`, `StatusInformation`
- silent about `System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension.`: `CopyFrom`, `EnhancedKeyUsages`, `new`
- silent about `System.Security.Cryptography.X509Certificates.X509Extension.`: `CopyFrom`, `Critical`, `new`
- silent about `System.Security.Cryptography.X509Certificates.X509ExtensionCollection.`: `Add`, `Count`, `IsSynchronized`, `Item`, `SyncRoot`, `new`
- silent about `System.Security.Cryptography.X509Certificates.X509KeyUsageExtension.`: `CopyFrom`, `KeyUsages`, `new`
- silent about `System.Security.Cryptography.X509Certificates.X509SignatureGenerator.`: `CreateForECDsa`, `CreateForRSA`, `GetSignatureAlgorithmIdentifier`, `PublicKey`, `SignData`
- silent about `System.Security.Cryptography.X509Certificates.X509Store.`: `Add`, `AddRange`, `Certificates`, `Close`, `IsOpen`, `Location`, `Name`, `Open`, `Remove`, `RemoveRange`, `StoreHandle`, `new`
- silent about `System.Security.Cryptography.X509Certificates.X509SubjectAlternativeNameExtension.`: `CopyFrom`, `EnumerateDnsNames`, `EnumerateIPAddresses`, `new`
- silent about `System.Security.Cryptography.X509Certificates.X509SubjectKeyIdentifierExtension.`: `CopyFrom`, `SubjectKeyIdentifier`, `SubjectKeyIdentifierBytes`, `new`
- couldn't try `System.Security.Cryptography.RandomNumberGenerator.GetItems`, `System.Security.Cryptography.RandomNumberGenerator.Shuffle`, because: takes types

</details>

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
