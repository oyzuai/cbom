//! Dart source. What a name of a package means is told by the imports of its
//! file, and by what the files that it imports pass on.

use super::{
    address::{self, common, method, Address, Method, Methods},
    checks, code,
    outline::{count_words, Outline, Texts},
    settle,
    uses::{self, Arg, At, Found, Is, Reader, Row, Rows},
    Language, BROKEN,
};
use crate::crypto::{
    algorithms::{curve, hash, hmac, named, Algorithm},
    name as short, Cryptography, Evidence, File, Occurrence,
};
use crate::{shortened, SPENT};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    sync::LazyLock,
};

use Is::{For, Hmac, Mode, Nothing, Own, Picked, Plain, Sized, Text, Version};

const FIRST: Arg = Arg(0, "");

const JOSE: &[(&str, &str)] = &[
    ("HS256", "HMAC-SHA-256"),
    ("HS384", "HMAC-SHA-384"),
    ("HS512", "HMAC-SHA-512"),
    ("RS256", "RSASSA-PKCS1 SHA-256"),
    ("RS384", "RSASSA-PKCS1 SHA-384"),
    ("RS512", "RSASSA-PKCS1 SHA-512"),
    ("PS256", "RSASSA-PSS SHA-256"),
    ("PS384", "RSASSA-PSS SHA-384"),
    ("PS512", "RSASSA-PSS SHA-512"),
    ("ES256", "ECDSA:P-256 SHA-256"),
    ("ES384", "ECDSA:P-384 SHA-384"),
    ("ES512", "ECDSA:P-521 SHA-512"),
    ("ES256K", "ECDSA-secp256k1 SHA-256"),
    ("EdDSA", "EdDSA"),
];
/// Of `webcrypto`.
const ECDSA: &[(&str, &str)] = &[
    ("p256", "ECDSA:P-256"),
    ("p384", "ECDSA:P-384"),
    ("p521", "ECDSA:P-521"),
];
const ECDH: &[(&str, &str)] = &[
    ("p256", "ECDH:P-256"),
    ("p384", "ECDH:P-384"),
    ("p521", "ECDH:P-521"),
];
/// Of `encrypt`.
const AES: &[(&str, &str)] = &[
    ("cbc", "AES-CBC"),
    ("cfb64", "AES-CFB"),
    ("ctr", "AES-CTR"),
    ("ecb", "AES-ECB"),
    ("gcm", "AES-GCM"),
    ("ofb64", "AES-OFB"),
    ("ofb64Gctr", "AES-CTR"),
    ("sic", "AES-CTR"),
];
const RSA: &[(&str, &str)] = &[("PKCS1", "RSAES-PKCS1"), ("OAEP", "RSAES-OAEP")];
const RSA_DIGEST: &[(&str, &str)] = &[("SHA256", "RSASSA-PKCS1 SHA-256")];

const CRYPTO: &str = "crypto";
const CRYPTOGRAPHY: &str = "cryptography";
const CACHED_IMAGE: &str = "cached_network_image";
const DART_IO: &str = "dart:io";
const DIO: &str = "dio";
const ELLIPTIC: &str = "elliptic";
const ENCRYPT: &str = "encrypt";
const FLUTTER: &str = "flutter";
const HASHLIB: &str = "hashlib";
const HTTP: &str = "http";
const JWT: &str = "dart_jsonwebtoken";
const PINENACL: &str = "pinenacl";
const POINTYCASTLE: &str = "pointycastle";
const WEBCRYPTO: &str = "webcrypto";
const WEB_SOCKET: &str = "web_socket_channel";

static TABLE: &[Row] = &[
    (CRYPTO, "Hmac", Hmac(FIRST)),
    (CRYPTO, "md5", Plain("MD5")),
    (CRYPTO, "sha1", Plain("SHA-1")),
    (CRYPTO, "sha224", Plain("SHA-224")),
    (CRYPTO, "sha256", Plain("SHA-256")),
    (CRYPTO, "sha384", Plain("SHA-384")),
    (CRYPTO, "sha512", Plain("SHA-512")),
    (CRYPTO, "sha512224", Plain("SHA-512/224")),
    (CRYPTO, "sha512256", Plain("SHA-512/256")),
    (CRYPTOGRAPHY, "AesCbc.with128bits", Plain("AES-CBC:128")),
    (CRYPTOGRAPHY, "AesCbc.with192bits", Plain("AES-CBC:192")),
    (CRYPTOGRAPHY, "AesCbc.with256bits", Plain("AES-CBC:256")),
    (CRYPTOGRAPHY, "AesCtr.with128bits", Plain("AES-CTR:128")),
    (CRYPTOGRAPHY, "AesCtr.with192bits", Plain("AES-CTR:192")),
    (CRYPTOGRAPHY, "AesCtr.with256bits", Plain("AES-CTR:256")),
    (CRYPTOGRAPHY, "AesGcm.with128bits", Plain("AES-GCM:128")),
    (CRYPTOGRAPHY, "AesGcm.with192bits", Plain("AES-GCM:192")),
    (CRYPTOGRAPHY, "AesGcm.with256bits", Plain("AES-GCM:256")),
    (CRYPTOGRAPHY, "Argon2id", Plain("Argon2")),
    (CRYPTOGRAPHY, "Blake2b", Plain("BLAKE2b")),
    (CRYPTOGRAPHY, "Blake2s", Plain("BLAKE2s")),
    (CRYPTOGRAPHY, "Chacha20", Plain("ChaCha20")),
    (
        CRYPTOGRAPHY,
        "Chacha20.poly1305Aead",
        Plain("ChaCha20-Poly1305"),
    ),
    (
        CRYPTOGRAPHY,
        "Cryptography.instance",
        Own(chosen_by_platform),
    ),
    (CRYPTOGRAPHY, "DartAesCbc", Plain("AES-CBC")),
    (CRYPTOGRAPHY, "DartAesCtr", Plain("AES-CTR")),
    (CRYPTOGRAPHY, "DartAesGcm", Plain("AES-GCM")),
    (CRYPTOGRAPHY, "DartArgon2id", Plain("Argon2")),
    (CRYPTOGRAPHY, "DartBlake2b", Plain("BLAKE2b")),
    (CRYPTOGRAPHY, "DartBlake2s", Plain("BLAKE2s")),
    (CRYPTOGRAPHY, "DartChacha20", Plain("ChaCha20")),
    (
        CRYPTOGRAPHY,
        "DartChacha20.poly1305Aead",
        Plain("ChaCha20-Poly1305"),
    ),
    (CRYPTOGRAPHY, "DartEcdh", Plain("ECDH")),
    (CRYPTOGRAPHY, "DartEcdh.p256", Plain("ECDH:P-256")),
    (CRYPTOGRAPHY, "DartEcdh.p384", Plain("ECDH:P-384")),
    (CRYPTOGRAPHY, "DartEcdh.p521", Plain("ECDH:P-521")),
    (CRYPTOGRAPHY, "DartEcdsa", Plain("ECDSA")),
    (CRYPTOGRAPHY, "DartEcdsa.p256", Plain("ECDSA:P-256")),
    (CRYPTOGRAPHY, "DartEcdsa.p384", Plain("ECDSA:P-384")),
    (CRYPTOGRAPHY, "DartEcdsa.p521", Plain("ECDSA:P-521")),
    (CRYPTOGRAPHY, "DartEd25519", Plain("Ed25519")),
    (CRYPTOGRAPHY, "DartHkdf", Plain("HKDF")),
    (CRYPTOGRAPHY, "DartHmac", Hmac(FIRST)),
    (CRYPTOGRAPHY, "DartHmac.blake2s", Plain("HMAC")),
    (CRYPTOGRAPHY, "DartHmac.sha1", Plain("HMAC-SHA-1")),
    (CRYPTOGRAPHY, "DartHmac.sha224", Plain("HMAC-SHA-224")),
    (CRYPTOGRAPHY, "DartHmac.sha256", Plain("HMAC-SHA-256")),
    (CRYPTOGRAPHY, "DartHmac.sha384", Plain("HMAC-SHA-384")),
    (CRYPTOGRAPHY, "DartHmac.sha512", Plain("HMAC-SHA-512")),
    (CRYPTOGRAPHY, "DartPbkdf2", Plain("PBKDF2")),
    (CRYPTOGRAPHY, "DartPoly1305", Plain("Poly1305")),
    (CRYPTOGRAPHY, "DartRsaPss", Plain("RSASSA-PSS")),
    (CRYPTOGRAPHY, "DartRsaSsaPkcs1v15", Plain("RSASSA-PKCS1")),
    (CRYPTOGRAPHY, "DartSha1", Plain("SHA-1")),
    (CRYPTOGRAPHY, "DartSha224", Plain("SHA-224")),
    (CRYPTOGRAPHY, "DartSha256", Plain("SHA-256")),
    (CRYPTOGRAPHY, "DartSha384", Plain("SHA-384")),
    (CRYPTOGRAPHY, "DartSha512", Plain("SHA-512")),
    (CRYPTOGRAPHY, "DartX25519", Plain("X25519")),
    (CRYPTOGRAPHY, "DartXchacha20", Plain("XChaCha20-Poly1305")),
    (CRYPTOGRAPHY, "Ecdh.p256", Plain("ECDH:P-256")),
    (CRYPTOGRAPHY, "Ecdh.p384", Plain("ECDH:P-384")),
    (CRYPTOGRAPHY, "Ecdh.p521", Plain("ECDH:P-521")),
    (CRYPTOGRAPHY, "Ecdsa.p256", Plain("ECDSA:P-256")),
    (CRYPTOGRAPHY, "Ecdsa.p384", Plain("ECDSA:P-384")),
    (CRYPTOGRAPHY, "Ecdsa.p521", Plain("ECDSA:P-521")),
    (CRYPTOGRAPHY, "Ed25519", Plain("Ed25519")),
    (CRYPTOGRAPHY, "Hchacha20", Plain("ChaCha20")),
    (CRYPTOGRAPHY, "Hkdf", Plain("HKDF")),
    (CRYPTOGRAPHY, "Hmac", Hmac(FIRST)),
    (CRYPTOGRAPHY, "Hmac.blake2b", Plain("HMAC")),
    (CRYPTOGRAPHY, "Hmac.blake2s", Plain("HMAC")),
    (CRYPTOGRAPHY, "Hmac.sha1", Plain("HMAC-SHA-1")),
    (CRYPTOGRAPHY, "Hmac.sha224", Plain("HMAC-SHA-224")),
    (CRYPTOGRAPHY, "Hmac.sha256", Plain("HMAC-SHA-256")),
    (CRYPTOGRAPHY, "Hmac.sha384", Plain("HMAC-SHA-384")),
    (CRYPTOGRAPHY, "Hmac.sha512", Plain("HMAC-SHA-512")),
    (CRYPTOGRAPHY, "Pbkdf2", Plain("PBKDF2")),
    (
        CRYPTOGRAPHY,
        "Pbkdf2.hmacSha256",
        Plain("PBKDF2 HMAC-SHA-256"),
    ),
    (CRYPTOGRAPHY, "Poly1305", Plain("Poly1305")),
    (CRYPTOGRAPHY, "RsaPss", Plain("RSASSA-PSS")),
    (CRYPTOGRAPHY, "RsaPss.sha256", Plain("RSASSA-PSS SHA-256")),
    (CRYPTOGRAPHY, "RsaPss.sha512", Plain("RSASSA-PSS SHA-512")),
    (CRYPTOGRAPHY, "RsaSsaPkcs1v15", Plain("RSASSA-PKCS1")),
    (
        CRYPTOGRAPHY,
        "RsaSsaPkcs1v15.sha256",
        Plain("RSASSA-PKCS1 SHA-256"),
    ),
    (
        CRYPTOGRAPHY,
        "RsaSsaPkcs1v15.sha512",
        Plain("RSASSA-PKCS1 SHA-512"),
    ),
    (CRYPTOGRAPHY, "Sha1", Plain("SHA-1")),
    (CRYPTOGRAPHY, "Sha224", Plain("SHA-224")),
    (CRYPTOGRAPHY, "Sha256", Plain("SHA-256")),
    (CRYPTOGRAPHY, "Sha384", Plain("SHA-384")),
    (CRYPTOGRAPHY, "Sha512", Plain("SHA-512")),
    (CRYPTOGRAPHY, "X25519", Plain("X25519")),
    (CRYPTOGRAPHY, "Xchacha20", Plain("XChaCha20-Poly1305")),
    (CACHED_IMAGE, "CachedNetworkImage", Own(shown)),
    (CACHED_IMAGE, "CachedNetworkImageProvider", Own(asked)),
    (DART_IO, "HttpClient", Nothing),
    (DART_IO, "HttpServer.bindSecure", Plain("TLS")),
    (DART_IO, "RawSecureServerSocket.bind", Plain("TLS")),
    (DART_IO, "RawSecureSocket.connect", Plain("TLS")),
    (DART_IO, "RawSecureSocket.secure", Plain("TLS")),
    (DART_IO, "RawSecureSocket.secureServer", Plain("TLS")),
    (DART_IO, "RawSecureSocket.startConnect", Plain("TLS")),
    (DART_IO, "SecureServerSocket.bind", Plain("TLS")),
    (DART_IO, "SecureSocket.connect", Plain("TLS")),
    (DART_IO, "SecureSocket.secure", Plain("TLS")),
    (DART_IO, "SecureSocket.secureServer", Plain("TLS")),
    (DART_IO, "SecureSocket.startConnect", Plain("TLS")),
    (DART_IO, "SecurityContext", Own(context)),
    (DART_IO, "TlsProtocolVersion.tls1_2", Version("1.2")),
    (DART_IO, "TlsProtocolVersion.tls1_3", Version("1.3")),
    (DART_IO, "WebSocket.connect", Own(asked)),
    (DIO, "BaseOptions", Own(base)),
    (ELLIPTIC, "getP224", Plain("EC:P-224")),
    (ELLIPTIC, "getP256", Plain("EC:P-256")),
    (ELLIPTIC, "getP384", Plain("EC:P-384")),
    (ELLIPTIC, "getP521", Plain("EC:P-521")),
    (ELLIPTIC, "getS256", Plain("EC:secp256k1")),
    (ELLIPTIC, "getSecp224r1", Plain("EC:P-224")),
    (ELLIPTIC, "getSecp256k1", Plain("EC:secp256k1")),
    (ELLIPTIC, "getSecp256r1", Plain("EC:P-256")),
    (ELLIPTIC, "getSecp384r1", Plain("EC:P-384")),
    (ELLIPTIC, "getSecp521r1", Plain("EC:P-521")),
    // Its library `ecdh.dart`.
    (ELLIPTIC, "computeSecret", For("ECDH", "keyderive")),
    (ELLIPTIC, "computeSecretHex", For("ECDH", "keyderive")),
    (ENCRYPT, "AES", Picked(Arg(1, "mode"), AES, Some("AES-CTR"))),
    (ENCRYPT, "AESMode", Nothing),
    (ENCRYPT, "Fernet", Plain("AES-CBC:128 HMAC-SHA-256")),
    (ENCRYPT, "Key.stretch", Plain("PBKDF2")),
    (
        ENCRYPT,
        "RSA",
        Picked(Arg(u32::MAX, "encoding"), RSA, Some("RSAES-PKCS1")),
    ),
    (ENCRYPT, "RSASigner", Picked(FIRST, RSA_DIGEST, None)),
    (ENCRYPT, "Salsa20", Plain("Salsa20")),
    (FLUTTER, "FadeInImage.assetNetwork", Own(shown)),
    (FLUTTER, "FadeInImage.memoryNetwork", Own(shown)),
    (FLUTTER, "Image.network", Own(asked)),
    (FLUTTER, "NetworkImage", Own(asked)),
    (HASHLIB, "Argon2", Plain("Argon2")),
    (HASHLIB, "Bcrypt", Plain("bcrypt")),
    (HASHLIB, "Blake2b", Plain("BLAKE2b")),
    (HASHLIB, "Blake2s", Plain("BLAKE2s")),
    (HASHLIB, "Blake3", Plain("BLAKE3")),
    (HASHLIB, "HKDF", Plain("HKDF")),
    (HASHLIB, "HMAC", Hmac(FIRST)),
    (HASHLIB, "PBKDF2", Plain("PBKDF2")),
    (HASHLIB, "Poly1305", Plain("Poly1305")),
    (HASHLIB, "Scrypt", Plain("scrypt")),
    (HASHLIB, "argon2Verify", Plain("Argon2")),
    (HASHLIB, "argon2d", Plain("Argon2")),
    (HASHLIB, "argon2i", Plain("Argon2")),
    (HASHLIB, "argon2id", Plain("Argon2")),
    (HASHLIB, "bcrypt", Plain("bcrypt")),
    (HASHLIB, "bcryptDigest", Plain("bcrypt")),
    (HASHLIB, "bcryptSalt", Plain("bcrypt")),
    (HASHLIB, "bcryptVerify", Plain("bcrypt")),
    (HASHLIB, "hkdf", Plain("HKDF")),
    (HASHLIB, "hmac_sha256", Plain("HMAC-SHA-256")),
    (HASHLIB, "pbkdf2", Plain("PBKDF2")),
    (HASHLIB, "poly1305", Plain("Poly1305")),
    (HASHLIB, "poly1305auth", Plain("Poly1305")),
    (HASHLIB, "scrypt", Plain("scrypt")),
    // The rest are hashes, which all have the same form.
    (HASHLIB, "blake2b256", Own(hashlib)),
    (HASHLIB, "blake2b384", Own(hashlib)),
    (HASHLIB, "blake2b512", Own(hashlib)),
    (HASHLIB, "blake2s256", Own(hashlib)),
    (HASHLIB, "blake3", Own(hashlib)),
    (HASHLIB, "blake3_256", Own(hashlib)),
    (HASHLIB, "blake3sum", Own(hashlib)),
    (HASHLIB, "keccak256", Own(hashlib)),
    (HASHLIB, "keccak256sum", Own(hashlib)),
    (HASHLIB, "md2", Own(hashlib)),
    (HASHLIB, "md2sum", Own(hashlib)),
    (HASHLIB, "md4", Own(hashlib)),
    (HASHLIB, "md4sum", Own(hashlib)),
    (HASHLIB, "md5", Own(hashlib)),
    (HASHLIB, "md5sum", Own(hashlib)),
    (HASHLIB, "ripemd160", Own(hashlib)),
    (HASHLIB, "ripemd160sum", Own(hashlib)),
    (HASHLIB, "sha1", Own(hashlib)),
    (HASHLIB, "sha1sum", Own(hashlib)),
    (HASHLIB, "sha224", Own(hashlib)),
    (HASHLIB, "sha224sum", Own(hashlib)),
    (HASHLIB, "sha256", Own(hashlib)),
    (HASHLIB, "sha256sum", Own(hashlib)),
    (HASHLIB, "sha384", Own(hashlib)),
    (HASHLIB, "sha384sum", Own(hashlib)),
    (HASHLIB, "sha3_224", Own(hashlib)),
    (HASHLIB, "sha3_224sum", Own(hashlib)),
    (HASHLIB, "sha3_256", Own(hashlib)),
    (HASHLIB, "sha3_256sum", Own(hashlib)),
    (HASHLIB, "sha3_384", Own(hashlib)),
    (HASHLIB, "sha3_384sum", Own(hashlib)),
    (HASHLIB, "sha3_512", Own(hashlib)),
    (HASHLIB, "sha3_512sum", Own(hashlib)),
    (HASHLIB, "sha512", Own(hashlib)),
    (HASHLIB, "sha512sum", Own(hashlib)),
    (HASHLIB, "sha512t224", Own(hashlib)),
    (HASHLIB, "sha512t224sum", Own(hashlib)),
    (HASHLIB, "sha512t256", Own(hashlib)),
    (HASHLIB, "sha512t256sum", Own(hashlib)),
    (HASHLIB, "shake128", Own(hashlib)),
    (HASHLIB, "shake128sum", Own(hashlib)),
    (HASHLIB, "shake256", Own(hashlib)),
    (HASHLIB, "shake256sum", Own(hashlib)),
    (HASHLIB, "sm3", Own(hashlib)),
    (HASHLIB, "sm3sum", Own(hashlib)),
    (HASHLIB, "whirlpool", Own(hashlib)),
    (HASHLIB, "whirlpoolsum", Own(hashlib)),
    (HTTP, "MultipartRequest", Own(asked_with)),
    (HTTP, "Request", Own(asked_with)),
    (HTTP, "StreamedRequest", Own(asked_with)),
    (HTTP, "delete", Own(asked)),
    (HTTP, "get", Own(asked)),
    (HTTP, "head", Own(asked)),
    (HTTP, "patch", Own(asked)),
    (HTTP, "post", Own(asked)),
    (HTTP, "put", Own(asked)),
    (HTTP, "read", Own(asked)),
    (HTTP, "readBytes", Own(asked)),
    (JWT, "JWT", Own(signed)),
    (JWT, "JWT.decode", Nothing),
    (JWT, "JWT.tryVerify", Own(verified)),
    (JWT, "JWT.verify", Own(verified)),
    (JWT, "JWTAlgorithm", Own(jose)),
    (PINENACL, "Box", Plain("X25519 XSalsa20-Poly1305")),
    (PINENACL, "Hash.blake2b", Plain("BLAKE2b")),
    (PINENACL, "Hash.sha256", Plain("SHA-256")),
    (PINENACL, "Hash.sha512", Plain("SHA-512")),
    (PINENACL, "PBKDF2.hmac_sha256", Plain("PBKDF2 HMAC-SHA-256")),
    (PINENACL, "PBKDF2.hmac_sha512", Plain("PBKDF2 HMAC-SHA-512")),
    (PINENACL, "SealedBox", Plain("X25519 XSalsa20-Poly1305")),
    (PINENACL, "SecretBox", Plain("XSalsa20-Poly1305")),
    (PINENACL, "SigningKey", Plain("Ed25519")),
    (PINENACL, "TweetNaCl.crypto_auth", Plain("HMAC-SHA-512")),
    (
        PINENACL,
        "TweetNaCl.crypto_box",
        Plain("X25519 XSalsa20-Poly1305"),
    ),
    (
        PINENACL,
        "TweetNaCl.crypto_box_open",
        Plain("X25519 XSalsa20-Poly1305"),
    ),
    (PINENACL, "TweetNaCl.crypto_hash", Plain("SHA-512")),
    (PINENACL, "TweetNaCl.crypto_scalarmult", Plain("X25519")),
    (
        PINENACL,
        "TweetNaCl.crypto_scalarmult_base",
        Plain("X25519"),
    ),
    (
        PINENACL,
        "TweetNaCl.crypto_secretbox",
        Plain("XSalsa20-Poly1305"),
    ),
    (
        PINENACL,
        "TweetNaCl.crypto_secretbox_open",
        Plain("XSalsa20-Poly1305"),
    ),
    (PINENACL, "TweetNaCl.crypto_sign", Plain("Ed25519")),
    (PINENACL, "TweetNaCl.crypto_sign_open", Plain("Ed25519")),
    (PINENACL, "TweetNaClExt", Plain("Ed25519")),
    (PINENACL, "VerifyKey", For("Ed25519", "verify")),
    (POINTYCASTLE, "AEADCipher", Text(FIRST, registered)),
    (
        POINTYCASTLE,
        "AsymmetricBlockCipher",
        Text(FIRST, registered),
    ),
    (POINTYCASTLE, "Argon2BytesGenerator", Plain("Argon2")),
    (POINTYCASTLE, "Blake2bDigest", Plain("BLAKE2b")),
    (POINTYCASTLE, "BlockCipher", Text(FIRST, registered)),
    (POINTYCASTLE, "BlowfishEngine", Plain("Blowfish")),
    (POINTYCASTLE, "CBCBlockCipher", Mode("cbc", FIRST)),
    (POINTYCASTLE, "CCMBlockCipher", Mode("ccm", FIRST)),
    (POINTYCASTLE, "CFBBlockCipher", Mode("cfb", FIRST)),
    (POINTYCASTLE, "CMac", Plain("CMAC")),
    (POINTYCASTLE, "CSHAKEDigest", Own(sha3)),
    (POINTYCASTLE, "CTRBlockCipher", Mode("ctr", Arg(1, ""))),
    (POINTYCASTLE, "CTRStreamCipher", Mode("ctr", FIRST)),
    (POINTYCASTLE, "CamelliaEngine", Plain("Camellia")),
    (POINTYCASTLE, "ChaCha20Engine", Plain("ChaCha20")),
    (POINTYCASTLE, "ChaCha20Poly1305", Plain("ChaCha20-Poly1305")),
    (POINTYCASTLE, "ChaCha7539Engine", Plain("ChaCha20")),
    (POINTYCASTLE, "DESedeEngine", Plain("3DES")),
    (POINTYCASTLE, "Digest", Text(FIRST, registered)),
    (POINTYCASTLE, "EAX", Mode("eax", FIRST)),
    (POINTYCASTLE, "ECBBlockCipher", Mode("ecb", FIRST)),
    (
        POINTYCASTLE,
        "ECCurve_brainpoolp256r1",
        Plain("EC:brainpoolP256r1"),
    ),
    (
        POINTYCASTLE,
        "ECCurve_brainpoolp384r1",
        Plain("EC:brainpoolP384r1"),
    ),
    (
        POINTYCASTLE,
        "ECCurve_brainpoolp512r1",
        Plain("EC:brainpoolP512r1"),
    ),
    (POINTYCASTLE, "ECCurve_prime192v1", Plain("EC:P-192")),
    (POINTYCASTLE, "ECCurve_prime256v1", Plain("EC:P-256")),
    (POINTYCASTLE, "ECCurve_secp192r1", Plain("EC:P-192")),
    (POINTYCASTLE, "ECCurve_secp224r1", Plain("EC:P-224")),
    (POINTYCASTLE, "ECCurve_secp256k1", Plain("EC:secp256k1")),
    (POINTYCASTLE, "ECCurve_secp256r1", Plain("EC:P-256")),
    (POINTYCASTLE, "ECCurve_secp384r1", Plain("EC:P-384")),
    (POINTYCASTLE, "ECCurve_secp521r1", Plain("EC:P-521")),
    (POINTYCASTLE, "ECDHBasicAgreement", For("ECDH", "keyderive")),
    (POINTYCASTLE, "ECDHKeyDerivator", For("ECDH", "keyderive")),
    (POINTYCASTLE, "ECDSASigner", Plain("ECDSA")),
    (POINTYCASTLE, "ECDomainParameters", Text(FIRST, on_curve)),
    (
        POINTYCASTLE,
        "ECElGamalDecryptor",
        For("ElGamal", "decrypt"),
    ),
    (
        POINTYCASTLE,
        "ECElGamalEncryptor",
        For("ElGamal", "encrypt"),
    ),
    (POINTYCASTLE, "ECKeyGenerator", For("EC", "keygen")),
    (POINTYCASTLE, "GCMBlockCipher", Mode("gcm", FIRST)),
    (POINTYCASTLE, "GCTRBlockCipher", Mode("ctr", FIRST)),
    (POINTYCASTLE, "HKDFKeyDerivator", Plain("HKDF")),
    (POINTYCASTLE, "HMac", Hmac(FIRST)),
    (POINTYCASTLE, "HMac.withDigest", Hmac(FIRST)),
    (POINTYCASTLE, "IGEBlockCipher", Mode("ige", FIRST)),
    (POINTYCASTLE, "KeccakDigest", Plain("Keccak-256")),
    (POINTYCASTLE, "KeyDerivator", Text(FIRST, registered)),
    (POINTYCASTLE, "KeyGenerator", Text(FIRST, registered)),
    (POINTYCASTLE, "MD2Digest", Plain("MD2")),
    (POINTYCASTLE, "MD4Digest", Plain("MD4")),
    (POINTYCASTLE, "MD5Digest", Plain("MD5")),
    (POINTYCASTLE, "Mac", Text(FIRST, registered)),
    (POINTYCASTLE, "OAEPEncoding", Plain("RSAES-OAEP")),
    (POINTYCASTLE, "OFBBlockCipher", Mode("ofb", FIRST)),
    (POINTYCASTLE, "PBKDF2KeyDerivator", Plain("PBKDF2")),
    (POINTYCASTLE, "PKCS1Encoding", Plain("RSAES-PKCS1")),
    (POINTYCASTLE, "PKCS5S1ParameterGenerator", Plain("PBKDF1")),
    (POINTYCASTLE, "PSSSigner", Plain("RSASSA-PSS")),
    (POINTYCASTLE, "PaddedBlockCipher", Text(FIRST, registered)),
    (POINTYCASTLE, "Poly1305", Plain("Poly1305")),
    (POINTYCASTLE, "RC2Engine", Plain("RC2")),
    (POINTYCASTLE, "RC4Engine", Plain("RC4")),
    (POINTYCASTLE, "RIPEMD160Digest", Plain("RIPEMD-160")),
    (POINTYCASTLE, "RSAEngine", Plain("RSA")),
    (POINTYCASTLE, "RSAKeyGenerator", For("RSA", "keygen")),
    (
        POINTYCASTLE,
        "RSAKeyGeneratorParameters",
        Sized("RSA", Arg(1, "")),
    ),
    (POINTYCASTLE, "RSASigner", Plain("RSASSA-PKCS1")),
    (POINTYCASTLE, "SHA1Digest", Plain("SHA-1")),
    (POINTYCASTLE, "SHA224Digest", Plain("SHA-224")),
    (POINTYCASTLE, "SHA256Digest", Plain("SHA-256")),
    (POINTYCASTLE, "SHA384Digest", Plain("SHA-384")),
    (POINTYCASTLE, "SHA3Digest", Own(sha3)),
    (POINTYCASTLE, "SHA512Digest", Plain("SHA-512")),
    (POINTYCASTLE, "SHA512tDigest", Own(sha3)),
    (POINTYCASTLE, "SHAKEDigest", Own(sha3)),
    (POINTYCASTLE, "SICBlockCipher", Mode("ctr", Arg(1, ""))),
    (POINTYCASTLE, "SICStreamCipher", Mode("ctr", FIRST)),
    (POINTYCASTLE, "SM3Digest", Plain("SM3")),
    (POINTYCASTLE, "Salsa20Engine", Plain("Salsa20")),
    (POINTYCASTLE, "Scrypt", Plain("scrypt")),
    (POINTYCASTLE, "Signer", Text(FIRST, registered)),
    (POINTYCASTLE, "StreamCipher", Text(FIRST, registered)),
    (POINTYCASTLE, "TwofishEngine", Plain("Twofish")),
    (POINTYCASTLE, "WhirlpoolDigest", Plain("Whirlpool")),
    (POINTYCASTLE, "AESEngine", Plain("AES")),
    (POINTYCASTLE, "AESFastEngine", Plain("AES")),
    (WEBCRYPTO, "AesCbcSecretKey", Plain("AES-CBC")),
    (
        WEBCRYPTO,
        "AesCbcSecretKey.generateKey",
        Sized("AES-CBC", FIRST),
    ),
    (WEBCRYPTO, "AesCtrSecretKey", Plain("AES-CTR")),
    (
        WEBCRYPTO,
        "AesCtrSecretKey.generateKey",
        Sized("AES-CTR", FIRST),
    ),
    (WEBCRYPTO, "AesGcmSecretKey", Plain("AES-GCM")),
    (
        WEBCRYPTO,
        "AesGcmSecretKey.generateKey",
        Sized("AES-GCM", FIRST),
    ),
    (
        WEBCRYPTO,
        "EcdhPrivateKey.generateKey",
        Picked(FIRST, ECDH, Some("ECDH")),
    ),
    (
        WEBCRYPTO,
        "EcdhPrivateKey",
        Picked(Arg(1, ""), ECDH, Some("ECDH")),
    ),
    (
        WEBCRYPTO,
        "EcdhPublicKey",
        Picked(Arg(1, ""), ECDH, Some("ECDH")),
    ),
    (
        WEBCRYPTO,
        "EcdsaPrivateKey.generateKey",
        Picked(FIRST, ECDSA, Some("ECDSA")),
    ),
    (
        WEBCRYPTO,
        "EcdsaPrivateKey",
        Picked(Arg(1, ""), ECDSA, Some("ECDSA")),
    ),
    (
        WEBCRYPTO,
        "EcdsaPublicKey",
        Picked(Arg(1, ""), ECDSA, Some("ECDSA")),
    ),
    (WEBCRYPTO, "Hash.sha1", Plain("SHA-1")),
    (WEBCRYPTO, "Hash.sha256", Plain("SHA-256")),
    (WEBCRYPTO, "Hash.sha384", Plain("SHA-384")),
    (WEBCRYPTO, "Hash.sha512", Plain("SHA-512")),
    (WEBCRYPTO, "HkdfSecretKey", Plain("HKDF")),
    (WEBCRYPTO, "HmacSecretKey", Hmac(Arg(1, ""))),
    (WEBCRYPTO, "HmacSecretKey.generateKey", Hmac(FIRST)),
    (WEBCRYPTO, "Pbkdf2SecretKey", Plain("PBKDF2")),
    (WEBCRYPTO, "RsaOaepPrivateKey", Plain("RSAES-OAEP")),
    (
        WEBCRYPTO,
        "RsaOaepPrivateKey.generateKey",
        Sized("RSAES-OAEP", FIRST),
    ),
    (WEBCRYPTO, "RsaOaepPublicKey", Plain("RSAES-OAEP")),
    (WEBCRYPTO, "RsaPssPrivateKey", Plain("RSASSA-PSS")),
    (
        WEBCRYPTO,
        "RsaPssPrivateKey.generateKey",
        Sized("RSASSA-PSS", FIRST),
    ),
    (WEBCRYPTO, "RsaPssPublicKey", Plain("RSASSA-PSS")),
    (WEBCRYPTO, "RsassaPkcs1V15PrivateKey", Plain("RSASSA-PKCS1")),
    (
        WEBCRYPTO,
        "RsassaPkcs1V15PrivateKey.generateKey",
        Sized("RSASSA-PKCS1", FIRST),
    ),
    (WEB_SOCKET, "HtmlWebSocketChannel.connect", Own(asked)),
    (WEB_SOCKET, "IOWebSocketChannel.connect", Own(asked)),
    (WEB_SOCKET, "WebSocketChannel.connect", Own(asked)),
    (WEBCRYPTO, "RsassaPkcs1V15PublicKey", Plain("RSASSA-PKCS1")),
    ("bcrypt", "BCrypt", Plain("bcrypt")),
    ("dbcrypt", "DBCrypt", Plain("bcrypt")),
    ("ed25519_edwards", "generateKey", For("Ed25519", "keygen")),
    ("ed25519_edwards", "newKeyFromSeed", Plain("Ed25519")),
    ("ed25519_edwards", "sign", For("Ed25519", "sign")),
    ("ed25519_edwards", "verify", For("Ed25519", "verify")),
    ("x25519", "ScalarBaseMult", Plain("X25519")),
    ("x25519", "ScalarMult", Plain("X25519")),
    ("x25519", "X25519", For("X25519", "keyderive")),
    ("x25519", "generateKeyPair", For("X25519", "keygen")),
];

const SECOND: Arg = Arg(1, "");

/// What is called on something whose type isn't followed.
static ASKING: &[Method] = &[
    common(DIO, "Dio.delete", FIRST),
    common(DIO, "Dio.download", FIRST),
    common(DIO, "Dio.get", FIRST),
    common(DIO, "Dio.head", FIRST),
    common(DIO, "Dio.patch", FIRST),
    common(DIO, "Dio.post", FIRST),
    common(DIO, "Dio.put", FIRST),
    common(DIO, "Dio.request", FIRST),
    method(DIO, "Dio.deleteUri", FIRST),
    method(DIO, "Dio.downloadUri", FIRST),
    method(DIO, "Dio.getUri", FIRST),
    method(DIO, "Dio.headUri", FIRST),
    method(DIO, "Dio.patchUri", FIRST),
    method(DIO, "Dio.postUri", FIRST),
    method(DIO, "Dio.putUri", FIRST),
    method(DIO, "Dio.requestUri", FIRST),
    common(HTTP, "Client.delete", FIRST),
    common(HTTP, "Client.get", FIRST),
    common(HTTP, "Client.head", FIRST),
    common(HTTP, "Client.patch", FIRST),
    common(HTTP, "Client.post", FIRST),
    common(HTTP, "Client.put", FIRST),
    common(HTTP, "Client.read", FIRST),
    common(HTTP, "Client.readBytes", FIRST),
    method(DART_IO, "HttpClient.deleteUrl", FIRST),
    method(DART_IO, "HttpClient.getUrl", FIRST),
    method(DART_IO, "HttpClient.headUrl", FIRST),
    method(DART_IO, "HttpClient.openUrl", SECOND),
    method(DART_IO, "HttpClient.patchUrl", FIRST),
    method(DART_IO, "HttpClient.postUrl", FIRST),
    method(DART_IO, "HttpClient.putUrl", FIRST),
];

static BASE: Method = method(DIO, "BaseOptions.baseUrl", FIRST);
static METHODS: LazyLock<Methods> = LazyLock::new(|| address::methods(ASKING));

static ROWS: LazyLock<Rows> = LazyLock::new(|| uses::rows(TABLE));

/// Packages with the same names as another one.
const SAME: &[(&str, &str)] = &[
    ("cryptography_flutter", CRYPTOGRAPHY),
    ("cryptography_flutter_plus", CRYPTOGRAPHY),
    ("cryptography_plus", CRYPTOGRAPHY),
];

/// Part of the names of packages that have to do with cryptography.
const HINTS: &[&str] = &[
    "25519",
    "aes",
    "argon2",
    "blake",
    "cipher",
    "crypt",
    "elliptic",
    "jose",
    "jwt",
    "nacl",
    "pgp",
    "rsa",
    "secp",
    "secure_storage",
    "sha256",
    "sha3",
    "sodium",
    "ssh",
];
/// Those that only have such a name.
const HARMLESS: &[&str] = &["versatile", "phrases"];

const MAX_NAMED: usize = 8;
const SUBTLE: &str = "uses the browser's cryptography, and with what is not told";
const VERIFIED: &str = "checks tokens with any algorithm that they name themselves";

/// `Cryptography.instance.sha256()`
fn chosen_by_platform(_: &Reader, at: &At) -> Option<Found> {
    let mut found = Found::default();
    let Some(method) = at.links.get(at.length) else {
        return Some(found);
    };
    let class: String = {
        let mut letters = method.name.chars();
        let first = letters.next().into_iter().flat_map(char::to_uppercase);
        first.chain(letters).take(64).collect()
    };
    // Its methods are called like the classes: `aesGcm`, `chacha20Poly1305Aead`.
    let class = match &*class {
        "Chacha20Poly1305Aead" => "Chacha20.poly1305Aead",
        "Xchacha20Poly1305Aead" => "Xchacha20",
        "AesGcm" => "DartAesGcm",
        "AesCbc" => "DartAesCbc",
        "AesCtr" => "DartAesCtr",
        "EcdhP256" => "Ecdh.p256",
        "EcdhP384" => "Ecdh.p384",
        "EcdhP521" => "Ecdh.p521",
        "EcdsaP256" => "Ecdsa.p256",
        "EcdsaP384" => "Ecdsa.p384",
        "EcdsaP521" => "Ecdsa.p521",
        class => class,
    };
    let row = TABLE
        .iter()
        .find(|row| row.0 == CRYPTOGRAPHY && row.1 == class);
    match row.map(|row| row.2) {
        Some(Plain(spec)) => found.algorithms.extend(uses::algorithms(spec)),
        Some(Hmac(_)) => found.algorithms.extend(named("HMAC")),
        _ => {}
    }
    Some(found)
}

/// Making one is no use of TLS yet, though nothing else needs it.
fn context(_: &Reader, _: &At) -> Option<Found> {
    let mut found = Found::default();
    found.algorithms.extend(uses::algorithms("TLS"));
    Some(found)
}

/// `sha256.string("…")`, and `sha256.hmac.by(key)`.
fn hashlib(_: &Reader, at: &At) -> Option<Found> {
    let mut found = Found::default();
    let name = at.last().name;
    let name = name.strip_suffix("sum").unwrap_or(name);
    let known = match name {
        "blake3" | "blake3_256" => named("BLAKE3"),
        "keccak256" => named("Keccak-256"),
        "whirlpool" => named("Whirlpool"),
        "sha512t224" => named("SHA-512/224"),
        "sha512t256" => named("SHA-512/256"),
        name => hash(name),
    };
    let is_hmac = at
        .links
        .get(at.length)
        .is_some_and(|link| link.name == "hmac");
    found.algorithms.extend(match (is_hmac, known) {
        (true, Some(known)) => hmac(known.name).or(named("HMAC")),
        (_, known) => known,
    });
    Some(found)
}

/// `SHA3Digest(256)`, and others that are given a size.
fn sha3(reader: &Reader, at: &At) -> Option<Found> {
    let mut found = Found::default();
    let range = reader.given(at.last().given, FIRST);
    let bits = range.and_then(|range| reader.outline.number_of(range));
    let known = bits.and_then(|bits| match at.last().name {
        "SHA3Digest" => hash(&format!("SHA3-{bits}")),
        // In bytes.
        "SHA512tDigest" => hash(&format!("SHA-512/{}", bits.checked_mul(8)?)),
        _ => hash(&format!("SHAKE{bits}")),
    });
    found.is_open = known.is_none();
    found.algorithms.extend(known);
    Some(found)
}

/// `jwt.sign(key)`, which has a default.
fn signed(reader: &Reader, at: &At) -> Option<Found> {
    let mut found = Found::default();
    let outline = reader.outline;
    let default = || uses::algorithms("HMAC-SHA-256");
    if let Some(sign) = at.links[at.length..].iter().find(|it| it.name == "sign") {
        let is_said = |open| {
            let mut given = outline.given(open).into_iter();
            given.any(|(label, _)| label == Some("algorithm"))
        };
        if !sign.given.is_some_and(is_said) {
            found.algorithms.extend(default());
            found.functions.insert("sign");
        }
    } else if outline.called_on_value(at.start).contains(&"sign") {
        // Another one is seen by its own name.
        let mut given = outline
            .calls_of("sign")
            .flat_map(|open| outline.given(open));
        if !given.any(|(label, _)| label == Some("algorithm")) {
            found.algorithms.extend(default());
            found.functions.insert("sign");
        }
    }
    Some(found)
}

fn verified(_: &Reader, _: &At) -> Option<Found> {
    Some(Found {
        reason: Some(VERIFIED),
        ..Found::default()
    })
}

/// `JWTAlgorithm.RS256`
fn jose(_: &Reader, at: &At) -> Option<Found> {
    let mut found = Found::default();
    let Some(link) = at.links.get(at.length) else {
        return Some(found);
    };
    if link.name == "fromName" {
        found.is_open = true;
    }
    let spec = JOSE.iter().find(|(name, _)| *name == link.name);
    if let Some((_, spec)) = spec {
        found.algorithms.extend(uses::algorithms(spec));
    }
    Some(found)
}

/// `ECDomainParameters('secp256r1')`
fn on_curve(name: &str) -> Option<Vec<Algorithm>> {
    let on = curve(name)?;
    Some(vec![named("EC")?.with(Some(on))])
}

/// `get(Uri.parse('https://…'))`
fn asked(reader: &Reader, at: &At) -> Option<Found> {
    connected(reader, at, FIRST)
}

/// `Request('GET', uri)`
fn asked_with(reader: &Reader, at: &At) -> Option<Found> {
    connected(reader, at, Arg(1, ""))
}

/// `CachedNetworkImage(imageUrl: 'https://…')`
fn shown(reader: &Reader, at: &At) -> Option<Found> {
    let label = match at.row.0 {
        FLUTTER => "image",
        _ => "imageUrl",
    };
    connected(reader, at, Arg(u32::MAX, label))
}

/// `Dio(BaseOptions(baseUrl: 'https://…'))`
fn base(reader: &Reader, at: &At) -> Option<Found> {
    connected(reader, at, Arg(u32::MAX, "baseUrl"))
}

fn connected(reader: &Reader, at: &At, which: Arg) -> Option<Found> {
    match reader.given(at.last().given, which) {
        Some(range) => Some(address::address(reader.outline, range)?.found()),
        // `http.get` or `Request.new`, for others to call. `get` alone can also
        // be the word before a getter.
        None => {
            let is_name = at.row.1.starts_with(|c: char| c.is_ascii_uppercase());
            let is_named = is_name && at.links.len() > at.length;
            let is_function = !is_name && reader.outline.is(at.start.saturating_sub(1), ".");
            let address = Address {
                is_open: at.is_value() && (is_named || is_function),
                ..Address::default()
            };
            Some(address.found())
        }
    }
}

/// What `pointycastle` calls things in a text: `AES/CBC/PKCS7`, `SHA-256/HMAC`.
fn registered(text: &str) -> Option<Vec<Algorithm>> {
    let digest = |name: &str| match name {
        "Keccak/256" | "Keccak-256" => named("Keccak-256"),
        "Blake2b" => named("BLAKE2b"),
        "Whirlpool" => named("Whirlpool"),
        name => hash(name),
    };
    if let Some(known) = digest(text) {
        return Some(vec![known]);
    }
    let one = |name: &str| Some(vec![named(name)?]);
    let (first, rest) = text.split_once('/').unwrap_or((text, ""));
    if let Some((start, end)) = text.rsplit_once('/') {
        let with = |name: &str| Some(vec![named(name)?, digest(start)?]);
        match end {
            "HMAC" => return Some(vec![hmac(digest(start)?.name)?]),
            "CMAC" => return one("CMAC"),
            "PBKDF2" => {
                let mut all = registered(start)?;
                all.extend(named("PBKDF2"));
                return Some(all);
            }
            "HKDF" => return with("HKDF"),
            "ECDSA" | "DET-ECDSA" => return with("ECDSA"),
            "RSA" => return with("RSASSA-PKCS1"),
            "PSS" => return with("RSASSA-PSS"),
            "Poly1305" => return one("Poly1305"),
            _ => {}
        }
    }
    let cipher = match first {
        "AES" => "AES",
        "Blowfish" => "Blowfish",
        "Camellia" => "Camellia",
        "DESede" => "3DES",
        "RC2" => "RC2",
        "Twofish" => "Twofish",
        "RSA" => {
            let is = |padding: &str| rest.starts_with(padding);
            return match () {
                () if is("OAEP") => one("RSAES-OAEP"),
                () if is("PKCS1") => one("RSAES-PKCS1"),
                () => one("RSA"),
            };
        }
        "EC" => return one("EC"),
        "ECDH" => return one("ECDH"),
        "RC4" => return one("RC4"),
        "Salsa20" => return one("Salsa20"),
        "ChaCha20" | "ChaCha7539" => return one("ChaCha20"),
        "ChaCha20-Poly1305" => return one("ChaCha20-Poly1305"),
        "argon2" => return one("Argon2"),
        "scrypt" => return one("scrypt"),
        _ => return None,
    };
    let mode = match rest.split(['/', '-']).next().unwrap_or(rest) {
        "" => return one(cipher),
        "SIC" | "CTR" | "GCTR" => "ctr",
        "CBC" => "cbc",
        "ECB" => "ecb",
        "CFB" => "cfb",
        "OFB" => "ofb",
        "GCM" => "gcm",
        "CCM" => "ccm",
        "EAX" => "eax",
        // A padding, or a mode that has no name in the bill.
        _ => return one(cipher),
    };
    Some(vec![named(cipher)?.in_mode(mode)])
}

/// `import 'src/a.dart' as a show B;`
#[derive(Default)]
struct Import {
    /// A package, `dart:io`, or the path of a file.
    target: Target,
    prefix: String,
    shown: Option<BTreeSet<String>>,
    hidden: BTreeSet<String>,
}

#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Target {
    /// Of another project, or of this one, with the path in it.
    Package(String, String),
    /// From the root of the source.
    File(String),
}

impl Default for Target {
    fn default() -> Self {
        Self::File(String::new())
    }
}

#[derive(Default)]
struct Unit {
    path: String,
    imports: Vec<Import>,
    exports: Vec<Target>,
    /// Files that are one with this one.
    parts: Vec<Target>,
    /// The other way around, by its file or by the name of the library.
    part_of: Option<Target>,
    part_of_name: Option<String>,
    library: Option<String>,
    /// Names here that packages have as well.
    declared: BTreeSet<&'static str>,
    /// Each word of the file.
    words: Vec<u32>,
    uses: Vec<Pending>,
}

/// A use of what a package calls so, if this file can see that package.
struct Pending {
    package: &'static str,
    name: &'static str,
    prefix: String,
    found: Found,
    place: Occurrence,
    /// A method of something, which no import has to show.
    is_method: bool,
    /// Only told if another file has this word.
    other_name: Option<u32>,
}

/// What waits until all files are known.
#[derive(Default)]
pub(in crate::crypto) struct Later {
    /// The folder of each package of the checkout, by its name.
    packages: BTreeMap<String, String>,
    units: Vec<Unit>,
    /// Texts that have a name in all files.
    constants: HashMap<String, BTreeSet<String>>,
}

/// `pubspec.yaml` says what a package is called.
pub(in crate::crypto) fn pubspec(into: &mut Cryptography, file: &File) {
    let text = String::from_utf8_lossy(&file.bytes[..file.bytes.len().min(1 << 20)]);
    let name = text.lines().find_map(|line| line.strip_prefix("name:"));
    let name = name.map(|name| name.split('#').next().unwrap_or(name));
    let name = name.map(|name| name.trim().trim_matches(['"', '\'']));
    if let Some(name) = name.filter(|name| !name.is_empty() && name.len() < 256) {
        if into.keep(name.len() + file.path.len()) {
            let folder = folder(file.path).to_owned();
            into.dart.packages.entry(name.to_owned()).or_insert(folder);
        }
    }
}

fn folder(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(folder, _)| folder)
}

/// The path of what isn't in the checkout.
const OUTSIDE: &str = "..";

/// The place that `text` means in the file `from`.
fn target(text: &str, from: &str) -> Option<Target> {
    if let Some(path) = text.strip_prefix("package:") {
        let (package, path) = path.split_once('/')?;
        let path = joined("", path).unwrap_or(OUTSIDE.to_owned());
        return Some(Target::Package(package.to_owned(), path));
    }
    if text.starts_with("dart:") {
        return Some(Target::Package(text.to_owned(), String::new()));
    }
    let path = joined(folder(from), text).unwrap_or(OUTSIDE.to_owned());
    Some(Target::File(path))
}

/// `lib/b.dart` for `../b.dart` in `lib/src`. `None` if that is outside.
fn joined(folder: &str, path: &str) -> Option<String> {
    let mut parts: Vec<&str> = folder.split('/').filter(|it| !it.is_empty()).collect();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            part => parts.push(part),
        }
    }
    Some(parts.join("/"))
}

/// What something here connects to by a method, or is told to by a setting.
fn asks(
    reader: &Reader,
    index: u32,
    prefixes: &[String],
) -> Option<Vec<(&'static Method, Address)>> {
    let outline = reader.outline;
    let mut all = Vec::new();
    if !outline.is_member(index) {
        return Some(all);
    }
    // `dio.options.baseUrl = 'https://…'`
    if outline.is(index, "baseUrl") && outline.is(index + 1, "=") {
        let range = (index + 2, outline.value_end(index + 2)?);
        all.push((&BASE, address::address(outline, range)?));
        return Some(all);
    }
    // `http.get(…)` is no method.
    let before = index.checked_sub(2).map_or("", |at| outline.word(at));
    let Some(methods) = METHODS.get(outline.word(index)) else {
        return Some(all);
    };
    outline.budget.spend(prefixes.len())?;
    if !prefixes.iter().any(|prefix| prefix == before) {
        for method in methods {
            let address = address::connects(reader, index, method)?;
            all.extend(address.map(|address| (*method, address)));
        }
    }
    Some(all)
}

pub(in crate::crypto) fn read(into: &mut Cryptography, file: &File) -> Result<(), &'static str> {
    let text = std::str::from_utf8(file.bytes).map_err(|_| BROKEN)?;
    file.budget.spend(text.len()).ok_or(SPENT)?;
    let code = code::read(text, Language::Dart, file.budget)?;
    let outline = Outline::new(text, &code, Language::Dart, file.budget).ok_or(SPENT)?;
    let mut unit = Unit {
        path: file.path.to_owned(),
        ..Unit::default()
    };
    let start = outline.first().ok_or(SPENT)?;
    directives(&outline, start, &mut unit).ok_or(SPENT)?;
    // Without a file of its own that passes something on, only what it imports
    // itself can be meant.
    let is_open = unit.part_of.is_some()
        || unit.part_of_name.is_some()
        || unit.imports.iter().any(|import| match &import.target {
            Target::File(_) => true,
            Target::Package(name, path) => path == OUTSIDE || row_package(name).is_none(),
        });
    let direct: BTreeSet<&str> = unit
        .imports
        .iter()
        .filter_map(|import| match &import.target {
            Target::Package(name, _) => row_package(name),
            Target::File(_) => None,
        })
        .collect();
    let prefixes: Vec<String> = unit
        .imports
        .iter()
        .map(|import| import.prefix.clone())
        .filter(|prefix| !prefix.is_empty())
        .collect();
    let mut size = file.path.len() + 256;
    let reader = Reader::new(
        &outline,
        &ROWS,
        prefixes.iter().map(String::as_str).collect::<HashSet<_>>(),
    );
    let place = |package: &str, name: &str, index: u32| Occurrence {
        evidence: Evidence::Source,
        location: file.path.to_owned(),
        line: Some(outline.line(index)),
        symbol: format!("{package}.{name}"),
        caller: outline.caller(index).map(|caller| short(&caller)),
        source: None,
    };
    for off in checks::dart(&outline).ok_or(SPENT)? {
        let place = Occurrence {
            symbol: off.symbol.to_owned(),
            ..place("", "", off.at)
        };
        off.tell(into, checks::Own::default(), place);
    }
    let mut parts = Vec::new();
    // The first part of the addresses that `dio` is given, once for all.
    let mut has_base = false;
    if is_open || !direct.is_empty() {
        let renamed = outline.renamed().into_iter().map(|index| (index, true));
        let all = (start..outline.count()).map(|index| (index, false));
        for (index, is_renamed) in all.chain(renamed) {
            let both = direct.contains(DIO) && direct.contains(HTTP);
            for (method, address) in asks(&reader, index, &prefixes).ok_or(SPENT)? {
                if !is_open && !direct.contains(method.package) {
                    continue;
                }
                // These two have the same names.
                if both && method.package != DART_IO && method.name != BASE.name {
                    let is_dio = address::is_on(&outline, index, &["dio"]);
                    if is_dio != (method.package == DIO) {
                        continue;
                    }
                }
                // What isn't known of it is told where it is set.
                has_base |= method.name == BASE.name;
                let is_part = address.is_part && !address.is_open;
                let found = address.found();
                if found.is_nothing() {
                    continue;
                }
                let place = place(method.package, method.name, index);
                size += place.size() + found.size() + 2 * size_of::<Pending>();
                unit.uses.push(Pending {
                    package: method.package,
                    name: method.name,
                    prefix: String::new(),
                    found,
                    place,
                    is_method: true,
                    other_name: None,
                });
                parts.extend(is_part.then_some(unit.uses.len() - 1));
                if !into.has_room(size) {
                    return Err(crate::crypto::MORE_PLACES);
                }
            }
            let all = match is_renamed {
                true => reader.renamed_at(index),
                false => reader.at(index),
            };
            let (prefix, all) = all.ok_or(SPENT)?;
            for at in all {
                if !is_open && !direct.contains(at.row.0) || reader.is_taken(&at) {
                    continue;
                }
                let found = reader.found(&at).ok_or(SPENT)?;
                if at.row.1 == "BaseOptions" {
                    let base = reader.given(at.last().given, Arg(u32::MAX, "baseUrl"));
                    has_base |= base.is_some();
                }
                if found.is_nothing() {
                    continue;
                }
                let place = place(at.row.0, at.row.1, index);
                size += place.size() + found.size() + 2 * size_of::<Pending>();
                unit.uses.push(Pending {
                    package: at.row.0,
                    name: at.row.1.split('.').next().unwrap_or(at.row.1),
                    prefix: prefix.unwrap_or_default().to_owned(),
                    found,
                    place,
                    is_method: false,
                    other_name: at.other_name,
                });
                if !into.has_room(size) {
                    return Err(crate::crypto::MORE_PLACES);
                }
            }
        }
    }
    for index in parts.into_iter().filter(|_| has_base) {
        let one = &mut unit.uses[index];
        if one.package == DIO {
            one.found.reason = None;
        }
    }
    if (start..outline.count()).any(|at| outline.is(at, "subtle") && outline.is(at + 1, ".")) {
        into.missed(file.path, SUBTLE);
    }
    unit.declared = outline
        .declared()
        .filter_map(|name| ROWS.get_key_value(name).map(|(name, _)| *name))
        .collect();
    let constants = outline.constants();
    for (name, texts) in constants {
        let known = texts.known;
        size += known.iter().map(|text| text.len() + 64).sum::<usize>() + name.len() + 64;
        if texts.open || !into.has_room(size) {
            continue;
        }
        let all = into.dart.constants.entry(name.to_owned()).or_default();
        // One more than are told says that there are others.
        let free = (MAX_CONSTANTS + 1).saturating_sub(all.len());
        all.extend(known.into_iter().take(free));
    }
    unit.words = outline.words().ok_or(SPENT)?;
    size += 8 * unit.words.len();
    if !into.keep(size) {
        return Err(crate::crypto::MORE_PLACES);
    }
    into.dart.units.push(unit);
    Ok(())
}

/// The package of the tables that has the names of this one.
fn row_package(name: &str) -> Option<&'static str> {
    let same = SAME.iter().find(|(other, _)| *other == name);
    let name = same.map_or(name, |(_, own)| own);
    PACKAGES.get(name).copied()
}

static PACKAGES: LazyLock<HashSet<&'static str>> =
    LazyLock::new(|| TABLE.iter().map(|row| row.0).collect());

/// Reads the imports, which end here.
fn directives(outline: &Outline, end: u32, unit: &mut Unit) -> Option<()> {
    let mut at = 0;
    while at < end {
        outline.budget.spend(8)?;
        if outline.is(at, "@") {
            at = outline.chain(at + 1)?.1.max(at + 1);
        }
        let word = outline.word(at);
        let first = at + 1;
        while at < outline.count() && !outline.is(at, ";") {
            outline.budget.spend(4)?;
            at += 1;
        }
        let end = at;
        at += 1;
        if word == "library" || word == "part" && outline.is(first, "of") {
            let from = if word == "part" { first + 1 } else { first };
            if let Some(text) = outline.text(from) {
                unit.part_of = target(text, &unit.path);
                continue;
            }
            outline.budget.spend((end - from) as usize)?;
            let name: String = (from..end).take(64).map(|at| outline.word(at)).collect();
            match word {
                "part" => unit.part_of_name = Some(name),
                _ => unit.library = Some(name).filter(|name| !name.is_empty()),
            }
            continue;
        }
        let mut import = Import::default();
        // `import 'a.dart' if (dart.library.io) 'b.dart';` can be either.
        let mut targets = Vec::new();
        let mut index = first;
        while index < end {
            outline.budget.spend(8)?;
            if let Some(text) = outline.text(index) {
                targets.extend(target(text, &unit.path));
            } else if outline.is(index, "as") {
                import.prefix = outline.word(index + 1).to_owned();
                index += 1;
            } else if outline.is(index, "show") || outline.is(index, "hide") {
                let mut names = BTreeSet::new();
                let is_shown = outline.is(index, "show");
                while index + 1 < end && !matches!(outline.word(index + 1), "show" | "hide") {
                    index += 1;
                    names.insert(outline.word(index).to_owned());
                }
                match is_shown {
                    true => import.shown = Some(names),
                    false => import.hidden.extend(names),
                }
            } else if outline.is(index, "(") {
                index = outline.other(index);
            }
            index += 1;
        }
        for target in targets {
            match word {
                "export" => unit.exports.push(target),
                "part" => unit.parts.push(target),
                _ => unit.imports.push(Import {
                    target,
                    prefix: import.prefix.clone(),
                    shown: import.shown.clone(),
                    hidden: import.hidden.clone(),
                }),
            }
        }
    }
    Some(())
}

/// What a file has from an import whose file isn't in the checkout. No package is
/// called so.
const MISSING: &str = "?";
/// Functions of libraries whose names many others have too. They only connect to
/// something, which is told by its address.
const ANYONES: &[&str] = &["delete", "get", "head", "patch", "post", "put", "read"];
/// Packages for tests that have a `verify` of their own.
const MOCKS: &[&str] = &["mockito", "mocktail"];
/// Packages that bring no name of a library in the tables. Most others that are called
/// `flutter_…` are not of Flutter.
const NOTHING: &[&str] = &[
    "flutter",
    "flutter_driver",
    "flutter_localizations",
    "flutter_test",
    "flutter_web_plugins",
];
const FROM_MISSING: &str = "uses a name of a library through a file that is not here";

struct Project<'a> {
    units: &'a [Unit],
    packages: &'a BTreeMap<String, String>,
    by_path: HashMap<&'a str, usize>,
    /// The packages that each file passes on.
    passed: Vec<BTreeSet<&'static str>>,
}

impl Project<'_> {
    fn file(&self, target: &Target) -> Option<usize> {
        match target {
            Target::File(path) => self.by_path.get(&**path).copied(),
            Target::Package(name, path) => {
                let folder = self.packages.get(name)?;
                let path = match &**folder {
                    "" => format!("lib/{path}"),
                    folder => format!("{folder}/lib/{path}"),
                };
                self.by_path.get(&*path).copied()
            }
        }
    }

    /// The packages that something brings without the files of the checkout.
    fn itself(&self, target: &Target) -> Option<&'static str> {
        match target {
            // `package:flutter/../else/b.dart`
            Target::Package(_, path) if path == OUTSIDE => Some(MISSING),
            // Also when the checkout has it: a copy is still that package.
            Target::Package(name, _) => row_package(name).or_else(|| {
                let is_known = name.starts_with("dart:")
                    || NOTHING.contains(&&**name)
                    || MOCKS.contains(&&**name);
                (!is_known && self.file(target).is_none()).then_some(MISSING)
            }),
            Target::File(_) => self.file(target).is_none().then_some(MISSING),
        }
    }

    /// Finds what each file passes on. That goes from a file to all that export
    /// it, once for each package.
    fn pass_on(&mut self) {
        let mut exported_by: Vec<Vec<usize>> = vec![Vec::new(); self.units.len()];
        let mut waiting = Vec::new();
        for (index, unit) in self.units.iter().enumerate() {
            for export in &unit.exports {
                waiting.extend(self.itself(export).map(|package| (index, package)));
                if let Some(file) = self.file(export) {
                    exported_by[file].push(index);
                }
            }
        }
        self.passed = vec![BTreeSet::new(); self.units.len()];
        while let Some((file, package)) = waiting.pop() {
            if self.passed[file].insert(package) {
                waiting.extend(exported_by[file].iter().map(|by| (*by, package)));
            }
        }
    }

    /// The packages that come with this one.
    fn reached(&self, target: &Target) -> BTreeSet<&'static str> {
        let file = self.file(target);
        let mut all = file.map_or_else(BTreeSet::new, |file| self.passed[file].clone());
        all.extend(self.itself(target));
        all
    }
}

pub(in crate::crypto) fn finish(into: &mut Cryptography) {
    let mut later = std::mem::take(&mut into.dart);
    // What a file has can come in any order.
    later.units.sort_by(|a, b| a.path.cmp(&b.path));
    let mut uses: Vec<Vec<Pending>> = Vec::new();
    for unit in &mut later.units {
        uses.push(std::mem::take(&mut unit.uses));
    }
    let units = &later.units;
    let paths = units.iter().map(|unit| &*unit.path);
    let mut project = Project {
        units,
        packages: &later.packages,
        by_path: paths.zip(0..).collect(),
        passed: Vec::new(),
    };
    project.pass_on();
    // The file that each belongs to, by itself or by the name of the library.
    let mut names: HashMap<&str, usize> = HashMap::new();
    let mut owners: Vec<usize> = (0..units.len()).collect();
    for (index, unit) in units.iter().enumerate() {
        if let Some(library) = &unit.library {
            names.entry(library).or_insert(index);
        }
        for part in &unit.parts {
            if let Some(part) = project.file(part) {
                owners[part] = index;
            }
        }
    }
    for (index, unit) in units.iter().enumerate() {
        let by_file = unit.part_of.as_ref().and_then(|it| project.file(it));
        let by_name = unit.part_of_name.as_ref();
        let by_name = by_name.and_then(|name| names.get(&**name)).copied();
        if owners[index] == index {
            owners[index] = by_file.or(by_name).unwrap_or(index);
        }
    }
    let mut declared: HashMap<usize, BTreeSet<&str>> = HashMap::new();
    for (index, unit) in units.iter().enumerate() {
        declared
            .entry(owners[index])
            .or_default()
            .extend(&unit.declared);
    }
    let words = count_words(units.iter().map(|unit| &unit.words));
    // What a name of a missing file can't be taken for: the program has it.
    let everywhere: HashSet<&str> = units.iter().flat_map(|it| &it.declared).copied().collect();
    let mut unknown: BTreeMap<&str, &str> = BTreeMap::new();
    for (index, uses) in uses.into_iter().enumerate() {
        let unit = &units[index];
        let is_part = unit.part_of.is_some() || unit.part_of_name.is_some();
        let is_alone = is_part && owners[index] == index;
        for name in unit
            .imports
            .iter()
            .map(|import| &import.target)
            .chain(&unit.exports)
        {
            if let Target::Package(name, _) = name {
                if is_unknown(name) && !later.packages.contains_key(name) {
                    unknown.entry(name).or_insert(&unit.path);
                }
            }
        }
        let owner = &units[owners[index]];
        let mut seen = Vec::new();
        // A part can have imports of its own.
        let own = (owners[index] != index).then_some(unit);
        for import in own
            .into_iter()
            .chain([owner])
            .flat_map(|unit| &unit.imports)
        {
            seen.push((import, project.reached(&import.target)));
        }
        // Several packages can have a name, and only one of them is meant.
        let mut found: HashSet<(Option<u32>, &str)> = HashSet::new();
        let mut waiting: BTreeSet<(Option<u32>, &str)> = BTreeSet::new();
        for one in uses {
            if one.other_name.is_some_and(|name| words[&name] < 2) {
                continue;
            }
            let brings = |import: &Import| {
                let shown = import.shown.as_ref();
                import.prefix == one.prefix
                    && shown.is_none_or(|shown| shown.contains(one.name))
                    && !import.hidden.contains(one.name)
            };
            let has = |package: &str| {
                seen.iter().any(|(import, packages)| {
                    packages.contains(package) && (one.is_method || brings(import))
                })
            };
            let has_mocks = || {
                let is_mock = |target: &Target| matches!(target, Target::Package(name, _) if MOCKS.contains(&&**name));
                seen.iter()
                    .any(|(import, _)| is_mock(&import.target) && brings(import))
            };
            let is_seen = has(one.package);
            let is_own = one.prefix.is_empty()
                && declared
                    .get(&owners[index])
                    .is_some_and(|all| all.contains(one.name));
            if is_seen && !is_own {
                found.insert((one.place.line, one.name));
                told(into, one, &later.constants);
                continue;
            }
            let is_known = everywhere.contains(one.name)
                || ANYONES.contains(&one.name)
                || one.name == "verify" && has_mocks()
                // This one has a type with that name, which is no use of it.
                || one.name == "Digest" && has(CRYPTO);
            if !one.is_method && !is_known && (is_alone || has(MISSING)) {
                waiting.insert((one.place.line, one.name));
            }
        }
        if waiting.iter().any(|one| !found.contains(one)) {
            into.missed(&unit.path, FROM_MISSING);
        }
    }
    let first = unknown.values().min().copied();
    if let Some(first) = first {
        let mut names: Vec<_> = unknown.keys().map(|name| shortened(name, 64)).collect();
        let more = names.len() > MAX_NAMED;
        names.truncate(MAX_NAMED);
        let (names, more) = (names.join(", "), if more { " and others" } else { "" });
        let reason = format!("uses Dart packages whose cryptography is not known: {names}{more}");
        into.missed(first, reason);
    }
}

fn is_unknown(package: &str) -> bool {
    row_package(package).is_none()
        && !package.starts_with("dart:")
        && HINTS.iter().any(|hint| package.contains(hint))
        && !HARMLESS.iter().any(|name| package.contains(name))
}

/// How many texts are told that constants with one name have.
const MAX_CONSTANTS: usize = 64;

/// Looks up what other files say, and reports it.
fn told(into: &mut Cryptography, one: Pending, constants: &HashMap<String, BTreeSet<String>>) {
    let Pending {
        mut found, place, ..
    } = one;
    if found.is_address {
        let mut address = Address::default();
        for name in std::mem::take(&mut found.others) {
            match constants.get(&name) {
                Some(known) => {
                    address.is_open |= known.len() > MAX_CONSTANTS;
                    known.iter().for_each(|text| address.add(Address::of(text)));
                }
                None => address.is_open = true,
            }
        }
        let told = address.found();
        found.algorithms.extend(told.algorithms);
        found.reason = found.reason.or(told.reason);
    }
    for name in std::mem::take(&mut found.others) {
        let known = constants.get(&name).cloned();
        match (known, found.read) {
            (Some(known), Some(read)) => {
                let texts = Texts {
                    open: known.len() > MAX_CONSTANTS,
                    known: known.into_iter().take(MAX_CONSTANTS).collect(),
                    ..Texts::default()
                };
                found.texts(texts, read);
            }
            _ => found.is_open = true,
        }
    }
    settle(into, &found, place);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_name_in_the_table_is_a_known_one() {
        let count = |spec: &str| uses::algorithms(spec).count() == spec.split(' ').count();
        for (package, name, is) in TABLE {
            let specs: Vec<&str> = match is {
                Plain(spec) | For(spec, _) | Sized(spec, _) => vec![spec],
                Picked(_, names, default) => names.iter().map(|it| it.1).chain(*default).collect(),
                _ => Vec::new(),
            };
            for spec in specs {
                assert!(count(spec), "{package}.{name}: {spec}");
            }
        }
        for (name, spec) in JOSE {
            assert!(count(spec), "{name}: {spec}");
        }
    }
}
