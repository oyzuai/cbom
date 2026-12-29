//! What the names of Python's cryptography libraries stand for. A path is the
//! one a program imports it by, with `()` behind what a call gives.
//!
//! A name of one of these libraries that isn't here is reported as not known,
//! so what asks for nothing has to be listed too.

use super::super::algorithms::{curve, hash, hmac, named, Algorithm};
use std::{
    collections::{HashMap, HashSet},
    sync::LazyLock,
};

/// An argument by its place and its name.
#[derive(Clone, Copy, Debug)]
pub(super) struct Arg(pub usize, pub &'static str);

#[derive(Clone, Copy, Debug)]
pub(super) enum Means {
    /// Asks for no algorithm.
    Quiet,
    Oqs(&'static str),
    Is(&'static str),
    /// Stands for all of these at once.
    All(&'static [&'static str]),
    /// The class of a key: shows that the program knows such keys.
    Type(&'static str),
    /// The hash that an argument names.
    Hash(Arg, Option<&'static str>),
    Hmac(Arg, Option<&'static str>),
    /// A key derivation with the hash that it is built on.
    Kdf(&'static str, Arg, Option<&'static str>),
    /// With its size in bits as an argument.
    Sized(&'static str, Arg),
    /// With the size of its key.
    Keyed(&'static str, Arg),
    /// With a curve as an argument, by name or class.
    OnCurve(&'static str, Arg, Option<&'static str>),
    /// A cipher and its mode as arguments: `Cipher(AES(key), CBC(iv))`.
    Cipher,
    /// `AES.new(key, AES.MODE_GCM)`
    WithMode(&'static str),
    /// A signature with the kind of key that it is given.
    SignsWith(Arg),
    SignatureHash(&'static str, Option<Arg>),
    /// PKCS #1 v1.5, which is for signatures and for encryption.
    Pkcs1,
    /// Names of the JOSE standards, as a text or a list of them.
    Jose(Arg, Option<&'static str>),
    /// The same in the header of a token.
    Header,
    /// Password schemes by the names of passlib.
    Schemes(Arg),
    /// An algorithm by its name in the JOSE standards, as a name in Python.
    Named,
    Tls(Option<&'static str>),
    Ssh,
}
use Means::*;

/// `@` stands for `cryptography.hazmat.primitives.`, and `$` for the two names
/// that PyCryptodome has.
const ROWS: &[(&str, Means)] = &[
    ("oqs.KeyEncapsulation", Oqs("OQS_KEM")),
    ("oqs.Signature", Oqs("OQS_SIG")),
    ("oqs.StatefulSignature", Oqs("OQS_SIG_STFL")),
    // Python's own.
    ("hashlib.new", Hash(Arg(0, "name"), None)),
    ("hashlib.file_digest", Hash(Arg(1, "digest"), None)),
    ("hashlib.scrypt", Is("scrypt")),
    (
        "hashlib.pbkdf2_hmac",
        Kdf("PBKDF2", Arg(0, "hash_name"), None),
    ),
    ("hashlib.algorithms_available", Quiet),
    ("hashlib.algorithms_guaranteed", Quiet),
    ("hashlib.algorithms", Quiet),
    ("hashlib._Hash", Quiet),
    ("hashlib._hashlib", Quiet),
    ("_hashlib.HASH", Quiet),
    ("_hashlib.new", Hash(Arg(0, "name"), None)),
    ("_hashlib.hmac_digest", Hmac(Arg(2, "digest"), None)),
    ("_hashlib.hmac_new", Hmac(Arg(2, "digestmod"), None)),
    (
        "_hashlib.pbkdf2_hmac",
        Kdf("PBKDF2", Arg(0, "hash_name"), None),
    ),
    ("_hashlib.scrypt", Is("scrypt")),
    ("_hashlib.HMAC", Quiet),
    ("_hashlib.HASHXOF", Quiet),
    ("_hashlib.get_fips_mode", Quiet),
    ("_hashlib.openssl_md_meth_names", Quiet),
    ("_hashlib.compare_digest", Quiet),
    ("hmac.new", Hmac(Arg(2, "digestmod"), Some("md5"))),
    ("hmac.HMAC", Hmac(Arg(2, "digestmod"), Some("md5"))),
    ("hmac.digest", Hmac(Arg(2, "digest"), None)),
    ("hmac.compare_digest", Quiet),
    ("hmac.digest_size", Quiet),
    ("hmac.trans_5C", Quiet),
    ("hmac.trans_36", Quiet),
    ("secrets", Quiet),
    ("uuid.uuid3", Is("MD5")),
    ("uuid.uuid5", Is("SHA-1")),
    ("ssl", Quiet),
    ("_ssl", Quiet),
    ("_ssl._SSLContext", Tls(None)),
    ("ssl.create_default_context", Tls(None)),
    ("ssl._create_unverified_context", Tls(None)),
    ("ssl._create_stdlib_context", Tls(None)),
    ("ssl.SSLContext", Tls(None)),
    ("ssl.wrap_socket", Tls(None)),
    ("ssl.get_server_certificate", Tls(None)),
    ("ssl.PROTOCOL_SSLv3", Tls(Some("SSL 3.0"))),
    ("ssl.PROTOCOL_TLSv1", Tls(Some("1.0"))),
    ("ssl.PROTOCOL_TLSv1_1", Tls(Some("1.1"))),
    ("ssl.PROTOCOL_TLSv1_2", Tls(Some("1.2"))),
    ("ssl.TLSVersion.SSLv3", Tls(Some("SSL 3.0"))),
    ("ssl.TLSVersion.TLSv1", Tls(Some("1.0"))),
    ("ssl.TLSVersion.TLSv1_1", Tls(Some("1.1"))),
    ("ssl.TLSVersion.TLSv1_2", Tls(Some("1.2"))),
    ("ssl.TLSVersion.TLSv1_3", Tls(Some("1.3"))),
    ("http.client.HTTPSConnection", Tls(None)),
    ("urllib3.HTTPSConnectionPool", Tls(None)),
    ("urllib3.connectionpool.HTTPSConnectionPool", Tls(None)),
    ("urllib3.connection.HTTPSConnection", Tls(None)),
    ("urllib3.util.ssl_", Quiet),
    ("urllib3.util.ssl_.create_urllib3_context", Tls(None)),
    ("urllib3.util.ssl_.ssl_wrap_socket", Tls(None)),
    ("urllib3.util.create_urllib3_context", Tls(None)),
    ("urllib3.util.ssl_wrap_socket", Tls(None)),
    ("backports.ssl_match_hostname", Quiet),
    ("truststore", Quiet),
    ("truststore.SSLContext", Tls(None)),
    ("http.server.HTTPSServer", Tls(None)),
    ("http.server.ThreadingHTTPSServer", Tls(None)),
    ("urllib.request.HTTPSHandler", Tls(None)),
    ("smtplib.SMTP_SSL", Tls(None)),
    ("smtplib.SMTP().starttls", Tls(None)),
    ("imaplib.IMAP4_SSL", Tls(None)),
    ("imaplib.IMAP4().starttls", Tls(None)),
    ("poplib.POP3_SSL", Tls(None)),
    ("poplib.POP3().stls", Tls(None)),
    ("ftplib.FTP_TLS", Tls(None)),
    // cryptography
    ("cryptography.exceptions", Quiet),
    ("cryptography.utils", Quiet),
    ("cryptography.hazmat.backends", Quiet),
    ("@constant_time", Quiet),
    ("@padding", Quiet),
    ("@serialization", Quiet),
    ("@twofactor", Quiet),
    ("@ciphers.modes", Quiet),
    ("cryptography.hazmat.decrepit.ciphers.modes", Quiet),
    ("@ciphers.BlockCipherAlgorithm", Quiet),
    ("@ciphers.CipherContext", Quiet),
    ("@ciphers.CipherAlgorithm", Quiet),
    ("@ciphers.AEADEncryptionContext", Quiet),
    ("@ciphers.AEADDecryptionContext", Quiet),
    ("@asymmetric.types", Quiet),
    ("@asymmetric.utils", Quiet),
    ("@asymmetric.padding.AsymmetricPadding", Quiet),
    ("@asymmetric.padding.MGF1", Quiet),
    ("@asymmetric.padding.calculate_max_pss_salt_length", Quiet),
    ("@kdf.KeyDerivationFunction", Quiet),
    ("@kdf.kbkdf.Mode", Quiet),
    ("@kdf.kbkdf.CounterLocation", Quiet),
    ("cryptography.fernet.MultiFernet", Quiet),
    (
        "cryptography.fernet.Fernet",
        All(&["AES-CBC-128", "HMAC-SHA-256"]),
    ),
    ("cryptography.fernet.Fernet.generate_key", Quiet),
    ("cryptography.x509", Quiet),
    ("@ciphers.Cipher", Cipher),
    ("@ciphers.base.Cipher", Cipher),
    ("@ciphers.aead.AESGCM", Keyed("AES-GCM", Arg(0, "key"))),
    (
        "@ciphers.aead.AESGCM.generate_key",
        Sized("AES-GCM", Arg(0, "bit_length")),
    ),
    ("@ciphers.aead.AESCCM", Keyed("AES-CCM", Arg(0, "key"))),
    (
        "@ciphers.aead.AESCCM.generate_key",
        Sized("AES-CCM", Arg(0, "bit_length")),
    ),
    (
        "@ciphers.aead.AESGCMSIV",
        Keyed("AES-GCM-SIV", Arg(0, "key")),
    ),
    (
        "@ciphers.aead.AESGCMSIV.generate_key",
        Sized("AES-GCM-SIV", Arg(0, "bit_length")),
    ),
    ("@ciphers.aead.AESOCB3", Keyed("AES-OCB", Arg(0, "key"))),
    (
        "@ciphers.aead.AESOCB3.generate_key",
        Sized("AES-OCB", Arg(0, "bit_length")),
    ),
    ("@ciphers.aead.AESSIV", Is("AES-SIV")),
    ("@ciphers.aead.ChaCha20Poly1305", Is("ChaCha20-Poly1305")),
    ("@cmac.CMAC", Is("CMAC")),
    ("@hmac.HMAC", Hmac(Arg(1, "algorithm"), None)),
    ("@poly1305.Poly1305", Is("Poly1305")),
    (
        "@keywrap.aes_key_wrap",
        Keyed("AES-KW", Arg(0, "wrapping_key")),
    ),
    (
        "@keywrap.aes_key_unwrap",
        Keyed("AES-KW", Arg(0, "wrapping_key")),
    ),
    (
        "@keywrap.aes_key_wrap_with_padding",
        Keyed("AES-KW", Arg(0, "wrapping_key")),
    ),
    (
        "@keywrap.aes_key_unwrap_with_padding",
        Keyed("AES-KW", Arg(0, "wrapping_key")),
    ),
    ("@hpke", Is("HPKE")),
    ("@kdf.argon2", Is("Argon2")),
    (
        "@kdf.concatkdf.ConcatKDFHash",
        Hash(Arg(0, "algorithm"), None),
    ),
    (
        "@kdf.concatkdf.ConcatKDFHMAC",
        Hmac(Arg(0, "algorithm"), None),
    ),
    ("@kdf.hkdf.HKDF", Kdf("HKDF", Arg(0, "algorithm"), None)),
    (
        "@kdf.hkdf.HKDFExpand",
        Kdf("HKDF", Arg(0, "algorithm"), None),
    ),
    ("@kdf.kbkdf.KBKDFHMAC", Hmac(Arg(0, "algorithm"), None)),
    ("@kdf.kbkdf.KBKDFCMAC", Is("CMAC")),
    (
        "@kdf.pbkdf2.PBKDF2HMAC",
        Kdf("PBKDF2", Arg(0, "algorithm"), None),
    ),
    ("@kdf.scrypt.Scrypt", Is("scrypt")),
    ("@kdf.x963kdf.X963KDF", Hash(Arg(0, "algorithm"), None)),
    ("@serialization.BestAvailableEncryption", Is("PBES2")),
    ("@twofactor.hotp.HOTP", Hmac(Arg(2, "algorithm"), None)),
    ("@twofactor.totp.TOTP", Hmac(Arg(2, "algorithm"), None)),
    (
        "@asymmetric.rsa.generate_private_key",
        Sized("RSA", Arg(1, "key_size")),
    ),
    ("@asymmetric.rsa", Type("RSA")),
    (
        "@asymmetric.dsa.generate_private_key",
        Sized("DSA", Arg(0, "key_size")),
    ),
    (
        "@asymmetric.dsa.generate_parameters",
        Sized("DSA", Arg(0, "key_size")),
    ),
    ("@asymmetric.dsa", Type("DSA")),
    (
        "@asymmetric.dh.generate_parameters",
        Sized("DH", Arg(1, "key_size")),
    ),
    ("@asymmetric.dh", Is("DH")),
    (
        "@asymmetric.ec.generate_private_key",
        OnCurve("EC", Arg(0, "curve"), None),
    ),
    (
        "@asymmetric.ec.derive_private_key",
        OnCurve("EC", Arg(1, "curve"), None),
    ),
    (
        "@asymmetric.ec.ECDSA",
        SignatureHash("ECDSA", Some(Arg(0, "algorithm"))),
    ),
    ("@asymmetric.ec.ECDH", Is("ECDH")),
    ("@asymmetric.ec", Type("EC")),
    ("@asymmetric.ec.EllipticCurveOID", Quiet),
    ("@asymmetric.ec.get_curve_for_oid", Quiet),
    ("@asymmetric.ed25519", Is("Ed25519")),
    ("@asymmetric.ed448", Is("Ed448")),
    ("@asymmetric.x25519", Is("X25519")),
    ("@asymmetric.x448", Is("X448")),
    ("@asymmetric.mldsa.MLDSA44PrivateKey", Is("ML-DSA-44")),
    ("@asymmetric.mldsa.MLDSA44PublicKey", Is("ML-DSA-44")),
    ("@asymmetric.mldsa.MLDSA65PrivateKey", Is("ML-DSA-65")),
    ("@asymmetric.mldsa.MLDSA65PublicKey", Is("ML-DSA-65")),
    ("@asymmetric.mldsa.MLDSA87PrivateKey", Is("ML-DSA-87")),
    ("@asymmetric.mldsa.MLDSA87PublicKey", Is("ML-DSA-87")),
    ("@asymmetric.mlkem.MLKEM768PrivateKey", Is("ML-KEM-768")),
    ("@asymmetric.mlkem.MLKEM768PublicKey", Is("ML-KEM-768")),
    ("@asymmetric.mlkem.MLKEM1024PrivateKey", Is("ML-KEM-1024")),
    ("@asymmetric.mlkem.MLKEM1024PublicKey", Is("ML-KEM-1024")),
    ("@asymmetric.padding.PKCS1v15", Pkcs1),
    ("@asymmetric.padding.OAEP", Is("RSAES-OAEP")),
    ("@asymmetric.padding.PSS", Is("RSASSA-PSS")),
    ("@asymmetric.padding.PSS.MAX_LENGTH", Quiet),
    ("@asymmetric.padding.PSS.DIGEST_LENGTH", Quiet),
    ("@asymmetric.padding.PSS.AUTO", Quiet),
    // PyCryptodome
    ("$.Random", Quiet),
    ("$.Util", Quiet),
    ("$.IO", Quiet),
    ("$.Math", Quiet),
    ("$.Cipher.AES.new", WithMode("AES")),
    ("$.Cipher.DES.new", WithMode("DES")),
    ("$.Cipher.DES3.new", WithMode("3DES")),
    ("$.Cipher.DES3.adjust_key_parity", Quiet),
    ("$.Cipher.ARC2.new", WithMode("RC2")),
    ("$.Cipher.Blowfish.new", WithMode("Blowfish")),
    ("$.Cipher.CAST.new", WithMode("CAST5")),
    ("$.Cipher.ARC4.ARC4Cipher", Keyed("RC4", Arg(0, "key"))),
    ("$.Cipher.ARC4.new", Keyed("RC4", Arg(0, "key"))),
    ("$.Cipher.ChaCha20.new", Is("ChaCha20")),
    ("$.Cipher.ChaCha20_Poly1305.new", Is("ChaCha20-Poly1305")),
    ("$.Cipher.Salsa20.new", Is("Salsa20")),
    ("$.Cipher.PKCS1_OAEP.new", Is("RSAES-OAEP")),
    ("$.Cipher.PKCS1_v1_5.new", Is("RSAES-PKCS1")),
    ("$.Hash.new", Quiet),
    ("$.Hash.CMAC", Is("CMAC")),
    ("$.Hash.HMAC.new", Hmac(Arg(2, "digestmod"), Some("md5"))),
    ("$.Hash.Poly1305.new", Is("Poly1305")),
    ("$.Hash.keccak.new", Is("Keccak-256")),
    (
        "$.Protocol.KDF.PBKDF1",
        Kdf("PBKDF1", Arg(4, "hashAlgo"), Some("sha1")),
    ),
    (
        "$.Protocol.KDF.PBKDF2",
        Kdf("PBKDF2", Arg(5, "hmac_hash_module"), Some("sha1")),
    ),
    ("$.Protocol.KDF.HKDF", Kdf("HKDF", Arg(3, "hashmod"), None)),
    ("$.Protocol.KDF.scrypt", Is("scrypt")),
    ("$.Protocol.KDF.bcrypt", Is("bcrypt")),
    ("$.Protocol.KDF.bcrypt_check", Is("bcrypt")),
    ("$.Protocol.DH.key_agreement", Is("ECDH")),
    ("$.Protocol.HPKE", Is("HPKE")),
    ("$.PublicKey.RSA.generate", Sized("RSA", Arg(0, "bits"))),
    ("$.PublicKey.RSA", Is("RSA")),
    ("$.PublicKey.DSA.generate", Sized("DSA", Arg(0, "bits"))),
    ("$.PublicKey.DSA", Is("DSA")),
    ("$.PublicKey.ElGamal", Is("ElGamal")),
    (
        "$.PublicKey.ECC.generate",
        OnCurve("EC", Arg(9, "curve"), None),
    ),
    ("$.PublicKey.ECC", Is("EC")),
    ("$.Signature.DSS.new", SignsWith(Arg(0, "key"))),
    ("$.Signature.pkcs1_15.new", Is("RSASSA-PKCS1")),
    ("$.Signature.PKCS1_v1_5.new", Is("RSASSA-PKCS1")),
    ("$.Signature.pss.new", Is("RSASSA-PSS")),
    ("$.Signature.PKCS1_PSS.new", Is("RSASSA-PSS")),
    ("$.Signature.eddsa", Is("EdDSA")),
    // PyNaCl
    ("nacl.utils", Quiet),
    ("nacl.encoding", Quiet),
    ("nacl.exceptions", Quiet),
    ("nacl.secret.SecretBox", Is("XSalsa20-Poly1305")),
    ("nacl.secret.Aead", Is("XChaCha20-Poly1305")),
    ("nacl.public.Box", All(&["X25519", "XSalsa20-Poly1305"])),
    (
        "nacl.public.SealedBox",
        All(&["X25519", "XSalsa20-Poly1305"]),
    ),
    ("nacl.public.PrivateKey", Is("X25519")),
    ("nacl.public.PublicKey", Is("X25519")),
    ("nacl.public.EncryptedMessage", Quiet),
    ("nacl.signing", Is("Ed25519")),
    ("nacl.signing.SignedMessage", Quiet),
    ("nacl.hash.blake2b", Is("BLAKE2b")),
    ("nacl.hash.generichash", Is("BLAKE2b")),
    ("nacl.hash.sha256", Is("SHA-256")),
    ("nacl.hash.sha512", Is("SHA-512")),
    ("nacl.hashlib.blake2b", Is("BLAKE2b")),
    ("nacl.hashlib.scrypt", Is("scrypt")),
    ("nacl.pwhash", Is("Argon2")),
    ("nacl.pwhash.scrypt", Is("scrypt")),
    ("nacl.pwhash.kdf_scryptsalsa208sha256", Is("scrypt")),
    ("nacl.pwhash.scryptsalsa208sha256_str", Is("scrypt")),
    ("nacl.pwhash.verify_scryptsalsa208sha256", Is("scrypt")),
    // Passwords
    ("bcrypt.hashpw", Is("bcrypt")),
    ("bcrypt.checkpw", Is("bcrypt")),
    ("bcrypt.gensalt", Is("bcrypt")),
    ("bcrypt.kdf", Is("bcrypt")),
    ("argon2", Quiet),
    ("argon2.PasswordHasher", Is("Argon2")),
    ("argon2.hash_password", Is("Argon2")),
    ("argon2.hash_password_raw", Is("Argon2")),
    ("argon2.verify_password", Is("Argon2")),
    ("argon2.low_level.hash_secret", Is("Argon2")),
    ("argon2.low_level.hash_secret_raw", Is("Argon2")),
    ("argon2.low_level.verify_secret", Is("Argon2")),
    ("argon2.low_level.core", Is("Argon2")),
    ("passlib.context.CryptContext", Schemes(Arg(0, "schemes"))),
    (
        "passlib.context.LazyCryptContext",
        Schemes(Arg(0, "schemes")),
    ),
    ("passlib.exc", Quiet),
    ("passlib.pwd", Quiet),
    ("passlib.utils", Quiet),
    ("passlib.totp", Hmac(Arg(9, "alg"), Some("sha1"))),
    ("werkzeug.security.safe_join", Quiet),
    // Tokens
    ("jwt", Quiet),
    ("jwt.encode", Jose(Arg(2, "algorithm"), Some("HS256"))),
    ("jwt.decode", Jose(Arg(2, "algorithms"), None)),
    ("jwt.decode_complete", Jose(Arg(2, "algorithms"), None)),
    (
        "jwt.PyJWT().encode",
        Jose(Arg(2, "algorithm"), Some("HS256")),
    ),
    ("jwt.PyJWT().decode", Jose(Arg(2, "algorithms"), None)),
    (
        "jwt.PyJWT().decode_complete",
        Jose(Arg(2, "algorithms"), None),
    ),
    (
        "jwt.PyJWS().encode",
        Jose(Arg(2, "algorithm"), Some("HS256")),
    ),
    ("jwt.PyJWS().decode", Jose(Arg(2, "algorithms"), None)),
    (
        "jwt.api_jwt.encode",
        Jose(Arg(2, "algorithm"), Some("HS256")),
    ),
    ("jwt.api_jwt.decode", Jose(Arg(2, "algorithms"), None)),
    (
        "jwt.api_jws.encode",
        Jose(Arg(2, "algorithm"), Some("HS256")),
    ),
    ("jwt.api_jws.decode", Jose(Arg(2, "algorithms"), None)),
    (
        "jwt.algorithms.HMACAlgorithm",
        Hmac(Arg(0, "hash_alg"), None),
    ),
    ("jwt.algorithms.RSAAlgorithm", Is("RSASSA-PKCS1")),
    ("jwt.algorithms.RSAAlgorithm.from_jwk", Is("RSA")),
    ("jwt.algorithms.RSAAlgorithm.to_jwk", Is("RSA")),
    ("jwt.algorithms.RSAPSSAlgorithm", Is("RSASSA-PSS")),
    ("jwt.algorithms.ECAlgorithm", Is("ECDSA")),
    ("jwt.algorithms.OKPAlgorithm", Is("EdDSA")),
    ("jose", Quiet),
    ("jose.jwt.encode", Jose(Arg(2, "algorithm"), Some("HS256"))),
    ("jose.jwt.decode", Jose(Arg(2, "algorithms"), None)),
    ("jose.jws.sign", Jose(Arg(3, "algorithm"), Some("HS256"))),
    ("jose.jws.verify", Jose(Arg(2, "algorithms"), None)),
    (
        "jose.jwe.encrypt",
        Jose(Arg(2, "encryption"), Some("A256GCM")),
    ),
    ("jose.jwk.construct", Jose(Arg(1, "algorithm"), None)),
    ("jwcrypto.common", Quiet),
    ("jwcrypto.jwk", Quiet),
    ("jwcrypto.jwt.JWT", Header),
    ("jwcrypto.jws.JWS().add_signature", Header),
    ("jwcrypto.jws.JWS", Quiet),
    ("jwcrypto.jwe.JWE", Header),
    ("authlib.common", Quiet),
    ("authlib.integrations", Quiet),
    ("authlib.oauth2", Quiet),
    ("authlib.oidc", Quiet),
    ("authlib.jose.errors", Quiet),
    ("authlib.jose.jwt.encode", Header),
    (
        "authlib.jose.JsonWebToken",
        Jose(Arg(0, "algorithms"), None),
    ),
    (
        "authlib.jose.JsonWebSignature",
        Jose(Arg(0, "algorithms"), None),
    ),
    ("joserfc.errors", Quiet),
    ("joserfc.jwk", Quiet),
    ("joserfc.jwt.encode", Header),
    ("joserfc.jwt.decode", Jose(Arg(2, "algorithms"), None)),
    ("joserfc.jws.serialize_compact", Header),
    ("joserfc.jwe.encrypt_compact", Header),
    ("itsdangerous", Quiet),
    (
        "itsdangerous.Signer",
        Hmac(Arg(4, "digest_method"), Some("sha1")),
    ),
    (
        "itsdangerous.TimestampSigner",
        Hmac(Arg(4, "digest_method"), Some("sha1")),
    ),
    ("itsdangerous.Serializer", Is("HMAC-SHA-1")),
    ("itsdangerous.TimedSerializer", Is("HMAC-SHA-1")),
    ("itsdangerous.URLSafeSerializer", Is("HMAC-SHA-1")),
    ("itsdangerous.URLSafeTimedSerializer", Is("HMAC-SHA-1")),
    ("pyotp", Quiet),
    ("pyotp.TOTP", Hmac(Arg(2, "digest"), Some("sha1"))),
    ("pyotp.HOTP", Hmac(Arg(2, "digest"), Some("sha1"))),
    ("django.utils.crypto.get_random_string", Quiet),
    ("django.utils.crypto.constant_time_compare", Quiet),
    (
        "django.utils.crypto.salted_hmac",
        Hmac(Arg(9, "algorithm"), Some("sha1")),
    ),
    (
        "django.utils.crypto.pbkdf2",
        Kdf("PBKDF2", Arg(4, "digest"), Some("sha256")),
    ),
    // SSH and TLS
    ("paramiko", Quiet),
    ("paramiko.SSHClient", Ssh),
    ("paramiko.Transport", Ssh),
    ("paramiko.client.SSHClient", Ssh),
    ("paramiko.transport.Transport", Ssh),
    ("paramiko.RSAKey", Is("RSA")),
    ("paramiko.RSAKey.generate", Sized("RSA", Arg(0, "bits"))),
    ("paramiko.DSSKey", Is("DSA")),
    ("paramiko.ECDSAKey", Is("ECDSA")),
    ("paramiko.Ed25519Key", Is("Ed25519")),
    ("asyncssh.connect", Ssh),
    ("asyncssh.listen", Ssh),
    ("asyncssh.create_server", Ssh),
    ("OpenSSL", Quiet),
    ("OpenSSL.SSL.Context", Tls(None)),
    ("OpenSSL.SSL.TLSv1_METHOD", Tls(Some("1.0"))),
    ("OpenSSL.SSL.TLSv1_1_METHOD", Tls(Some("1.1"))),
    ("OpenSSL.SSL.TLSv1_2_METHOD", Tls(Some("1.2"))),
    ("OpenSSL.SSL.SSLv3_METHOD", Tls(Some("SSL 3.0"))),
    (
        "OpenSSL.crypto.PKey().generate_key",
        Sized("RSA", Arg(1, "bits")),
    ),
    ("OpenSSL.crypto.X509().sign", Hash(Arg(1, "digest"), None)),
    (
        "OpenSSL.crypto.X509Req().sign",
        Hash(Arg(1, "digest"), None),
    ),
    (
        "OpenSSL.crypto.X509().digest",
        Hash(Arg(0, "digest_name"), None),
    ),
    ("OpenSSL.crypto.sign", Hash(Arg(2, "digest"), None)),
    ("OpenSSL.crypto.verify", Hash(Arg(3, "digest"), None)),
    // One algorithm each
    ("rsa.newkeys", Sized("RSA", Arg(0, "nbits"))),
    ("rsa.encrypt", Is("RSAES-PKCS1")),
    ("rsa.decrypt", Is("RSAES-PKCS1")),
    ("rsa.sign", Is("RSASSA-PKCS1")),
    ("rsa.verify", Is("RSASSA-PKCS1")),
    ("rsa.compute_hash", Hash(Arg(1, "method_name"), None)),
    ("rsa.PublicKey", Is("RSA")),
    ("rsa.PrivateKey", Is("RSA")),
    ("rsa.key", Is("RSA")),
    ("rsa.pem", Quiet),
    ("rsa.pkcs1", Is("RSAES-PKCS1")),
    (
        "rsa.sign",
        SignatureHash("RSASSA-PKCS1", Some(Arg(2, "hash_method"))),
    ),
    (
        "rsa.sign_hash",
        SignatureHash("RSASSA-PKCS1", Some(Arg(2, "hash_method"))),
    ),
    (
        "rsa.pkcs1.sign",
        SignatureHash("RSASSA-PKCS1", Some(Arg(2, "hash_method"))),
    ),
    (
        "rsa.pkcs1.sign_hash",
        SignatureHash("RSASSA-PKCS1", Some(Arg(2, "hash_method"))),
    ),
    ("rsa.pkcs1.verify", SignatureHash("RSASSA-PKCS1", None)),
    ("rsa.verify", SignatureHash("RSASSA-PKCS1", None)),
    ("rsa.pkcs1.find_signature_hash", Quiet),
    ("ecdsa", Is("ECDSA")),
    (
        "ecdsa.SigningKey.generate",
        OnCurve("ECDSA", Arg(0, "curve"), Some("P-192")),
    ),
    ("ecdsa.util", Quiet),
    ("ecdsa.keys.BadSignatureError", Quiet),
    ("ed25519", Is("Ed25519")),
    ("blake3.blake3", Is("BLAKE3")),
    ("scrypt", Is("scrypt")),
    ("pyaes", Is("AES")),
    ("pyDes.des", Is("DES")),
    ("pyDes.triple_des", Is("3DES")),
];

/// More libraries for cryptography. What is asked of them is not known.
const OTHERS: &[&str] = &[
    "_blake2",
    "_hashlib",
    "pqcrypto",
    "_md5",
    "_sha1",
    "_sha2",
    "_sha256",
    "_sha3",
    "_sha512",
    "M2Crypto",
    "asyncssh",
    "coincurve",
    "crypt",
    "cryptg",
    "dilithium_py",
    "eth_keys",
    "gmssl",
    "gnupg",
    "gpg",
    "josepy",
    "kyber_py",
    "libnacl",
    "pgpy",
    "py_ecc",
    "pyscrypt",
    "pysodium",
    "secp256k1",
    "sha3",
    "siphash",
    "tgcrypto",
    "tink",
    "tlslite",
    "trustme",
];

static TABLE: LazyLock<HashMap<String, Means>> = LazyLock::new(|| {
    let mut table = HashMap::new();
    for (path, means) in ROWS {
        if let Some(rest) = path.strip_prefix('@') {
            table.insert(format!("{PRIMITIVES}{rest}"), *means);
        } else if let Some(rest) = path.strip_prefix('$') {
            for name in ["Crypto", "Cryptodome"] {
                table.insert(format!("{name}{rest}"), *means);
            }
        } else {
            table.insert((*path).to_owned(), *means);
        }
    }
    // pqcrypto 0.3.x and legacy names from 0.1.x. The module alone
    // isn't a use. Its methods identify which algorithm was selected.
    for (module, name) in [
        ("pqcrypto.kem.mceliece348864", "Classic-McEliece-348864"),
        ("pqcrypto.kem.mceliece348864f", "Classic-McEliece-348864f"),
        ("pqcrypto.kem.mceliece460896", "Classic-McEliece-460896"),
        ("pqcrypto.kem.mceliece460896f", "Classic-McEliece-460896f"),
        ("pqcrypto.kem.mceliece6688128", "Classic-McEliece-6688128"),
        ("pqcrypto.kem.mceliece6688128f", "Classic-McEliece-6688128f"),
        ("pqcrypto.kem.mceliece6960119", "Classic-McEliece-6960119"),
        ("pqcrypto.kem.mceliece6960119f", "Classic-McEliece-6960119f"),
        ("pqcrypto.kem.mceliece8192128", "Classic-McEliece-8192128"),
        ("pqcrypto.kem.mceliece8192128f", "Classic-McEliece-8192128f"),
        ("pqcrypto.kem.hqc_128", "HQC-128"),
        ("pqcrypto.kem.hqc_192", "HQC-192"),
        ("pqcrypto.kem.hqc_256", "HQC-256"),
        ("pqcrypto.kem.kyber512", "Kyber512"),
        ("pqcrypto.kem.kyber768", "Kyber768"),
        ("pqcrypto.kem.kyber1024", "Kyber1024"),
        ("pqcrypto.kem.ml_kem_512", "ML-KEM-512"),
        ("pqcrypto.kem.ml_kem_768", "ML-KEM-768"),
        ("pqcrypto.kem.ml_kem_1024", "ML-KEM-1024"),
        ("pqcrypto.sign.dilithium2", "Dilithium2"),
        ("pqcrypto.sign.dilithium3", "Dilithium3"),
        ("pqcrypto.sign.dilithium5", "Dilithium5"),
        ("pqcrypto.sign.ml_dsa_44", "ML-DSA-44"),
        ("pqcrypto.sign.ml_dsa_65", "ML-DSA-65"),
        ("pqcrypto.sign.ml_dsa_87", "ML-DSA-87"),
        ("pqcrypto.sign.falcon_512", "Falcon-512"),
        ("pqcrypto.sign.falcon_1024", "Falcon-1024"),
        (
            "pqcrypto.sign.sphincs_sha2_128f_simple",
            "SPHINCS+-SHA2-128f-simple",
        ),
        (
            "pqcrypto.sign.sphincs_sha2_128s_simple",
            "SPHINCS+-SHA2-128s-simple",
        ),
        (
            "pqcrypto.sign.sphincs_sha2_192f_simple",
            "SPHINCS+-SHA2-192f-simple",
        ),
        (
            "pqcrypto.sign.sphincs_sha2_192s_simple",
            "SPHINCS+-SHA2-192s-simple",
        ),
        (
            "pqcrypto.sign.sphincs_sha2_256f_simple",
            "SPHINCS+-SHA2-256f-simple",
        ),
        (
            "pqcrypto.sign.sphincs_sha2_256s_simple",
            "SPHINCS+-SHA2-256s-simple",
        ),
        (
            "pqcrypto.sign.sphincs_shake_128f_simple",
            "SPHINCS+-SHAKE-128f-simple",
        ),
        (
            "pqcrypto.sign.sphincs_shake_128s_simple",
            "SPHINCS+-SHAKE-128s-simple",
        ),
        (
            "pqcrypto.sign.sphincs_shake_192f_simple",
            "SPHINCS+-SHAKE-192f-simple",
        ),
        (
            "pqcrypto.sign.sphincs_shake_192s_simple",
            "SPHINCS+-SHAKE-192s-simple",
        ),
        (
            "pqcrypto.sign.sphincs_shake_256f_simple",
            "SPHINCS+-SHAKE-256f-simple",
        ),
        (
            "pqcrypto.sign.sphincs_shake_256s_simple",
            "SPHINCS+-SHAKE-256s-simple",
        ),
    ] {
        let calls = if module.starts_with("pqcrypto.kem.") {
            ["generate_keypair", "encrypt", "decrypt"]
        } else {
            ["generate_keypair", "sign", "verify"]
        };
        for call in calls {
            table.insert(format!("{module}.{call}"), Is(name));
        }
    }
    table
});

/// The folders and files of the libraries. To import one asks for nothing.
static FOLDERS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    let mut folders: HashSet<&str> = OTHERS.iter().copied().collect();
    for path in TABLE.keys() {
        folders.extend(path.match_indices('.').map(|(end, _)| &path[..end]));
    }
    folders.extend([
        "cryptography.hazmat.decrepit",
        "cryptography.hazmat.decrepit.ciphers",
        "cryptography.hazmat.decrepit.ciphers.algorithms",
        "nacl.bindings",
        "cryptography.hazmat.primitives.ciphers.algorithms",
        "cryptography.hazmat.primitives.hashes",
        "passlib.hash",
    ]);
    folders
});

const PRIMITIVES: &str = "cryptography.hazmat.primitives.";

/// Libraries whose names are only used for cryptography.
static ROOTS: LazyLock<Vec<&'static str>> = LazyLock::new(|| {
    const MIXED: &[&str] = &[
        "uuid",
        "http",
        "urllib",
        "smtplib",
        "imaplib",
        "poplib",
        "ftplib",
        "django",
        "werkzeug",
        "urllib3",
        "backports",
        "truststore",
    ];
    let roots = ROWS.iter().filter_map(|(path, _)| path.split('.').next());
    let mut roots: Vec<_> = roots
        .filter(|root| !root.starts_with(['@', '$']) && !MIXED.contains(root))
        .chain(["Crypto", "Cryptodome", "_hashlib"])
        .chain(OTHERS.iter().copied())
        .collect();
    roots.sort_unstable();
    roots.dedup();
    roots
});

/// Whether this belongs to a library for cryptography.
pub(super) fn is_known(path: &str) -> bool {
    let root = path.split(['.', '(']).next().unwrap_or(path);
    ROOTS.binary_search(&root).is_ok()
}

/// Whether this belongs to a part of Python that is known by what it does, also
/// where Python itself is in the artifact.
pub(super) fn is_basic(path: &str) -> bool {
    let root = path.split(['.', '(']).next().unwrap_or(path);
    matches!(
        root,
        "aiohttp"
            | "asyncio"
            | "builtins"
            | "ftplib"
            | "functools"
            | "http"
            | "httpx"
            | "imaplib"
            | "importlib"
            | "nt"
            | "os"
            | "poplib"
            | "posix"
            | "pty"
            | "requests"
            | "shlex"
            | "smtplib"
            | "subprocess"
            | "sys"
            | "urllib"
            | "urllib3"
            | "websocket"
            | "websockets"
            | "xmlrpc"
    )
}

/// Whether every Python has a module of that name, and it matters here. Where
/// something is installed, Python's own comes first.
pub(super) fn is_of_python(path: &str) -> bool {
    let root = path.split('.').next().unwrap_or(path);
    is_always_of_python(root)
        || matches!(
            root,
            "_blake2"
                | "_crypt"
                | "_hashlib"
                | "_md5"
                | "_sha1"
                | "_sha2"
                | "_sha256"
                | "_sha3"
                | "_sha512"
                | "_ssl"
                | "asyncio"
                | "crypt"
                | "ftplib"
                | "functools"
                | "hashlib"
                | "hmac"
                | "http"
                | "imaplib"
                | "importlib"
                | "poplib"
                | "pty"
                | "secrets"
                | "shlex"
                | "smtplib"
                | "ssl"
                | "subprocess"
                | "urllib"
                | "uuid"
                | "xmlrpc"
        )
}

/// Whether Python has it before it runs any program, so that no file can take
/// its place.
pub(super) fn is_always_of_python(path: &str) -> bool {
    let root = path.split('.').next().unwrap_or(path);
    matches!(root, "builtins" | "nt" | "os" | "posix" | "sys")
}

/// Whether something of a library can have an attribute of that name. What a hash gives
/// goes into much of a large program, whose own objects would all be followed as if they
/// were a hash.
pub(super) fn can_have(path: &str, name: &str) -> bool {
    let Some((called, _)) = path.split_once("()") else {
        return true;
    };
    let is_hash = matches!(
        called.split('.').next(),
        Some("_hashlib" | "hashlib" | "hmac")
    );
    !is_hash
        || matches!(
            name,
            "block_size" | "copy" | "digest" | "digest_size" | "hexdigest" | "name" | "update"
        )
        // Those of a text and of bytes.
        || matches!(
            name,
            "capitalize"
                | "casefold"
                | "center"
                | "count"
                | "decode"
                | "encode"
                | "endswith"
                | "expandtabs"
                | "find"
                | "format"
                | "format_map"
                | "hex"
                | "index"
                | "join"
                | "ljust"
                | "lower"
                | "lstrip"
                | "partition"
                | "removeprefix"
                | "removesuffix"
                | "replace"
                | "rfind"
                | "rindex"
                | "rjust"
                | "rpartition"
                | "rsplit"
                | "rstrip"
                | "split"
                | "splitlines"
                | "startswith"
                | "strip"
                | "swapcase"
                | "title"
                | "translate"
                | "upper"
                | "zfill"
        )
}

/// Whether the library is known to have it, and not just to exist.
pub(super) fn is_listed(path: &str) -> bool {
    look_up(path).is_some_and(|(means, _)| !matches!(means, Quiet)) && path.contains('.')
}

/// The part of the path that names something of the library, and what is done
/// with what it gives: `ssl.SSLContext` and `().wrap_socket`.
pub(super) fn split(path: &str) -> (&str, &str) {
    path.split_at(path.find("()").unwrap_or(path.len()))
}

/// What the path means, and how much of it says so.
pub(super) fn look_up(path: &str) -> Option<(Means, usize)> {
    if let Some(means) = TABLE.get(path) {
        return Some((*means, path.len()));
    }
    if FOLDERS.contains(path) {
        return Some((Quiet, path.len()));
    }
    let (name, _) = split(path);
    let mut end = name.len();
    loop {
        let part = &name[..end];
        // Some things in the libraries say of themselves that they are nothing
        // but an error, a size or a version.
        let last = part.rsplit('.').next().unwrap_or(part);
        let is_plain = last.ends_with("Error")
            || last.ends_with("Exception")
            || last.ends_with("Warning")
            || last.starts_with("Invalid")
            || last.starts_with("__") && last.ends_with("__") && last != "__dict__"
            || matches!(
                last,
                "digest_size" | "block_size" | "key_size" | "key_sizes" | "oid" | "name"
            );
        if is_plain && is_known(name) {
            return Some((Quiet, end));
        }
        if let Some(means) = TABLE.get(part).copied().or_else(|| computed(part)) {
            return Some((means, end));
        }
        end = part.rfind('.')?;
    }
}

/// Names that follow the names of the algorithms.
fn computed(path: &str) -> Option<Means> {
    let (folder, last) = path.rsplit_once('.')?;
    let is = |algorithm: Algorithm| Some(Is(algorithm.name));
    match folder {
        "hashlib" => hash(last).and_then(is),
        "_md5" | "_sha1" | "_sha2" | "_sha256" | "_sha512" | "_sha3" | "_blake2" => {
            hash(last).and_then(is)
        }
        "_hashlib" => hash(last.strip_prefix("openssl_")?).and_then(is),
        "josepy" | "josepy.jwa" => jose(last).map(|_| Named),
        "nacl.bindings" => Some(binding(last)),
        "passlib.hash" => scheme(last).map(All),
        _ if folder.starts_with("cryptography.") => {
            let inner = folder.strip_prefix(PRIMITIVES);
            if inner == Some("hashes") {
                return match last {
                    "Hash"
                    | "HashAlgorithm"
                    | "HashContext"
                    | "ExtendableOutputFunction"
                    | "XOFHash" => Some(Quiet),
                    _ => hash(last).and_then(is),
                };
            }
            if inner == Some("asymmetric.ec") {
                return curve(last).map(|_| Quiet);
            }
            if folder.ends_with("ciphers.algorithms") {
                return Some(match last {
                    "AES128" | "AES256" => Is("AES"),
                    "ChaCha20" => Is("ChaCha20"),
                    "AES" => Keyed("AES", Arg(0, "key")),
                    "TripleDES" => Is("3DES"),
                    "ARC4" => Keyed("RC4", Arg(0, "key")),
                    "Blowfish" | "CAST5" | "Camellia" | "IDEA" | "SEED" | "SM4" | "RC2" => {
                        Is(named(last)?.name)
                    }
                    _ => return None,
                });
            }
            None
        }
        _ => {
            if last.starts_with("MODE_") && path.starts_with("Crypto") {
                return Some(Quiet);
            }
            // PyCryptodome has a file for each hash.
            let inner = path
                .strip_prefix("Cryptodome.Hash.")
                .or_else(|| path.strip_prefix("Crypto.Hash."))?;
            let (name, rest) = inner.split_once('.').unwrap_or((inner, "new"));
            match (
                hash(if name == "RIPEMD" { "RIPEMD160" } else { name }),
                rest,
            ) {
                (Some(known), "new") => is(known),
                (Some(_), _) => Some(Quiet),
                _ => None,
            }
        }
    }
}

/// What libsodium calls its functions, which follow one pattern.
fn binding(name: &str) -> Means {
    const PARTS: &[(&str, Means)] = &[
        ("ed25519ph", Is("Ed25519")),
        ("sign", Is("Ed25519")),
        ("ed25519", Is("Ed25519")),
        ("xchacha20poly1305", Is("XChaCha20-Poly1305")),
        ("chacha20poly1305", Is("ChaCha20-Poly1305")),
        ("aes256gcm", Is("AES-GCM")),
        ("secretbox", Is("XSalsa20-Poly1305")),
        ("box", All(&["X25519", "XSalsa20-Poly1305"])),
        ("kx", All(&["X25519", "BLAKE2b"])),
        ("scalarmult", Is("X25519")),
        ("scrypt", Is("scrypt")),
        ("pwhash", Is("Argon2")),
        ("generichash", Is("BLAKE2b")),
        ("sha256", Is("SHA-256")),
        ("sha512", Is("SHA-512")),
    ];
    let known = PARTS.iter().find(|(part, _)| name.contains(part));
    // The sizes, and what works with memory and numbers.
    let is_size = name.chars().all(|c| !c.is_ascii_lowercase()) || name.ends_with("BYTES");
    known
        .filter(|_| !is_size)
        .map_or(Quiet, |(_, means)| *means)
}

/// The names that JOSE has for algorithms (RFC 7518). `None` for one that isn't
/// known, and nothing for one that asks for none.
pub(super) fn jose(name: &str) -> Option<Vec<Algorithm>> {
    // Some libraries have them as names in Python.
    let name = name.replace('_', "-");
    let with = |algorithm: &str, digest: &str| -> Option<Vec<Algorithm>> {
        Some(vec![named(algorithm)?, hash(digest)?])
    };
    if let Some(bits) = name.strip_prefix("HS") {
        return hmac(&format!("SHA{bits}")).map(|mac| vec![mac]);
    }
    if let Some(bits) = name.strip_prefix("RS").filter(|bits| bits.len() == 3) {
        return with("RSASSA-PKCS1", &format!("SHA{bits}"));
    }
    if let Some(bits) = name.strip_prefix("PS") {
        return with("RSASSA-PSS", &format!("SHA{bits}"));
    }
    let sized = |algorithm: &str, bits: &str| -> Option<Vec<Algorithm>> {
        let bits = super::super::algorithms::size(bits.parse().ok()?);
        Some(vec![named(algorithm)?.with(bits)])
    };
    let one = |algorithm: &str| named(algorithm).map(|one| vec![one]);
    match name.as_str() {
        "none" | "dir" | "DEF" => return Some(Vec::new()),
        "ES256" => return with("ECDSA", "SHA256").map(on("P-256")),
        "ES384" => return with("ECDSA", "SHA384").map(on("P-384")),
        "ES512" | "ES521" => return with("ECDSA", "SHA512").map(on("P-521")),
        "ES256K" => return with("ECDSA-secp256k1", "SHA256"),
        "EdDSA" => return one("EdDSA"),
        "Ed25519" => return one("Ed25519"),
        "Ed448" => return one("Ed448"),
        "RSA1-5" => return one("RSAES-PKCS1"),
        "RSA-OAEP" => return one("RSAES-OAEP"),
        "ECDH-ES" => return one("ECDH"),
        "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87" => return one(&name),
        "C20P" => return one("ChaCha20-Poly1305"),
        "XC20P" => return one("XChaCha20-Poly1305"),
        _ => {}
    }
    if name.starts_with("RSA-OAEP-") {
        return one("RSAES-OAEP");
    }
    for (start, algorithm) in [("ECDH-ES+", "ECDH"), ("PBES2-HS", "PBKDF2")] {
        if let Some(rest) = name.strip_prefix(start) {
            let wraps = rest.rsplit('+').next()?;
            let mut all = one(algorithm)?;
            all.extend(jose(wraps)?);
            if let ("PBKDF2", Some(bits)) = (algorithm, rest.get(..3)) {
                all.extend(hmac(&format!("SHA{bits}")));
            }
            return Some(all);
        }
    }
    let rest = name.strip_prefix('A')?;
    let (bits, rest) = (rest.get(..3)?, rest.get(3..)?);
    match rest {
        "GCM" | "GCMKW" => sized("AES-GCM", bits),
        "KW" => sized("AES-KW", bits),
        "CBC" => sized("AES-CBC", bits),
        _ => {
            let digest = rest.strip_prefix("CBC-HS")?;
            let mut all = sized("AES-CBC", bits)?;
            all.push(hmac(&format!("SHA{digest}"))?);
            Some(all)
        }
    }
}

fn on(curve: &'static str) -> impl Fn(Vec<Algorithm>) -> Vec<Algorithm> {
    move |mut all| {
        if let Some(first) = all.first_mut() {
            *first = first.with(Some(curve));
        }
        all
    }
}

/// The password schemes of passlib.
pub(super) fn scheme(name: &str) -> Option<&'static [&'static str]> {
    let plain = [
        "django_",
        "ldap_salted_",
        "ldap_hex_",
        "ldap_",
        "hex_",
        "salted_",
    ]
    .iter()
    .find_map(|start| name.strip_prefix(start))
    .unwrap_or(name);
    let plain = plain.strip_prefix("salted_").unwrap_or(plain);
    Some(match plain {
        "plaintext" | "disabled" | "unix_disabled" | "roundup_plaintext" | "unix_fallback" => &[],
        "argon2" => &["Argon2"],
        "bcrypt" => &["bcrypt"],
        "bcrypt_sha256" => &["bcrypt", "SHA-256"],
        "scrypt" => &["scrypt"],
        "pbkdf2_sha1" | "atlassian_pbkdf2_sha1" | "cta_pbkdf2_sha1" | "dlitz_pbkdf2_sha1" => {
            &["PBKDF2", "HMAC-SHA-1"]
        }
        "pbkdf2_sha256" => &["PBKDF2", "HMAC-SHA-256"],
        "pbkdf2_sha512" | "grub_pbkdf2_sha512" => &["PBKDF2", "HMAC-SHA-512"],
        "sha256_crypt" => &["SHA-256"],
        "sha512_crypt" => &["SHA-512"],
        "sha1_crypt" => &["HMAC-SHA-1"],
        "md5_crypt" | "apr_md5_crypt" | "sun_md5_crypt" | "md5" | "phpass" | "postgres_md5"
        | "htdigest" | "cisco_pix" | "cisco_asa" => &["MD5"],
        "sha1" | "mysql41" | "mssql2000" | "mssql2005" | "oracle11" => &["SHA-1"],
        "sha256" => &["SHA-256"],
        "sha512" => &["SHA-512"],
        "md4" | "nthash" | "bsd_nthash" | "msdcc" => &["MD4"],
        "msdcc2" => &["MD4", "PBKDF2", "HMAC-SHA-1"],
        "des_crypt" | "bsdi_crypt" | "bigcrypt" | "crypt16" | "lmhash" | "oracle10" => &["DES"],
        _ => return None,
    })
}

/// The hash that something of a library is: `hashlib.sha256`,
/// `cryptography.hazmat.primitives.hashes.SHA256()`, `Crypto.Hash.SHA256`.
pub(super) fn hash_of(path: &str) -> Option<Algorithm> {
    match look_up(path)?.0 {
        Is(name) => named(name).filter(|known| matches!(known.primitive, Some("hash" | "xof"))),
        _ => None,
    }
}

/// The curve that something of a library is.
pub(super) fn curve_of(path: &str) -> Option<&'static str> {
    let (name, _) = split(path);
    let last = name.rsplit('.').next()?;
    curve(
        &last
            .replace("NIST", "P")
            .replace("256p", "256")
            .replace("384p", "384")
            .replace("521p", "521")
            .replace("192p", "192")
            .replace("224p", "224"),
    )
}

/// The word behind the last dot, without the brackets of a call.
pub(super) fn last_name(path: &str) -> &str {
    let path = path.strip_suffix("()").unwrap_or(path);
    path.rsplit('.').next().unwrap_or(path)
}

/// What a method does with the key or cipher that it is called on.
pub(super) fn function(name: &str) -> Option<&'static str> {
    Some(match name {
        "sign" | "sign_digest" | "sign_deterministic" => "sign",
        "verify" | "verify_digest" => "verify",
        "encrypt" | "encrypt_and_digest" | "encryptor" => "encrypt",
        "decrypt" | "decrypt_and_verify" | "decryptor" => "decrypt",
        "generate" | "generate_key" | "generate_private_key" | "newkeys" => "keygen",
        "generate_parameters" => "generate",
        "exchange" | "derive" | "key_agreement" => "keyderive",
        "encapsulate" => "encapsulate",
        "decapsulate" => "decapsulate",
        _ => return None,
    })
}

/// The packages that programs get a library from, by the name in their list of
/// needs.
pub(in crate::crypto) fn provided_by(package: &str) -> Option<&'static str> {
    const NAMES: &[(&str, &str)] = &[
        ("argon2-cffi", "argon2"),
        ("pycrypto", "Crypto"),
        ("pycryptodome", "Crypto"),
        ("pycryptodomex", "Cryptodome"),
        ("pyjwt", "jwt"),
        ("pynacl", "nacl"),
        ("pyopenssl", "OpenSSL"),
        ("python-gnupg", "gnupg"),
        ("python-jose", "jose"),
        ("m2crypto", "M2Crypto"),
        ("liboqs-python", "oqs"),
        ("pysha3", "sha3"),
        ("tlslite-ng", "tlslite"),
    ];
    let plain = package.to_ascii_lowercase().replace(['_', '.'], "-");
    if let Some((_, root)) = NAMES.iter().find(|(name, _)| *name == plain) {
        return Some(root);
    }
    // The rest is called as it is imported. Python's own isn't installed.
    const OWN: &[&str] = &["hashlib", "hmac", "secrets", "ssl", "crypt", "uuid"];
    let plain = plain.replace('-', "_");
    let known = ROOTS.iter().find(|root| **root == plain);
    known.copied().filter(|root| !OWN.contains(root))
}

/// PyCryptodome's `MODE_GCM` as the name of the cipher in it.
pub(super) fn in_mode(cipher: &str, mode: &str) -> Option<Algorithm> {
    let mode = match mode {
        "OPENPGP" => "CFB",
        "KWP" => "KW",
        mode => mode,
    };
    let base = named(cipher)?;
    // These have none, whatever is chosen for others in the same place.
    if base.primitive == Some("stream-cipher") {
        return Some(base);
    }
    if let Some(known) = named(&format!("{cipher}-{}", mode.replace('_', "-"))) {
        return Some(known);
    }
    let lower = mode.to_ascii_lowercase();
    let standard = ["cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr"].contains(&lower.as_str());
    standard.then(|| base.in_mode(&lower))
}

/// Whether a package with this name is a library that offers cryptography.
pub(super) fn is_library(name: &str) -> bool {
    provided_by(name).is_some() || matches!(name, "Crypto" | "Cryptodome" | "OpenSSL" | "nacl")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_row_names_a_known_algorithm() {
        for (path, means) in ROWS {
            let names: Vec<&str> = match means {
                Is(name) | Type(name) | Sized(name, _) | Keyed(name, _) | WithMode(name) => {
                    vec![name]
                }
                OnCurve(name, _, curve) => [Some(*name), *curve].into_iter().flatten().collect(),
                Kdf(name, _, digest) => {
                    assert!(digest.is_none_or(|digest| hash(digest).is_some()), "{path}");
                    vec![name]
                }
                Hash(_, digest) | Hmac(_, digest) => {
                    assert!(digest.is_none_or(|digest| hash(digest).is_some()), "{path}");
                    vec![]
                }
                Jose(_, Some(name)) => {
                    assert!(jose(name).is_some_and(|all| !all.is_empty()), "{path}");
                    vec![]
                }
                All(names) => names.to_vec(),
                _ => vec![],
            };
            for name in names {
                let plain = name.strip_suffix("-128").unwrap_or(name);
                let is_curve = curve(name).is_some();
                assert!(named(plain).is_some() || is_curve, "{path}: {name}");
            }
        }
    }

    #[test]
    fn the_part_of_a_path_that_says_most_counts() {
        let means = |path| look_up(path).map(|(means, _)| format!("{means:?}"));
        assert_eq!(
            means("hashlib.sha3_256().update"),
            means("hashlib.sha3_256")
        );
        assert_eq!(
            means("passlib.hash.md5_crypt.hash"),
            Some("All([\"MD5\"])".to_owned())
        );
        assert_eq!(means("ssl.SSLError"), Some("Quiet".to_owned()));
        assert_eq!(means("hashlib.md6"), None);
        assert_eq!(means("requests.get"), None);
    }
}
