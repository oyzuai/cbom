//! What the functions and classes that scripts use for cryptography stand for.

use super::Language;
use std::{borrow::Cow, sync::LazyLock};

/// Which of the things a function is given.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Given {
    At(usize),
    /// By its name, wherever it is.
    Key(&'static str),
}

/// What a function says about the cryptography it does. A text behind what it is
/// given is what it takes without that.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Ask {
    Is(&'static str),
    All(&'static [&'static str]),
    Hash(Given, Option<&'static str>),
    Hmac(Given, Option<&'static str>),
    Cipher(Given, Option<&'static str>),
    /// Something that makes keys or numbers from others, and its digest.
    Derive(&'static str, Given, Option<&'static str>),
    /// The digest of a signature. The key says the rest.
    Signature(Given, Option<&'static str>),
    Token(Given, Option<&'static str>),
    /// A signature that is known, and its digest.
    SignedBy(&'static str, Given, Option<&'static str>),
    /// The kind of a key.
    Kind(Given),
    Curve(Given),
    /// An algorithm, and its number of bits.
    Sized(&'static str, Given),
    /// The same in bytes.
    Bytes(&'static str, Given),
    Padding(Given, &'static str),
    /// A cipher, and its mode.
    Mode(&'static str, Given, Option<&'static str>),
    /// Both by name: the cipher, and the mode if one is given.
    Bare(Given, Option<Given>),
    /// The same with a mode that is always this one.
    In(Given, &'static str),
    Password(Given),
    /// The last part of its own name is that of a digest, of what signs or
    /// encrypts a token, or of a cipher.
    DigestByName,
    TokenByName,
    CipherByName,
    /// `openssl_pkey_new([…])`
    KeyOptions(Given),
    Tls,
    Ssh,
    /// The name of a function that is called.
    Call(Given),
    /// Something else decides: the settings, or the key.
    Later,
    ByKey,
    /// It runs what it puts together.
    Runs,
    /// It runs a program: the whole command is here, or one word of it in each of
    /// those from here on.
    Command(usize),
    Words(usize),
    /// It opens a file, or runs a program if there is a `|`.
    Pipe,
    /// It runs another file.
    Loads,
    /// It calls what was compiled from another language.
    Compiled,
    /// The same by its own name, if that is one of a library for cryptography.
    CompiledByName,
    /// `ini_set("session.hash_function", "sha256")`
    Setting,
    /// It is encoded, and only a program that isn't there can read it.
    Hidden,
    /// One of [`SODIUM`].
    Sodium,
    /// It does nothing that has an algorithm.
    Nothing,
}

use Ask::*;
use Given::*;

/// Class, function, and what that is. A class without a name is none, `?` is one
/// that isn't known. A star stands for any end, and nothing for any function.
pub(super) type Row = (&'static str, &'static str, Ask, Option<&'static str>);

const ENCRYPT: Option<&str> = Some("encrypt");
const DECRYPT: Option<&str> = Some("decrypt");
const SIGN: Option<&str> = Some("sign");
const VERIFY: Option<&str> = Some("verify");
const KEYGEN: Option<&str> = Some("keygen");
const DERIVE: Option<&str> = Some("keyderive");

/// Functions of libsodium, behind `crypto_`.
pub(super) const SODIUM: &[(&str, Ask, Option<&str>)] = &[
    ("aead_aes256gcm_is_available", Nothing, None),
    ("aead_aes256gcm_*", Is("AES-GCM"), None),
    ("aead_chacha20poly1305_*", Is("ChaCha20-Poly1305"), None),
    ("aead_xchacha20poly1305_*", Is("XChaCha20-Poly1305"), None),
    ("secretstream_*", Is("XChaCha20-Poly1305"), None),
    ("auth*", Is("HMAC-SHA-512"), None),
    ("box_keypair*", Is("X25519"), KEYGEN),
    ("box_seed_keypair", Is("X25519"), KEYGEN),
    ("box_publickey*", Is("X25519"), None),
    ("box_secretkey", Is("X25519"), None),
    ("box*", All(&["X25519", "XSalsa20-Poly1305"]), None),
    ("secretbox*", Is("XSalsa20-Poly1305"), None),
    ("sign*", Is("Ed25519"), None),
    ("generichash*", Is("BLAKE2b"), None),
    ("hash_sha256*", Is("SHA-256"), None),
    ("hash*", Is("SHA-512"), None),
    ("pwhash_scrypt*", Is("scrypt"), None),
    ("pwhash*", Is("Argon2"), None),
    ("scalarmult_ristretto*", Nothing, None),
    ("scalarmult*", Is("X25519"), DERIVE),
    ("kx*", Is("X25519"), DERIVE),
    ("kdf*", Is("BLAKE2b"), DERIVE),
    ("shorthash*", Is("SipHash"), None),
    ("stream_xchacha20*", Is("ChaCha20"), None),
    ("stream_chacha20*", Is("ChaCha20"), None),
    ("stream*", Is("Salsa20"), None),
    ("keypair*", Nothing, None),
    ("core_*", Nothing, None),
];

pub(super) const PHP: &[Row] = &[
    ("", "md5", Is("MD5"), None),
    ("", "md5_file", Is("MD5"), None),
    ("", "sha1", Is("SHA-1"), None),
    ("", "sha1_file", Is("SHA-1"), None),
    ("", "hash", Hash(At(0), None), None),
    ("", "hash_file", Hash(At(0), None), None),
    ("", "hash_init", Hash(At(0), None), None),
    ("", "hash_hmac", Hmac(At(0), None), None),
    ("", "hash_hmac_file", Hmac(At(0), None), None),
    ("", "hash_pbkdf2", Derive("PBKDF2", At(0), None), None),
    ("", "hash_hkdf", Derive("HKDF", At(0), None), None),
    ("", "mhash", Hash(At(0), None), None),
    ("", "password_hash", Password(At(1)), None),
    ("", "crypt", Later, None),
    ("", "openssl_encrypt", Cipher(At(1), None), ENCRYPT),
    ("", "openssl_decrypt", Cipher(At(1), None), DECRYPT),
    ("", "openssl_digest", Hash(At(1), None), None),
    ("", "openssl_sign", Signature(At(3), Some("SHA1")), SIGN),
    ("", "openssl_verify", Signature(At(3), Some("SHA1")), VERIFY),
    (
        "",
        "openssl_pbkdf2",
        Derive("PBKDF2", At(4), Some("SHA1")),
        None,
    ),
    (
        "",
        "openssl_public_encrypt",
        Padding(At(3), "RSAES-PKCS1"),
        ENCRYPT,
    ),
    (
        "",
        "openssl_private_decrypt",
        Padding(At(3), "RSAES-PKCS1"),
        DECRYPT,
    ),
    ("", "openssl_private_encrypt", Is("RSA"), SIGN),
    ("", "openssl_public_decrypt", Is("RSA"), VERIFY),
    ("", "openssl_pkey_new", KeyOptions(At(0)), KEYGEN),
    ("", "openssl_csr_new", KeyOptions(At(2)), None),
    ("", "openssl_csr_sign", KeyOptions(At(4)), SIGN),
    ("", "openssl_seal", Cipher(At(4), Some("rc4")), ENCRYPT),
    ("", "openssl_open", Cipher(At(4), Some("rc4")), DECRYPT),
    ("", "openssl_dh_compute_key", Is("DH"), DERIVE),
    ("", "openssl_pkey_derive", ByKey, None),
    (
        "",
        "openssl_x509_fingerprint",
        Hash(At(1), Some("sha1")),
        None,
    ),
    ("", "openssl_pkcs7_encrypt", Later, ENCRYPT),
    ("", "openssl_pkcs7_decrypt", Later, DECRYPT),
    ("", "openssl_cms_encrypt", Later, ENCRYPT),
    ("", "openssl_cms_decrypt", Later, DECRYPT),
    ("", "openssl_pkcs7_sign", ByKey, None),
    ("", "openssl_cms_sign", ByKey, None),
    ("", "mcrypt_encrypt", Bare(At(0), Some(At(3))), ENCRYPT),
    ("", "mcrypt_decrypt", Bare(At(0), Some(At(3))), DECRYPT),
    ("", "mcrypt_module_open", Bare(At(0), Some(At(2))), None),
    ("", "mcrypt_cbc", In(At(0), "cbc"), None),
    ("", "mcrypt_ecb", In(At(0), "ecb"), None),
    ("", "stream_socket_enable_crypto", Tls, None),
    ("", "ssh2_connect", Ssh, None),
    ("", "ftp_ssl_connect", Tls, None),
    ("", "ldap_start_tls", Tls, None),
    ("", "call_user_func", Call(At(0)), None),
    ("", "call_user_func_array", Call(At(0)), None),
    ("", "array_map", Call(At(0)), None),
    ("ReflectionFunction", "new", Call(At(0)), None),
    ("Closure", "fromCallable", Call(At(0)), None),
    ("", "ini_set", Setting, None),
    ("", "exec", Command(0), None),
    ("", "shell_exec", Command(0), None),
    ("", "system", Command(0), None),
    ("", "passthru", Command(0), None),
    ("", "popen", Command(0), None),
    ("", "proc_open", Command(0), None),
    ("", "pcntl_exec", Words(0), None),
    (
        "Symfony\\Component\\Process\\Process",
        "new",
        Command(0),
        None,
    ),
    (
        "Symfony\\Component\\Process\\Process",
        "fromShellCommandline",
        Command(0),
        None,
    ),
    ("FFI", "cdef", Compiled, None),
    ("FFI", "load", Compiled, None),
    ("", "eval", Runs, None),
    ("", "create_function", Runs, None),
    ("", "sg_load", Hidden, None),
    ("", "_il_exec", Hidden, None),
    ("", "bcrypt", Is("bcrypt"), None),
    // What only reads or writes keys and certificates, or names algorithms.
    ("", "openssl_cipher_*", Nothing, None),
    ("", "openssl_csr_*", Nothing, None),
    ("", "openssl_error_string", Nothing, None),
    ("", "openssl_free_key", Nothing, None),
    ("", "openssl_get_*", Nothing, None),
    ("", "openssl_pkcs12_*", Nothing, None),
    ("", "openssl_pkcs7_*", Nothing, None),
    ("", "openssl_cms_*", Nothing, None),
    ("", "openssl_pkey_*", Nothing, None),
    ("", "openssl_random_pseudo_bytes", Nothing, None),
    ("", "openssl_spki_*", Nothing, None),
    ("", "openssl_x509_*", Nothing, None),
    ("", "sodium_crypto_*", Sodium, None),
    // phpseclib, of which version 1 has no namespaces and 2 has another.
    (
        "phpseclib3\\Crypt\\AES",
        "new",
        Mode("AES", At(0), Some("cbc")),
        None,
    ),
    (
        "phpseclib3\\Crypt\\Rijndael",
        "new",
        Mode("AES", At(0), Some("cbc")),
        None,
    ),
    (
        "phpseclib3\\Crypt\\DES",
        "new",
        Mode("DES", At(0), Some("cbc")),
        None,
    ),
    (
        "phpseclib3\\Crypt\\TripleDES",
        "new",
        Mode("3DES", At(0), Some("cbc")),
        None,
    ),
    (
        "phpseclib3\\Crypt\\Blowfish",
        "new",
        Mode("Blowfish", At(0), Some("cbc")),
        None,
    ),
    (
        "phpseclib3\\Crypt\\Twofish",
        "new",
        Mode("Twofish", At(0), Some("cbc")),
        None,
    ),
    (
        "phpseclib3\\Crypt\\RC2",
        "new",
        Mode("RC2", At(0), Some("cbc")),
        None,
    ),
    ("phpseclib3\\Crypt\\RC4", "new", Is("RC4"), None),
    ("phpseclib3\\Crypt\\ChaCha20", "new", Is("ChaCha20"), None),
    ("phpseclib3\\Crypt\\Salsa20", "new", Is("Salsa20"), None),
    (
        "phpseclib3\\Crypt\\Hash",
        "new",
        Hash(At(0), Some("sha256")),
        None,
    ),
    (
        "phpseclib3\\Crypt\\RSA",
        "createkey",
        Sized("RSA", At(0)),
        KEYGEN,
    ),
    ("phpseclib3\\Crypt\\RSA", "load*", Is("RSA"), None),
    ("phpseclib3\\Crypt\\RSA", "new", Is("RSA"), None),
    (
        "phpseclib3\\Crypt\\RSA",
        "withhash",
        Hash(At(0), None),
        None,
    ),
    (
        "phpseclib3\\Crypt\\RSA",
        "withmgfhash",
        Hash(At(0), None),
        None,
    ),
    ("phpseclib3\\Crypt\\RSA", "sethash", Hash(At(0), None), None),
    (
        "phpseclib3\\Crypt\\RSA",
        "setmgfhash",
        Hash(At(0), None),
        None,
    ),
    (
        "phpseclib3\\Crypt\\RSA",
        "withpadding",
        Padding(At(0), "RSA"),
        None,
    ),
    (
        "phpseclib3\\Crypt\\RSA",
        "setencryptionmode",
        Padding(At(0), "RSA"),
        None,
    ),
    (
        "phpseclib3\\Crypt\\RSA",
        "setsignaturemode",
        Padding(At(0), "RSA"),
        None,
    ),
    ("phpseclib3\\Crypt\\RSA", "", Nothing, None),
    ("phpseclib3\\Crypt\\EC", "createkey", Curve(At(0)), KEYGEN),
    ("phpseclib3\\Crypt\\EC", "load*", ByKey, None),
    ("phpseclib3\\Crypt\\EC", "withhash", Hash(At(0), None), None),
    ("phpseclib3\\Crypt\\EC", "", Nothing, None),
    (
        "phpseclib3\\Crypt\\DSA",
        "createkey",
        Sized("DSA", At(0)),
        KEYGEN,
    ),
    (
        "phpseclib3\\Crypt\\DSA",
        "withhash",
        Hash(At(0), None),
        None,
    ),
    ("phpseclib3\\Crypt\\DSA", "", Is("DSA"), None),
    ("phpseclib3\\Crypt\\DH", "", Is("DH"), DERIVE),
    ("phpseclib3\\Crypt\\PublicKeyLoader", "load*", ByKey, None),
    ("phpseclib3\\Net\\SSH2", "new", Ssh, None),
    ("phpseclib3\\Net\\SFTP", "new", Ssh, None),
    ("phpseclib3\\*", "", Nothing, None),
    (
        "Firebase\\JWT\\JWT",
        "encode",
        Token(At(2), Some("HS256")),
        SIGN,
    ),
    ("Firebase\\JWT\\JWT", "decode", Token(At(2), None), VERIFY),
    (
        "Firebase\\JWT\\JWT",
        "sign",
        Token(At(2), Some("HS256")),
        SIGN,
    ),
    ("Firebase\\JWT\\JWT", "", Nothing, None),
    ("Firebase\\JWT\\Key", "new", Token(At(1), None), None),
    ("Firebase\\JWT\\JWK", "parsekey*", Token(At(1), None), None),
    ("Firebase\\JWT\\*", "", Nothing, None),
    (
        "Lcobucci\\JWT\\Signer\\Hmac\\Sha256",
        "",
        Is("HMAC-SHA-256"),
        None,
    ),
    (
        "Lcobucci\\JWT\\Signer\\Hmac\\Sha384",
        "",
        Is("HMAC-SHA-384"),
        None,
    ),
    (
        "Lcobucci\\JWT\\Signer\\Hmac\\Sha512",
        "",
        Is("HMAC-SHA-512"),
        None,
    ),
    (
        "Lcobucci\\JWT\\Signer\\Rsa\\Sha256",
        "",
        All(&["RSASSA-PKCS1", "SHA-256"]),
        None,
    ),
    (
        "Lcobucci\\JWT\\Signer\\Rsa\\Sha384",
        "",
        All(&["RSASSA-PKCS1", "SHA-384"]),
        None,
    ),
    (
        "Lcobucci\\JWT\\Signer\\Rsa\\Sha512",
        "",
        All(&["RSASSA-PKCS1", "SHA-512"]),
        None,
    ),
    (
        "Lcobucci\\JWT\\Signer\\Ecdsa\\Sha256",
        "",
        All(&["ECDSA", "SHA-256"]),
        None,
    ),
    (
        "Lcobucci\\JWT\\Signer\\Ecdsa\\Sha384",
        "",
        All(&["ECDSA", "SHA-384"]),
        None,
    ),
    (
        "Lcobucci\\JWT\\Signer\\Ecdsa\\Sha512",
        "",
        All(&["ECDSA", "SHA-512"]),
        None,
    ),
    ("Lcobucci\\JWT\\Signer\\Eddsa", "", Is("Ed25519"), None),
    ("Lcobucci\\JWT\\Signer\\Blake2b", "", Is("BLAKE2b"), None),
    (
        "Defuse\\Crypto\\Crypto",
        "*withpassword",
        All(&["AES-CTR", "HMAC-SHA-256", "PBKDF2"]),
        None,
    ),
    (
        "Defuse\\Crypto\\Crypto",
        "legacydecrypt",
        All(&["AES-CBC", "HMAC-SHA-256"]),
        DECRYPT,
    ),
    (
        "Defuse\\Crypto\\Crypto",
        "",
        All(&["AES-CTR", "HMAC-SHA-256"]),
        None,
    ),
    (
        "Defuse\\Crypto\\File",
        "*withpassword",
        All(&["AES-CTR", "HMAC-SHA-256", "PBKDF2"]),
        None,
    ),
    (
        "Defuse\\Crypto\\File",
        "",
        All(&["AES-CTR", "HMAC-SHA-256"]),
        None,
    ),
    ("Defuse\\Crypto\\Key*", "", Nothing, None),
    ("ParagonIE\\Halite\\Symmetric\\Crypto", "", Later, None),
    (
        "ParagonIE\\Halite\\Asymmetric\\Crypto",
        "sign",
        Is("Ed25519"),
        SIGN,
    ),
    (
        "ParagonIE\\Halite\\Asymmetric\\Crypto",
        "verify",
        Is("Ed25519"),
        VERIFY,
    ),
    ("ParagonIE\\Halite\\Asymmetric\\Crypto", "", Later, None),
    ("ParagonIE\\Halite\\File", "", Later, None),
    ("ParagonIE\\Halite\\Password", "", Is("Argon2"), None),
    (
        "ParagonIE\\Paseto\\Protocol\\Version4",
        "new",
        All(&["ChaCha20", "BLAKE2b", "Ed25519"]),
        None,
    ),
    (
        "ParagonIE\\Paseto\\Protocol\\Version3",
        "new",
        All(&["AES-CTR", "HMAC-SHA-384", "ECDSA"]),
        None,
    ),
    (
        "ParagonIE\\Paseto\\Protocol\\Version2",
        "new",
        All(&["XChaCha20-Poly1305", "Ed25519"]),
        None,
    ),
    (
        "ParagonIE\\Paseto\\Protocol\\Version1",
        "new",
        All(&["AES-CTR", "HMAC-SHA-384", "RSASSA-PSS"]),
        None,
    ),
    ("ParagonIE\\Paseto\\*", "", Nothing, None),
    (
        "Jose\\Component\\Signature\\Algorithm\\*",
        "new",
        TokenByName,
        None,
    ),
    (
        "Jose\\Component\\Encryption\\Algorithm\\*",
        "new",
        TokenByName,
        None,
    ),
    ("Illuminate\\Support\\Facades\\Crypt", "", Later, None),
    ("Illuminate\\Support\\Facades\\Hash", "make", Later, None),
    ("Illuminate\\Support\\Facades\\Hash", "", Nothing, None),
    // What Laravel calls them for short.
    ("Crypt", "encrypt*", Later, ENCRYPT),
    ("Crypt", "decrypt*", Later, DECRYPT),
    ("Hash", "make", Later, None),
    (
        "Illuminate\\Encryption\\Encrypter",
        "new",
        Cipher(At(1), Some("aes-128-cbc")),
        None,
    ),
    ("Illuminate\\Encryption\\*", "", Nothing, None),
    ("Illuminate\\Hashing\\BcryptHasher", "", Is("bcrypt"), None),
    ("Illuminate\\Hashing\\ArgonHasher", "", Is("Argon2"), None),
    (
        "Symfony\\Component\\PasswordHasher\\Hasher\\SodiumPasswordHasher",
        "new",
        Is("Argon2"),
        None,
    ),
    (
        "Symfony\\Component\\PasswordHasher\\Hasher\\NativePasswordHasher",
        "new",
        Later,
        None,
    ),
    (
        "Symfony\\Component\\PasswordHasher\\Hasher\\Pbkdf2PasswordHasher",
        "new",
        Derive("PBKDF2", At(0), Some("sha512")),
        None,
    ),
    (
        "Symfony\\Component\\PasswordHasher\\Hasher\\MessageDigestPasswordHasher",
        "new",
        Hash(At(0), Some("sha512")),
        None,
    ),
];

pub(super) const RUBY: &[Row] = &[
    ("Digest::MD5", "", Is("MD5"), None),
    ("Digest::SHA1", "", Is("SHA-1"), None),
    ("Digest::SHA256", "", Is("SHA-256"), None),
    ("Digest::SHA384", "", Is("SHA-384"), None),
    ("Digest::SHA512", "", Is("SHA-512"), None),
    ("Digest::RMD160", "", Is("RIPEMD-160"), None),
    ("Digest::SHA2", "new", Hash(At(0), Some("256")), None),
    ("Digest::SHA2", "", Is("SHA-256"), None),
    ("Digest::SHA3", "new", Hash(At(0), Some("512")), None),
    ("Digest", "const_get", Hash(At(0), None), None),
    ("Digest", "hexencode", Nothing, None),
    ("", "Digest", Hash(At(0), None), None),
    ("OpenSSL::Digest::MD4", "", Is("MD4"), None),
    ("OpenSSL::Digest::MD5", "", Is("MD5"), None),
    ("OpenSSL::Digest::SHA1", "", Is("SHA-1"), None),
    ("OpenSSL::Digest::SHA224", "", Is("SHA-224"), None),
    ("OpenSSL::Digest::SHA256", "", Is("SHA-256"), None),
    ("OpenSSL::Digest::SHA384", "", Is("SHA-384"), None),
    ("OpenSSL::Digest::SHA512", "", Is("SHA-512"), None),
    ("OpenSSL::Digest::RIPEMD160", "", Is("RIPEMD-160"), None),
    ("OpenSSL::Digest::Digest", "new", Hash(At(0), None), None),
    ("OpenSSL::Digest::*", "", DigestByName, None),
    ("OpenSSL::OPENSSL_*", "", Nothing, None),
    (
        "OpenSSL::Netscape::SPKI",
        "sign",
        Signature(At(1), None),
        SIGN,
    ),
    ("OpenSSL::Netscape::SPKI", "", Nothing, None),
    ("OpenSSL::Digest", "new", Hash(At(0), None), None),
    ("OpenSSL::Digest", "digest", Hash(At(0), None), None),
    ("OpenSSL::Digest", "hexdigest", Hash(At(0), None), None),
    ("OpenSSL::Digest", "base64digest", Hash(At(0), None), None),
    ("OpenSSL::Digest", "const_get", Hash(At(0), None), None),
    ("OpenSSL::Digest", "", Nothing, None),
    ("OpenSSL", "Digest", Hash(At(0), None), None),
    ("OpenSSL::HMAC", "new", Hmac(At(1), None), None),
    ("OpenSSL::HMAC", "digest", Hmac(At(0), None), None),
    ("OpenSSL::HMAC", "hexdigest", Hmac(At(0), None), None),
    ("OpenSSL::HMAC", "base64digest", Hmac(At(0), None), None),
    ("OpenSSL::HMAC", "", Nothing, None),
    ("OpenSSL::Cipher::Cipher", "new", Cipher(At(0), None), None),
    ("OpenSSL::Cipher", "new", Cipher(At(0), None), None),
    ("OpenSSL::Cipher", "", Nothing, None),
    (
        "OpenSSL::Cipher::AES",
        "new",
        Mode("AES", At(1), Some("cbc")),
        None,
    ),
    (
        "OpenSSL::Cipher::AES128",
        "new",
        Mode("AES-128", At(0), Some("cbc")),
        None,
    ),
    (
        "OpenSSL::Cipher::AES192",
        "new",
        Mode("AES-192", At(0), Some("cbc")),
        None,
    ),
    (
        "OpenSSL::Cipher::AES256",
        "new",
        Mode("AES-256", At(0), Some("cbc")),
        None,
    ),
    (
        "OpenSSL::Cipher::DES",
        "new",
        Mode("DES", At(0), Some("cbc")),
        None,
    ),
    (
        "OpenSSL::Cipher::BF",
        "new",
        Mode("Blowfish", At(0), Some("cbc")),
        None,
    ),
    (
        "OpenSSL::Cipher::CAST5",
        "new",
        Mode("CAST5", At(0), Some("cbc")),
        None,
    ),
    (
        "OpenSSL::Cipher::IDEA",
        "new",
        Mode("IDEA", At(0), Some("cbc")),
        None,
    ),
    (
        "OpenSSL::Cipher::RC2",
        "new",
        Mode("RC2", At(0), Some("cbc")),
        None,
    ),
    ("OpenSSL::Cipher::RC4", "new", Is("RC4"), None),
    ("OpenSSL::Cipher::*", "", Nothing, None),
    ("OpenSSL::PKey::RSA", "new", Sized("RSA", At(0)), None),
    (
        "OpenSSL::PKey::RSA",
        "generate",
        Sized("RSA", At(0)),
        KEYGEN,
    ),
    (
        "OpenSSL::PKey::RSA",
        "sign",
        SignedBy("RSASSA-PKCS1", At(0), None),
        SIGN,
    ),
    (
        "OpenSSL::PKey::RSA",
        "verify",
        SignedBy("RSASSA-PKCS1", At(0), None),
        VERIFY,
    ),
    ("OpenSSL::PKey::RSA", "sign_pss", Is("RSASSA-PSS"), SIGN),
    ("OpenSSL::PKey::RSA", "verify_pss", Is("RSASSA-PSS"), VERIFY),
    (
        "OpenSSL::PKey::RSA",
        "public_encrypt",
        Padding(At(1), "RSAES-PKCS1"),
        ENCRYPT,
    ),
    (
        "OpenSSL::PKey::RSA",
        "private_decrypt",
        Padding(At(1), "RSAES-PKCS1"),
        DECRYPT,
    ),
    ("OpenSSL::PKey::RSA", "", Nothing, None),
    ("OpenSSL::PKey::EC", "new", Curve(At(0)), None),
    ("OpenSSL::PKey::EC", "generate", Curve(At(0)), KEYGEN),
    (
        "OpenSSL::PKey::EC",
        "sign",
        SignedBy("ECDSA", At(0), None),
        SIGN,
    ),
    (
        "OpenSSL::PKey::EC",
        "verify",
        SignedBy("ECDSA", At(0), None),
        VERIFY,
    ),
    ("OpenSSL::PKey::EC", "dsa_sign_asn1", Is("ECDSA"), SIGN),
    ("OpenSSL::PKey::EC", "dsa_verify_asn1", Is("ECDSA"), VERIFY),
    ("OpenSSL::PKey::EC", "dh_compute_key", Is("ECDH"), DERIVE),
    ("OpenSSL::PKey::EC::Group", "new", Curve(At(0)), None),
    ("OpenSSL::PKey::EC", "", Nothing, None),
    ("OpenSSL::PKey::EC::*", "", Nothing, None),
    ("OpenSSL::PKey::DSA", "new", Sized("DSA", At(0)), None),
    (
        "OpenSSL::PKey::DSA",
        "generate",
        Sized("DSA", At(0)),
        KEYGEN,
    ),
    ("OpenSSL::PKey::DSA", "", Is("DSA"), None),
    ("OpenSSL::PKey::DH", "new", Sized("DH", At(0)), None),
    ("OpenSSL::PKey::DH", "generate", Sized("DH", At(0)), KEYGEN),
    ("OpenSSL::PKey::DH", "", Is("DH"), DERIVE),
    ("OpenSSL::PKey", "generate_key", Kind(At(0)), KEYGEN),
    ("OpenSSL::PKey", "generate_parameters", Kind(At(0)), KEYGEN),
    ("OpenSSL::PKey", "sign", Signature(At(0), None), SIGN),
    ("OpenSSL::PKey", "verify", Signature(At(0), None), VERIFY),
    ("OpenSSL::PKey", "", Nothing, None),
    (
        "OpenSSL::PKCS5",
        "pbkdf2_hmac_sha1",
        All(&["PBKDF2", "HMAC-SHA-1"]),
        None,
    ),
    (
        "OpenSSL::PKCS5",
        "pbkdf2_hmac",
        Derive("PBKDF2", At(4), None),
        None,
    ),
    (
        "OpenSSL::KDF",
        "pbkdf2_hmac",
        Derive("PBKDF2", Key("hash"), None),
        None,
    ),
    (
        "OpenSSL::KDF",
        "hkdf",
        Derive("HKDF", Key("hash"), None),
        None,
    ),
    ("OpenSSL::KDF", "scrypt", Is("scrypt"), None),
    (
        "OpenSSL::X509::Certificate",
        "sign",
        Signature(At(1), None),
        SIGN,
    ),
    (
        "OpenSSL::X509::Request",
        "sign",
        Signature(At(1), None),
        SIGN,
    ),
    ("OpenSSL::X509::CRL", "sign", Signature(At(1), None), SIGN),
    ("OpenSSL::X509*", "", Nothing, None),
    ("OpenSSL::SSL::SSLContext", "", Tls, None),
    ("OpenSSL::SSL::SSLSocket", "", Tls, None),
    ("OpenSSL::SSL::SSLServer", "", Tls, None),
    ("OpenSSL::SSL*", "", Nothing, None),
    ("OpenSSL::Utils", "", Nothing, None),
    ("OpenSSL::PKCS12", "create", Later, None),
    ("OpenSSL::PKCS7", "encrypt", Later, None),
    ("OpenSSL::PKCS7", "sign", ByKey, SIGN),
    ("OpenSSL::PKCS12*", "", Nothing, None),
    ("OpenSSL::PKCS7*", "", Nothing, None),
    ("OpenSSL::ASN1*", "", Nothing, None),
    ("OpenSSL::BN", "", Nothing, None),
    ("OpenSSL::OCSP*", "", Nothing, None),
    ("OpenSSL::Random", "", Nothing, None),
    ("OpenSSL::Config", "", Nothing, None),
    ("OpenSSL::Engine", "", Nothing, None),
    ("OpenSSL::Provider", "", Nothing, None),
    ("OpenSSL", "", Nothing, None),
    ("BCrypt::Password", "", Is("bcrypt"), None),
    ("BCrypt::Engine", "hash_secret", Is("bcrypt"), None),
    ("BCrypt::*", "", Nothing, None),
    ("", "has_secure_password", Is("bcrypt"), None),
    ("Argon2::Password", "", Is("Argon2"), None),
    ("Argon2::*", "", Nothing, None),
    ("SCrypt::Password", "", Is("scrypt"), None),
    ("SCrypt::Engine", "", Is("scrypt"), None),
    ("JWT", "encode", Token(At(2), Some("HS256")), SIGN),
    (
        "JWT",
        "decode",
        Token(Key("algorithm*"), Some("HS256")),
        VERIFY,
    ),
    ("JWT", "", Nothing, None),
    ("JWT::*", "", Nothing, None),
    ("RbNaCl::SecretBox", "", Is("XSalsa20-Poly1305"), None),
    (
        "RbNaCl::SecretBoxes::XSalsa20Poly1305",
        "",
        Is("XSalsa20-Poly1305"),
        None,
    ),
    (
        "RbNaCl::Box",
        "",
        All(&["X25519", "XSalsa20-Poly1305"]),
        None,
    ),
    (
        "RbNaCl::Boxes::*",
        "",
        All(&["X25519", "XSalsa20-Poly1305"]),
        None,
    ),
    (
        "RbNaCl::SimpleBox",
        "from_keypair",
        All(&["X25519", "XSalsa20-Poly1305"]),
        None,
    ),
    ("RbNaCl::SimpleBox", "", Is("XSalsa20-Poly1305"), None),
    ("RbNaCl::PrivateKey", "", Is("X25519"), None),
    ("RbNaCl::GroupElement", "", Is("X25519"), None),
    ("RbNaCl::SigningKey", "", Is("Ed25519"), None),
    ("RbNaCl::VerifyKey", "", Is("Ed25519"), None),
    ("RbNaCl::Signatures::Ed25519::*", "", Is("Ed25519"), None),
    ("RbNaCl::Hash", "sha256", Is("SHA-256"), None),
    ("RbNaCl::Hash", "sha512", Is("SHA-512"), None),
    ("RbNaCl::Hash", "blake2b", Is("BLAKE2b"), None),
    ("RbNaCl::HMAC::SHA256", "", Is("HMAC-SHA-256"), None),
    ("RbNaCl::HMAC::SHA512", "", Is("HMAC-SHA-512"), None),
    ("RbNaCl::HMAC::SHA512256", "", Is("HMAC-SHA-512"), None),
    (
        "RbNaCl::AEAD::ChaCha20Poly1305*",
        "",
        Is("ChaCha20-Poly1305"),
        None,
    ),
    (
        "RbNaCl::AEAD::XChaCha20Poly1305*",
        "",
        Is("XChaCha20-Poly1305"),
        None,
    ),
    ("RbNaCl::PasswordHash", "scrypt", Is("scrypt"), None),
    ("RbNaCl::PasswordHash", "argon2*", Is("Argon2"), None),
    ("RbNaCl::PasswordHash::Argon2", "", Is("Argon2"), None),
    ("RbNaCl::PasswordHash::SCrypt", "", Is("scrypt"), None),
    ("RbNaCl::Random", "", Nothing, None),
    ("RbNaCl::Util", "", Nothing, None),
    ("Ed25519::SigningKey", "", Is("Ed25519"), None),
    ("Ed25519::VerifyKey", "", Is("Ed25519"), None),
    ("X25519::*", "", Is("X25519"), None),
    (
        "ActiveSupport::MessageEncryptor",
        "new",
        Cipher(Key("cipher"), Some("aes-256-gcm")),
        None,
    ),
    (
        "ActiveSupport::MessageVerifier",
        "new",
        Hmac(Key("digest"), Some("SHA1")),
        None,
    ),
    (
        "ActiveSupport::KeyGenerator",
        "new",
        Derive("PBKDF2", Key("hash_digest_class"), Some("SHA1")),
        None,
    ),
    ("Lockbox", "new", Bare(Key("algorithm"), None), None),
    ("Net::SSH", "start", Ssh, None),
    ("Net::SFTP", "start", Ssh, None),
    ("Net::SCP", "", Ssh, None),
    ("Digest::UUID", "uuid_v5", Is("SHA-1"), None),
    ("Digest::UUID", "uuid_v3", Is("MD5"), None),
    ("Digest::UUID", "", Nothing, None),
    ("Digest", "", Nothing, None),
    ("SymmetricEncryption", "encrypt", Later, ENCRYPT),
    ("SymmetricEncryption", "decrypt", Later, DECRYPT),
    ("RbNaCl::PublicKey", "", Is("X25519"), None),
    ("RbNaCl::GroupElements::*", "", Is("X25519"), None),
    ("RbNaCl::Init", "", Nothing, None),
    ("RbNaCl::SelfTest", "", Nothing, None),
    ("RbNaCl", "", Nothing, None),
    (
        "?",
        "public_encrypt",
        Padding(At(1), "RSAES-PKCS1"),
        ENCRYPT,
    ),
    (
        "?",
        "private_decrypt",
        Padding(At(1), "RSAES-PKCS1"),
        DECRYPT,
    ),
    ("?", "sign_pss", Is("RSASSA-PSS"), SIGN),
    ("?", "verify_pss", Is("RSASSA-PSS"), VERIFY),
    ("?", "dsa_sign_asn1", Is("ECDSA"), SIGN),
    ("?", "dsa_verify_asn1", Is("ECDSA"), VERIFY),
    ("?", "dh_compute_key", Is("ECDH"), DERIVE),
    // The passwords of Unix, by the beginning of the salt.
    ("?", "crypt", Later, None),
    (
        "",
        "attr_encrypted",
        Cipher(Key("algorithm"), Some("aes-256-gcm")),
        None,
    ),
    ("", "eval", Runs, None),
    ("", "instance_eval", Runs, None),
    ("", "class_eval", Runs, None),
    ("", "module_eval", Runs, None),
    ("", "load", Loads, None),
    ("", "require", Loads, None),
    ("", "require_relative", Loads, None),
    ("", "system", Words(0), None),
    ("", "exec", Words(0), None),
    ("", "spawn", Words(0), None),
    ("", "open", Pipe, None),
    ("Kernel", "system", Words(0), None),
    ("Kernel", "exec", Words(0), None),
    ("Kernel", "spawn", Words(0), None),
    ("Kernel", "open", Pipe, None),
    ("Kernel", "load", Loads, None),
    ("Kernel", "require", Loads, None),
    ("Process", "spawn", Words(0), None),
    ("Process", "exec", Words(0), None),
    ("PTY", "spawn", Words(0), None),
    ("IO", "popen", Command(0), None),
    // Each of these is a command by itself.
    ("Open3", "pipeline*", Command(usize::MAX), None),
    ("Open3", "", Words(0), None),
    ("", "ffi_lib", Compiled, None),
    ("Fiddle", "dlopen", Compiled, None),
];

pub(super) const PERL: &[Row] = &[
    ("Digest::MD5", "", Is("MD5"), None),
    ("Digest::MD5::File", "", Is("MD5"), None),
    ("Digest::Perl::MD5", "", Is("MD5"), None),
    ("Digest::CRC*", "", Nothing, None),
    ("Digest::BubbleBabble", "", Nothing, None),
    ("Digest::MD4", "", Is("MD4"), None),
    ("Digest::SHA1", "", Is("SHA-1"), None),
    ("Digest::SHA", "new", Hash(At(0), Some("SHA-1")), None),
    ("Digest::SHA", "sha1*", Is("SHA-1"), None),
    ("Digest::SHA", "sha224*", Is("SHA-224"), None),
    ("Digest::SHA", "sha256*", Is("SHA-256"), None),
    ("Digest::SHA", "sha384*", Is("SHA-384"), None),
    ("Digest::SHA", "sha512224*", Is("SHA-512/224"), None),
    ("Digest::SHA", "sha512256*", Is("SHA-512/256"), None),
    ("Digest::SHA", "sha512*", Is("SHA-512"), None),
    ("Digest::SHA", "hmac_sha1*", Is("HMAC-SHA-1"), None),
    ("Digest::SHA", "hmac_sha224*", Is("HMAC-SHA-224"), None),
    ("Digest::SHA", "hmac_sha256*", Is("HMAC-SHA-256"), None),
    ("Digest::SHA", "hmac_sha384*", Is("HMAC-SHA-384"), None),
    ("Digest::SHA", "hmac_sha512*", Is("HMAC-SHA-512"), None),
    ("Digest::SHA", "", Nothing, None),
    ("Digest::SHA3", "new", Hash(At(0), Some("SHA3-224")), None),
    ("Digest::SHA3", "sha3_224*", Is("SHA3-224"), None),
    ("Digest::SHA3", "sha3_256*", Is("SHA3-256"), None),
    ("Digest::SHA3", "sha3_384*", Is("SHA3-384"), None),
    ("Digest::SHA3", "sha3_512*", Is("SHA3-512"), None),
    ("Digest::SHA3", "", Nothing, None),
    ("Digest::HMAC_MD5", "", Is("HMAC-MD5"), None),
    ("Digest::HMAC_SHA1", "", Is("HMAC-SHA-1"), None),
    ("Digest::HMAC", "new", Hmac(At(1), None), None),
    ("Digest::HMAC", "hmac*", Hmac(At(2), None), None),
    ("Digest", "new", Hash(At(0), None), None),
    ("Crypt::CBC", "new", In(Key("cipher"), "cbc"), None),
    ("Crypt::CBC*", "", Nothing, None),
    ("Crypt::DH", "", Is("DH"), None),
    ("Crypt::DH::GMP", "", Is("DH"), None),
    ("Crypt::DSA*", "", Is("DSA"), None),
    (
        "Crypt::RSA::Key",
        "generate",
        Sized("RSA", Key("Size")),
        KEYGEN,
    ),
    ("Crypt::RSA::DataFormat", "", Nothing, None),
    ("Crypt::RSA*", "", Is("RSA"), None),
    ("Crypt::OpenPGP", "", Later, None),
    ("Crypt::OpenPGP::*", "", Nothing, None),
    ("Crypt::Passphrase", "", Later, None),
    ("Crypt::Passphrase::*", "", Nothing, None),
    ("Crypt::OpenSSL::DSA", "", Is("DSA"), None),
    ("Crypt::OpenSSL::DSA::*", "", Nothing, None),
    ("Crypt::OpenSSL::Verify*", "", Nothing, None),
    ("Crypt::PK::Ed448", "", Is("Ed448"), None),
    ("Crypt::PK::X448", "", Is("X448"), None),
    (
        "Crypt::AuthEnc::XChaCha20Poly1305",
        "",
        Is("XChaCha20-Poly1305"),
        None,
    ),
    ("Crypt::Checksum*", "", Nothing, None),
    ("Crypt::PBKDF2::Hash::HMACSHA1", "", Is("HMAC-SHA-1"), None),
    ("Crypt::PBKDF2::Hash::HMACSHA2", "", Later, None),
    ("Crypt::PBKDF2::Hash::HMACSHA3", "", Later, None),
    ("Crypt::PBKDF2", "generate", Nothing, None),
    ("Crypt::Rijndael", "new", Is("AES"), None),
    ("Crypt::OpenSSL::AES", "new", Is("AES"), None),
    ("Crypt::DES", "new", Is("DES"), None),
    ("Crypt::DES_EDE3", "new", Is("3DES"), None),
    ("Crypt::Blowfish", "new", Is("Blowfish"), None),
    ("Crypt::Twofish", "new", Is("Twofish"), None),
    ("Crypt::IDEA", "new", Is("IDEA"), None),
    ("Crypt::RC4", "", Is("RC4"), None),
    ("Crypt::Cipher", "new", Bare(At(0), None), None),
    ("Crypt::Cipher", "", Nothing, None),
    ("Crypt::Cipher::AES", "new", Is("AES"), None),
    ("Crypt::Cipher::*", "new", CipherByName, None),
    ("Crypt::Cipher::*", "", Nothing, None),
    ("Crypt::Mode::CBC", "new", In(At(0), "cbc"), None),
    ("Crypt::Mode::CFB", "new", In(At(0), "cfb"), None),
    ("Crypt::Mode::CTR", "new", In(At(0), "ctr"), None),
    ("Crypt::Mode::ECB", "new", In(At(0), "ecb"), None),
    ("Crypt::Mode::OFB", "new", In(At(0), "ofb"), None),
    ("Crypt::AuthEnc::GCM", "new", In(At(0), "gcm"), None),
    ("Crypt::AuthEnc::GCM", "gcm_*", In(At(0), "gcm"), None),
    ("Crypt::AuthEnc::CCM", "new", In(At(0), "ccm"), None),
    ("Crypt::AuthEnc::CCM", "ccm_*", In(At(0), "ccm"), None),
    ("Crypt::AuthEnc::EAX", "", Later, None),
    ("Crypt::AuthEnc::OCB", "", Later, None),
    (
        "Crypt::AuthEnc::ChaCha20Poly1305",
        "",
        Is("ChaCha20-Poly1305"),
        None,
    ),
    ("Crypt::Digest", "new", Hash(At(0), None), None),
    ("Crypt::Digest", "digest_*", Hash(At(0), None), None),
    ("Crypt::Digest", "hashsize", Nothing, None),
    ("Crypt::Digest::MD5", "", Is("MD5"), None),
    ("Crypt::Digest::SHA1", "", Is("SHA-1"), None),
    ("Crypt::Digest::SHA224", "", Is("SHA-224"), None),
    ("Crypt::Digest::SHA256", "", Is("SHA-256"), None),
    ("Crypt::Digest::SHA384", "", Is("SHA-384"), None),
    ("Crypt::Digest::SHA512", "", Is("SHA-512"), None),
    ("Crypt::Digest::SHA3_256", "", Is("SHA3-256"), None),
    ("Crypt::Digest::SHA3_512", "", Is("SHA3-512"), None),
    ("Crypt::Digest::RIPEMD160", "", Is("RIPEMD-160"), None),
    ("Crypt::Digest::Whirlpool", "", Is("Whirlpool"), None),
    ("Crypt::Digest::*", "hashsize", Nothing, None),
    ("Crypt::Digest::*", "", DigestByName, None),
    ("Crypt::Mac::HMAC", "new", Hmac(At(0), None), None),
    ("Crypt::Mac::HMAC", "hmac*", Hmac(At(0), None), None),
    ("Crypt::Mac::Poly1305", "", Is("Poly1305"), None),
    ("Crypt::Mac::OMAC", "", Is("CMAC"), None),
    (
        "Crypt::KeyDerivation",
        "pbkdf2",
        Derive("PBKDF2", At(3), Some("SHA256")),
        None,
    ),
    (
        "Crypt::KeyDerivation",
        "pbkdf1",
        Derive("PBKDF1", At(3), Some("SHA256")),
        None,
    ),
    (
        "Crypt::KeyDerivation",
        "hkdf*",
        Derive("HKDF", At(2), Some("SHA256")),
        None,
    ),
    ("Crypt::KeyDerivation", "scrypt*", Is("scrypt"), None),
    ("Crypt::KeyDerivation", "argon2*", Is("Argon2"), None),
    (
        "Crypt::PK::RSA",
        "generate_key",
        Bytes("RSA", At(0)),
        KEYGEN,
    ),
    ("Crypt::PK::RSA", "new", Is("RSA"), None),
    (
        "Crypt::PK::RSA",
        "sign_*",
        SignedBy("RSASSA-PSS", At(1), Some("SHA1")),
        SIGN,
    ),
    (
        "Crypt::PK::RSA",
        "verify_*",
        SignedBy("RSASSA-PSS", At(2), Some("SHA1")),
        VERIFY,
    ),
    (
        "Crypt::PK::RSA",
        "encrypt",
        Padding(At(1), "RSAES-OAEP"),
        ENCRYPT,
    ),
    (
        "Crypt::PK::RSA",
        "decrypt",
        Padding(At(1), "RSAES-OAEP"),
        DECRYPT,
    ),
    ("Crypt::PK::RSA", "", Nothing, None),
    ("Crypt::PK::ECC", "generate_key", Curve(At(0)), KEYGEN),
    ("Crypt::PK::ECC", "new", ByKey, None),
    ("Crypt::PK::ECC", "sign_*", Is("ECDSA"), SIGN),
    ("Crypt::PK::ECC", "verify_*", Is("ECDSA"), VERIFY),
    ("Crypt::PK::ECC", "shared_secret", Is("ECDH"), DERIVE),
    ("Crypt::PK::ECC", "", Nothing, None),
    ("Crypt::PK::Ed25519", "", Is("Ed25519"), None),
    ("Crypt::PK::X25519", "", Is("X25519"), None),
    ("Crypt::PK::DSA", "", Is("DSA"), None),
    ("Crypt::PK::DH", "", Is("DH"), None),
    ("Crypt::Stream::ChaCha", "", Is("ChaCha20"), None),
    ("Crypt::Stream::RC4", "", Is("RC4"), None),
    ("Crypt::Stream::Salsa20", "", Is("Salsa20"), None),
    ("Crypt::PRNG*", "", Nothing, None),
    ("Crypt::Misc", "", Nothing, None),
    ("CryptX", "", Nothing, None),
    ("Math::BigInt*", "", Nothing, None),
    (
        "Crypt::OpenSSL::RSA",
        "generate_key",
        Sized("RSA", At(0)),
        KEYGEN,
    ),
    ("Crypt::OpenSSL::RSA", "new_*", Is("RSA"), None),
    ("Crypt::OpenSSL::RSA", "use_md5_hash", Is("MD5"), None),
    ("Crypt::OpenSSL::RSA", "use_sha1_hash", Is("SHA-1"), None),
    (
        "Crypt::OpenSSL::RSA",
        "use_sha256_hash",
        Is("SHA-256"),
        None,
    ),
    (
        "Crypt::OpenSSL::RSA",
        "use_sha384_hash",
        Is("SHA-384"),
        None,
    ),
    (
        "Crypt::OpenSSL::RSA",
        "use_sha512_hash",
        Is("SHA-512"),
        None,
    ),
    (
        "Crypt::OpenSSL::RSA",
        "use_pkcs1_oaep_padding",
        Is("RSAES-OAEP"),
        None,
    ),
    (
        "Crypt::OpenSSL::RSA",
        "use_pkcs1_pss_padding",
        Is("RSASSA-PSS"),
        None,
    ),
    (
        "Crypt::OpenSSL::RSA",
        "use_pkcs1_padding",
        Is("RSAES-PKCS1"),
        None,
    ),
    ("Crypt::OpenSSL::RSA", "", Nothing, None),
    ("Crypt::OpenSSL::X509", "", Nothing, None),
    ("Crypt::OpenSSL::Random", "", Nothing, None),
    ("Crypt::OpenSSL::Bignum", "", Nothing, None),
    ("Crypt::Eksblowfish*", "", Is("bcrypt"), None),
    ("Crypt::Bcrypt", "", Is("bcrypt"), None),
    ("Crypt::Argon2", "", Is("Argon2"), None),
    ("Crypt::ScryptKDF", "", Is("scrypt"), None),
    (
        "Crypt::PBKDF2",
        "new",
        Derive("PBKDF2", Key("hash_class"), Some("SHA1")),
        None,
    ),
    ("Crypt::JWT", "encode_jwt", Token(Key("alg"), None), SIGN),
    ("Crypt::JWT", "decode_jwt", Later, VERIFY),
    ("Crypt::URandom", "", Nothing, None),
    ("Crypt::Random*", "", Nothing, None),
    ("IO::Socket::SSL", "", Tls, None),
    (
        "Net::SSLeay",
        "EVP_get_digestbyname",
        Hash(At(0), None),
        None,
    ),
    (
        "Net::SSLeay",
        "EVP_get_cipherbyname",
        Cipher(At(0), None),
        None,
    ),
    ("Net::SSLeay", "EVP_md5", Is("MD5"), None),
    ("Net::SSLeay", "EVP_sha1", Is("SHA-1"), None),
    ("Net::SSLeay", "EVP_sha256", Is("SHA-256"), None),
    ("Net::SSLeay", "EVP_sha512", Is("SHA-512"), None),
    ("Net::SSLeay", "", Tls, None),
    ("Net::SSL", "", Tls, None),
    ("Net::HTTPS", "", Tls, None),
    ("Net::SSH*", "", Ssh, None),
    ("Net::SFTP*", "", Ssh, None),
    ("Net::OpenSSH", "", Ssh, None),
    ("Authen::Passphrase::BlowfishCrypt", "", Is("bcrypt"), None),
    ("?", "use_sha1_hash", Is("SHA-1"), None),
    ("?", "use_sha256_hash", Is("SHA-256"), None),
    ("?", "use_sha384_hash", Is("SHA-384"), None),
    ("?", "use_sha512_hash", Is("SHA-512"), None),
    ("?", "use_pkcs1_oaep_padding", Is("RSAES-OAEP"), None),
    ("?", "use_pkcs1_pss_padding", Is("RSASSA-PSS"), None),
    ("IPC::Open2", "open2", Words(2), None),
    ("IPC::Open2", "", Nothing, None),
    ("IPC::Open3", "open3", Words(3), None),
    ("IPC::Open3", "", Nothing, None),
    ("IPC::Run", "run", Words(0), None),
    ("IPC::Run", "", Nothing, None),
    ("IPC::System::Simple", "system*", Words(0), None),
    ("IPC::System::Simple", "capture*", Words(0), None),
    ("IPC::System::Simple", "", Nothing, None),
    ("FFI::Platypus", "new", Compiled, None),
    ("FFI::Platypus", "", Nothing, None),
    ("", "crypt", Later, None),
    ("", "system", Words(0), None),
    ("", "exec", Words(0), None),
    ("", "readpipe", Command(0), None),
    ("", "open", Pipe, None),
    ("", "eval", Runs, None),
];

pub(super) const LUA: &[Row] = &[
    ("ngx", "md5*", Is("MD5"), None),
    ("ngx", "sha1_bin", Is("SHA-1"), None),
    ("ngx", "hmac_sha1", Is("HMAC-SHA-1"), None),
    ("ngx.ssl*", "", Nothing, None),
    ("?", "sslhandshake", Tls, None),
    ("resty.md5", "", Is("MD5"), None),
    ("resty.sha1", "", Is("SHA-1"), None),
    ("resty.sha224", "", Is("SHA-224"), None),
    ("resty.sha256", "", Is("SHA-256"), None),
    ("resty.sha384", "", Is("SHA-384"), None),
    ("resty.sha512", "", Is("SHA-512"), None),
    ("resty.aes", "cipher", Mode("AES", At(1), Some("cbc")), None),
    // Without a cipher it takes 128 bits and CBC, with MD5 for the key.
    ("resty.aes", "new", Nothing, None),
    ("resty.aes", "", Nothing, None),
    ("resty.hmac", "new", Hmac(At(1), Some("MD5")), None),
    (
        "resty.rsa",
        "generate_rsa_keys",
        Sized("RSA", At(1)),
        KEYGEN,
    ),
    ("resty.rsa", "new", Is("RSA"), None),
    ("resty.string", "", Nothing, None),
    ("resty.random", "", Nothing, None),
    ("resty.jwt", "sign", Nothing, None),
    ("resty.jwt", "", Later, None),
    (
        "resty.openssl.digest",
        "new",
        Hash(At(0), Some("sha1")),
        None,
    ),
    ("resty.openssl.hmac", "new", Hmac(At(1), Some("sha1")), None),
    ("resty.openssl.mac", "new", Later, None),
    ("resty.openssl.cipher", "new", Cipher(At(0), None), None),
    ("resty.openssl.pkey", "new", Kind(Key("type")), None),
    ("resty.openssl.pkey", "sign", ByKey, SIGN),
    ("resty.openssl.pkey", "verify", ByKey, VERIFY),
    ("resty.openssl.kdf", "new", Later, None),
    ("resty.openssl.kdf", "derive", Later, None),
    ("resty.openssl*", "", Nothing, None),
    // luaossl
    ("openssl.digest", "new", Hash(At(0), Some("sha1")), None),
    ("openssl.hmac", "new", Hmac(At(1), Some("sha1")), None),
    ("openssl.cipher", "new", Cipher(At(0), None), None),
    ("openssl.pkey", "new", Kind(Key("type")), None),
    ("openssl.pkey", "sign", ByKey, SIGN),
    ("openssl.pkey", "verify", ByKey, VERIFY),
    ("openssl.kdf", "derive", Later, None),
    ("openssl.ssl*", "", Tls, None),
    ("openssl.x509*", "", Nothing, None),
    ("openssl.rand", "", Nothing, None),
    ("openssl.pkey", "", Nothing, None),
    ("openssl", "", Nothing, None),
    ("openssl.bignum", "", Nothing, None),
    // lua-openssl
    ("openssl.digest", "digest", Hash(At(0), None), None),
    ("openssl.digest", "get", Hash(At(0), None), None),
    ("openssl.cipher", "encrypt", Cipher(At(0), None), ENCRYPT),
    ("openssl.cipher", "decrypt", Cipher(At(0), None), DECRYPT),
    ("openssl.cipher", "get", Cipher(At(0), None), None),
    ("openssl.hmac", "hmac", Hmac(At(0), None), None),
    // luacrypto
    ("crypto", "digest", Hash(At(0), None), None),
    ("crypto", "encrypt", Cipher(At(0), None), ENCRYPT),
    ("crypto", "decrypt", Cipher(At(0), None), DECRYPT),
    ("crypto.digest", "new", Hash(At(0), None), None),
    ("crypto.evp", "digest", Hash(At(0), None), None),
    ("crypto.hmac", "digest", Hmac(At(0), None), None),
    ("crypto.hmac", "new", Hmac(At(0), None), None),
    ("md5", "crypt", All(&["MD5"]), None),
    ("md5", "", Is("MD5"), None),
    ("sha1", "hmac*", Is("HMAC-SHA-1"), None),
    ("sha1", "", Is("SHA-1"), None),
    ("sha2", "md5", Is("MD5"), None),
    ("sha2", "sha1", Is("SHA-1"), None),
    ("sha2", "sha224", Is("SHA-224"), None),
    ("sha2", "sha256", Is("SHA-256"), None),
    ("sha2", "sha384", Is("SHA-384"), None),
    ("sha2", "sha512", Is("SHA-512"), None),
    ("sha2", "sha3_256", Is("SHA3-256"), None),
    ("sha2", "sha3_512", Is("SHA3-512"), None),
    ("sha2", "hmac", Is("HMAC"), None),
    ("bcrypt", "", Is("bcrypt"), None),
    ("argon2*", "", Is("Argon2"), None),
    ("luasodium*", "crypto_*", Sodium, None),
    ("ssl", "wrap", Tls, None),
    ("ssl", "newcontext", Tls, None),
    ("ssl.https", "", Tls, None),
    ("ssl*", "", Nothing, None),
    // What Redis gives to its scripts.
    ("redis", "sha1hex", Is("SHA-1"), None),
    ("kong.tools.sha256", "", Is("SHA-256"), None),
    ("os", "execute", Command(0), None),
    ("io", "popen", Command(0), None),
    ("package", "loadlib", Compiled, None),
    ("ffi", "load", Compiled, None),
    ("ffi.C", "", CompiledByName, None),
    ("", "loadstring", Runs, None),
    ("", "load", Runs, None),
    ("", "loadfile", Loads, None),
    ("", "dofile", Loads, None),
    ("", "require", Loads, None),
];

/// Packages that do cryptography by themselves, by the names their registries
/// have for them. A slash at the end stands for all of one owner.
pub(super) const LIBRARIES: &[&str] = &[
    // Composer
    "phpseclib/phpseclib",
    "phpseclib/mcrypt_compat",
    "paragonie/sodium_compat",
    "paragonie/halite",
    "paragonie/easyrsa",
    "paragonie/paseto",
    "defuse/php-encryption",
    "firebase/php-jwt",
    "lcobucci/jwt",
    "web-token/",
    "simplito/elliptic-php",
    "spomky-labs/jose",
    "kornrunner/keccak",
    "singpolyma/openpgp-php",
    "ircmaxell/password-compat",
    // Ruby
    "openssl",
    "bcrypt",
    "bcrypt_pbkdf",
    "rbnacl",
    "ed25519",
    "x25519",
    "jwt",
    "json-jwt",
    "jose",
    "argon2",
    "scrypt",
    "digest",
    "digest-crc",
    "digest-sha3",
    "ecdsa",
    "lockbox",
    "attr_encrypted",
    "encryptor",
    "gpgme",
    "net-ssh",
    "rbsecp256k1",
    "symmetric-encryption",
    // Perl
    "CryptX",
    "Digest-SHA",
    "Digest-MD5",
    "Digest-SHA1",
    "Digest-SHA3",
    "Digest-HMAC",
    "Crypt-CBC",
    "Crypt-Rijndael",
    "Crypt-DES",
    "Crypt-Blowfish",
    "Crypt-RC4",
    "Crypt-JWT",
    "Crypt-PBKDF2",
    "Crypt-OpenSSL-RSA",
    "Crypt-OpenSSL-AES",
    "Crypt-Eksblowfish",
    "Crypt-Bcrypt",
    "Crypt-Argon2",
    "IO-Socket-SSL",
    "Net-SSLeay",
    "Net-SSH2",
];

/// Parts of these libraries that have no algorithm of their own.
pub(super) const PLAIN: &[(Language, &str)] = &[
    (Language::Php, "phpseclib3\\common\\"),
    (Language::Php, "phpseclib3\\exception"),
    (Language::Php, "phpseclib3\\file\\"),
    (Language::Php, "phpseclib3\\math\\"),
    (Language::Php, "phpseclib3\\system\\"),
    (Language::Php, "phpseclib3\\crypt\\common\\"),
    (Language::Php, "phpseclib3\\crypt\\random"),
    (Language::Php, "lcobucci\\jwt\\signer\\key"),
    (Language::Php, "lcobucci\\jwt\\signer\\invalid"),
    (Language::Php, "lcobucci\\jwt\\signer\\cannot"),
    (Language::Php, "lcobucci\\jwt\\signer\\ecdsa\\conv"),
    (Language::Php, "jose\\component\\checker\\"),
    (Language::Php, "jose\\component\\console\\"),
    (Language::Php, "jose\\component\\core\\"),
    (Language::Php, "jose\\component\\encryption\\"),
    (Language::Php, "jose\\component\\keymanagement\\"),
    (Language::Php, "jose\\component\\signature\\"),
    (Language::Lua, "openssl.bio"),
    (Language::Lua, "openssl.asn1"),
    (Language::Lua, "openssl.random"),
    (Language::Lua, "openssl.auxlib"),
];

/// Whatever begins like this belongs to a library that is in these tables, so
/// that one without a row is one that isn't known yet.
pub(super) const ROOTS: &[(Language, &str)] = &[
    (Language::Php, "phpseclib"),
    (Language::Php, "firebase\\jwt\\"),
    (Language::Php, "lcobucci\\jwt\\signer\\"),
    (Language::Php, "defuse\\crypto\\cry"),
    (Language::Php, "jose\\"),
    (Language::Ruby, "OpenSSL"),
    (Language::Ruby, "Digest"),
    (Language::Ruby, "RbNaCl"),
    (Language::Ruby, "JOSE"),
    (Language::Perl, "Crypt::"),
    (Language::Perl, "Digest::"),
    (Language::Lua, "resty.openssl"),
    (Language::Lua, "openssl"),
    (Language::Lua, "luasodium"),
    (Language::Lua, "sodium"),
];

fn all(language: Language) -> &'static [Row] {
    match language {
        Language::Php => PHP,
        Language::Ruby => RUBY,
        Language::Perl => PERL,
        Language::Lua => LUA,
    }
}

/// Whether a name is this one, or begins or ends like it where that has a star.
fn is_like(pattern: &str, name: &str) -> bool {
    let same = |a: &str, b: &str| a.len() == b.len() && a.eq_ignore_ascii_case(b);
    if let Some(start) = pattern.strip_suffix('*') {
        name.get(..start.len())
            .is_some_and(|name| same(start, name))
    } else if let Some(end) = pattern.strip_prefix('*') {
        let from = name.len().checked_sub(end.len());
        from.and_then(|from| name.get(from..))
            .is_some_and(|name| same(end, name))
    } else {
        same(pattern, name)
    }
}

/// Libraries that have several names for the same classes, such as the older ones
/// of phpseclib.
pub(super) fn usual(language: Language, class: &str) -> Cow<'_, str> {
    if language != Language::Php {
        // The same module without the part in C.
        return Cow::Borrowed(match class {
            "Digest::SHA::PurePerl" => "Digest::SHA",
            class => class,
        });
    }
    let other = ["phpseclib\\", "phpseclib4\\"]
        .iter()
        .find_map(|start| class.strip_prefix(start));
    if let Some(rest) = other {
        return Cow::Owned(format!("phpseclib3\\{rest}"));
    }
    match class {
        "Net_SSH2" => Cow::Borrowed("phpseclib3\\Net\\SSH2"),
        "Net_SFTP" => Cow::Borrowed("phpseclib3\\Net\\SFTP"),
        _ => match class.strip_prefix("Crypt_") {
            Some(rest) => Cow::Owned(format!("phpseclib3\\Crypt\\{rest}")),
            None => Cow::Borrowed(class),
        },
    }
}

// A Ruby name can be a call even without parentheses. Keep the applicable
// rows in table order for calls without a receiver and with an unknown one.
static RUBY_BARE: LazyLock<Vec<Row>> = LazyLock::new(|| ruby_rows(""));
static RUBY_UNKNOWN: LazyLock<Vec<Row>> = LazyLock::new(|| ruby_rows("?"));

fn ruby_rows(class: &str) -> Vec<Row> {
    RUBY.iter()
        .copied()
        .filter(|(of, ..)| is_like(of, class) && begins(of, class))
        .collect()
}

/// What a function stands for, the first row that fits.
pub(super) fn find(language: Language, class: &str, name: &str) -> Option<&'static Row> {
    let class = usual(language, class);
    let rows = match (language, class.as_ref()) {
        (Language::Ruby, "") => RUBY_BARE.as_slice(),
        (Language::Ruby, "?") => RUBY_UNKNOWN.as_slice(),
        _ => all(language),
    };
    rows.iter().find(|(of, member, ..)| {
        // Only the languages that don't tell capital from small letters do so.
        let is_class = is_like(of, &class) && (language == Language::Php || begins(of, &class));
        is_class && (member.is_empty() && !of.is_empty() || is_like(member, name))
    })
}

fn begins(pattern: &str, name: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(start) => name.starts_with(start),
        None => pattern == name,
    }
}

/// Whether a class or module is in these tables.
pub(super) fn is_library(language: Language, class: &str) -> bool {
    let class = usual(language, class);
    let is_class = |of: &str| {
        !matches!(of, "" | "?")
            && is_like(of, &class)
            && (language == Language::Php || begins(of, &class))
    };
    all(language).iter().any(|(of, ..)| is_class(of)) || is_rooted(language, &class)
}

/// Whether a function of C has a name like those of the libraries for
/// cryptography.
pub(super) fn is_compiled(name: &str) -> bool {
    const BEGINS: &[&str] = &[
        "AES_", "BF_", "BN_", "CAST_", "CMAC", "DES_", "DH_", "DSA_", "EC", "ENGINE_", "EVP_",
        "HMAC", "MD4", "MD5", "PEM_", "PKCS", "RAND_", "RC", "RIPEMD", "RSA_", "SHA", "SSL_",
        "TLS_", "X509", "crypto_", "crypt", "gcry_", "gnutls_", "mbedtls_", "sodium_",
    ];
    BEGINS.iter().any(|start| name.starts_with(start))
}

/// Whether a function says by its own name that it digests.
pub(super) fn is_digest(name: &str) -> bool {
    let small = name.to_ascii_lowercase().replace('_', "");
    let whole = small.strip_prefix("hmac").unwrap_or(&small);
    let mut ends = ["hex", "bin", "base64", "sum"].iter();
    let short = ends.find_map(|end| whole.strip_suffix(end));
    matches!(
        short.unwrap_or(whole),
        "md4" | "md5" | "sha1" | "sha224" | "sha256" | "sha384" | "sha512" | "ripemd160"
    )
}

/// What every class has, and what only asks something about it.
const REFLECTS: &[&str] = &[
    "VERSION",
    "can",
    "class",
    "const_defined?",
    "constants",
    "errstr",
    "error",
    "import",
    "inspect",
    "instance_methods",
    "isa",
    "is_a?",
    "method_defined?",
    "name",
    "respond_to?",
];

pub(super) fn reflects(name: &str) -> bool {
    REFLECTS.contains(&name)
}

/// Whether something without a row could do cryptography.
pub(super) fn is_strange(language: Language, class: &str, name: &str) -> bool {
    let class = usual(language, class);
    is_rooted(language, &class)
        && !reflects(name)
        && !["Exception", "Error"]
            .iter()
            .any(|end| class.ends_with(end))
        && !is_under(PLAIN, language, &class)
}

fn is_rooted(language: Language, class: &str) -> bool {
    is_under(ROOTS, language, class)
}

fn is_under(all: &[(Language, &str)], language: Language, class: &str) -> bool {
    all.iter().any(|(of, root)| {
        *of == language
            && match language {
                Language::Php => is_like(&format!("{root}*"), class),
                // A part of the name, and not only of a word.
                _ => class.strip_prefix(root).is_some_and(|rest| {
                    rest.is_empty() || root.ends_with(':') || rest.starts_with([':', '.'])
                }),
            }
    })
}

/// What a function of libsodium does, without what all of their names begin with.
pub(super) fn sodium(name: &str) -> Option<(Ask, Option<&'static str>)> {
    let row = SODIUM.iter().find(|(pattern, ..)| is_like(pattern, name))?;
    Some((row.1, row.2))
}

/// Whether the registries know a package by this name that is a library for
/// cryptography.
pub(in crate::crypto) fn is_package(name: &str) -> bool {
    LIBRARIES.iter().any(|known| match known.strip_suffix('/') {
        Some(owner) => name.split_once('/').is_some_and(|(of, _)| of == owner),
        None => name == *known,
    })
}

/// The modules of Perl that have all their functions in one row, by what these
/// are called.
pub(super) fn is_exported(module: &str, name: &str) -> bool {
    match module {
        "Digest::MD5" | "Digest::MD4" | "Digest::SHA1" | "Digest::Perl::MD5" => {
            let last = module.rsplit("::").next().unwrap_or(module);
            let small = last.to_ascii_lowercase();
            name.strip_prefix(&*small)
                .is_some_and(|rest| matches!(rest, "" | "_hex" | "_base64"))
        }
        "Digest::HMAC_MD5" => matches!(name, "hmac_md5" | "hmac_md5_hex"),
        "Digest::HMAC_SHA1" => matches!(name, "hmac_sha1" | "hmac_sha1_hex"),
        "Crypt::RC4" => name == "RC4",
        "Crypt::ScryptKDF" => name.starts_with("scrypt_"),
        "Crypt::Argon2" => name.starts_with("argon2"),
        "Crypt::Bcrypt" => name.starts_with("bcrypt"),
        "Crypt::Eksblowfish::Bcrypt" => name.starts_with("bcrypt"),
        _ => {
            module.starts_with("Crypt::Digest::") && {
                let last = module.rsplit("::").next().unwrap_or(module);
                name.starts_with(&last.to_ascii_lowercase())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::algorithms::named;

    #[test]
    fn every_row_names_a_known_algorithm() {
        let rows = [PHP, RUBY, PERL, LUA]
            .into_iter()
            .flatten()
            .map(|row| row.2);
        for ask in rows.chain(SODIUM.iter().map(|row| row.1)) {
            let names: &[&str] = match ask {
                Is(name) | Derive(name, ..) | SignedBy(name, ..) => &[name],
                Sized(name, _) | Bytes(name, _) | Padding(_, name) => &[name],
                All(names) => names,
                _ => &[],
            };
            for name in names {
                assert!(named(name).is_some(), "{name}");
            }
        }
    }

    #[test]
    fn ruby_without_a_known_receiver_keeps_the_first_matching_row() {
        for class in ["", "?"] {
            for name in RUBY
                .iter()
                .map(|row| row.1)
                .chain(["a", "DiGeSt", "é", "sign_pss"])
            {
                let expected = RUBY.iter().find(|(of, member, ..)| {
                    is_like(of, class)
                        && begins(of, class)
                        && (member.is_empty() && !of.is_empty() || is_like(member, name))
                });
                assert_eq!(
                    find(Language::Ruby, class, name),
                    expected,
                    "{class} {name}"
                );
            }
        }
    }

    #[test]
    fn no_row_is_hidden_by_one_before_it() {
        for (language, rows) in [
            (Language::Php, PHP),
            (Language::Ruby, RUBY),
            (Language::Perl, PERL),
            (Language::Lua, LUA),
        ] {
            for row in rows {
                let (class, name) = (row.0.replace('*', "x"), row.1.replace('*', "x"));
                let name = if name.is_empty() { "anything" } else { &name };
                let found = find(language, &class, name).expect("a row finds itself");
                assert!(found == row, "{row:?} is hidden by {found:?}");
            }
        }
    }
}
