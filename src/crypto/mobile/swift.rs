//! Swift source. What a file imports it has without saying where a name is from,
//! and what C offers it can have through a header that no file names. So names of
//! CryptoKit need the import, and those of CommonCrypto and the Security
//! framework, which nothing else is called like, don't.

use super::{
    address::{self, common, method, Method, Methods},
    checks::{self, Off},
    code,
    outline::{count_words, Outline},
    settle,
    uses::{self, algorithms, Arg, At, Found, Is, Reader, Row, Rows},
    Language, BROKEN,
};
use crate::crypto::{
    address::ADDRESS,
    algorithms::{hash, hmac, named, size, Algorithm},
    name as short, Cryptography, Evidence, File, Occurrence, MORE_PLACES,
};
use crate::{shortened, SPENT};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    sync::LazyLock,
};

use Is::{For, Nothing, Own, Plain, Typed, Version};

const ALAMOFIRE: &str = "Alamofire";
const COMMON: &str = "CommonCrypto";
const CRYPTOKIT: &str = "CryptoKit";
const CRYPTOSWIFT: &str = "CryptoSwift";
const FIRST: Arg = Arg(0, "");
const FOUNDATION: &str = "Foundation";
const MOYA: &str = "Moya";
const NETWORK: &str = "Network";
const NIOSSL: &str = "NIOSSL";
const SECURITY: &str = "Security";
const VAPOR: &str = "Vapor";
const WEBKIT: &str = "WebKit";

static TABLE: &[Row] = &[
    (COMMON, "CCCrypt", Own(crypt)),
    (COMMON, "CCCryptorCreate", Own(crypt)),
    (COMMON, "CCCryptorCreateWithMode", Own(crypt_in_mode)),
    (COMMON, "CCCryptorGCM", Plain("AES-GCM")),
    (
        COMMON,
        "CCCryptorGCMOneshotDecrypt",
        For("AES-GCM", "decrypt"),
    ),
    (
        COMMON,
        "CCCryptorGCMOneshotEncrypt",
        For("AES-GCM", "encrypt"),
    ),
    (COMMON, "CCHmac", Own(mac)),
    (COMMON, "CCHmacInit", Own(mac)),
    (COMMON, "CCKeyDerivationPBKDF", Own(derive)),
    (COMMON, "CCSymmetricKeyUnwrap", For("AES-KW", "decrypt")),
    (COMMON, "CCSymmetricKeyWrap", For("AES-KW", "encrypt")),
    (COMMON, "CC_MD2", Plain("MD2")),
    (COMMON, "CC_MD2_Init", Plain("MD2")),
    (COMMON, "CC_MD4", Plain("MD4")),
    (COMMON, "CC_MD4_Init", Plain("MD4")),
    (COMMON, "CC_MD5", Plain("MD5")),
    (COMMON, "CC_MD5_Init", Plain("MD5")),
    (COMMON, "CC_SHA1", Plain("SHA-1")),
    (COMMON, "CC_SHA1_Init", Plain("SHA-1")),
    (COMMON, "CC_SHA224", Plain("SHA-224")),
    (COMMON, "CC_SHA224_Init", Plain("SHA-224")),
    (COMMON, "CC_SHA256", Plain("SHA-256")),
    (COMMON, "CC_SHA256_Init", Plain("SHA-256")),
    (COMMON, "CC_SHA384", Plain("SHA-384")),
    (COMMON, "CC_SHA384_Init", Plain("SHA-384")),
    (COMMON, "CC_SHA512", Plain("SHA-512")),
    (COMMON, "CC_SHA512_Init", Plain("SHA-512")),
    // Those that a call isn't seen to be given are told where they are.
    (COMMON, "kCCAlgorithm3DES", Own(constant)),
    (COMMON, "kCCAlgorithmAES", Own(constant)),
    (COMMON, "kCCAlgorithmAES128", Own(constant)),
    (COMMON, "kCCAlgorithmBlowfish", Own(constant)),
    (COMMON, "kCCAlgorithmCAST", Own(constant)),
    (COMMON, "kCCAlgorithmDES", Own(constant)),
    (COMMON, "kCCAlgorithmRC2", Own(constant)),
    (COMMON, "kCCAlgorithmRC4", Own(constant)),
    (COMMON, "kCCHmacAlgMD5", Own(constant)),
    (COMMON, "kCCHmacAlgSHA1", Own(constant)),
    (COMMON, "kCCHmacAlgSHA224", Own(constant)),
    (COMMON, "kCCHmacAlgSHA256", Own(constant)),
    (COMMON, "kCCHmacAlgSHA384", Own(constant)),
    (COMMON, "kCCHmacAlgSHA512", Own(constant)),
    (COMMON, "kCCPRFHmacAlgSHA1", Own(constant)),
    (COMMON, "kCCPRFHmacAlgSHA224", Own(constant)),
    (COMMON, "kCCPRFHmacAlgSHA256", Own(constant)),
    (COMMON, "kCCPRFHmacAlgSHA384", Own(constant)),
    (COMMON, "kCCPRFHmacAlgSHA512", Own(constant)),
    (CRYPTOKIT, "AES.GCM", Plain("AES-GCM")),
    (CRYPTOKIT, "AES.GCM._SIV", Plain("AES-GCM-SIV")),
    (CRYPTOKIT, "AES.KeyWrap", Plain("AES-KW")),
    (CRYPTOKIT, "AES._CBC", Plain("AES-CBC")),
    (CRYPTOKIT, "AES._CFB", Plain("AES-CFB")),
    (CRYPTOKIT, "AES._CTR", Plain("AES-CTR")),
    (CRYPTOKIT, "ChaChaPoly", Plain("ChaCha20-Poly1305")),
    (CRYPTOKIT, "Curve25519.KeyAgreement", Plain("X25519")),
    (CRYPTOKIT, "Curve25519.Signing", Plain("Ed25519")),
    (CRYPTOKIT, "HKDF", Typed("HKDF")),
    (CRYPTOKIT, "HMAC", Typed("HMAC")),
    (CRYPTOKIT, "HPKE", Plain("HPKE")),
    (CRYPTOKIT, "Insecure.MD5", Plain("MD5")),
    (CRYPTOKIT, "Insecure.SHA1", Plain("SHA-1")),
    (CRYPTOKIT, "KDF.Insecure.PBKDF2", Plain("PBKDF2")),
    (CRYPTOKIT, "KDF.Scrypt", Plain("scrypt")),
    (CRYPTOKIT, "MLDSA65", Plain("ML-DSA-65")),
    (CRYPTOKIT, "MLDSA87", Plain("ML-DSA-87")),
    (CRYPTOKIT, "MLKEM1024", Plain("ML-KEM-1024")),
    (CRYPTOKIT, "MLKEM768", Plain("ML-KEM-768")),
    (CRYPTOKIT, "P256.KeyAgreement", Plain("ECDH:P-256")),
    (CRYPTOKIT, "P256.Signing", Plain("ECDSA:P-256")),
    (CRYPTOKIT, "P384.KeyAgreement", Plain("ECDH:P-384")),
    (CRYPTOKIT, "P384.Signing", Plain("ECDSA:P-384")),
    (CRYPTOKIT, "P521.KeyAgreement", Plain("ECDH:P-521")),
    (CRYPTOKIT, "P521.Signing", Plain("ECDSA:P-521")),
    (CRYPTOKIT, "SHA256", Plain("SHA-256")),
    (CRYPTOKIT, "SHA384", Plain("SHA-384")),
    (CRYPTOKIT, "SHA3_256", Plain("SHA3-256")),
    (CRYPTOKIT, "SHA3_384", Plain("SHA3-384")),
    (CRYPTOKIT, "SHA3_512", Plain("SHA3-512")),
    (CRYPTOKIT, "SHA512", Plain("SHA-512")),
    (CRYPTOKIT, "SecureEnclave.MLDSA65", Plain("ML-DSA-65")),
    (CRYPTOKIT, "SecureEnclave.MLDSA87", Plain("ML-DSA-87")),
    (CRYPTOKIT, "SecureEnclave.MLKEM1024", Plain("ML-KEM-1024")),
    (CRYPTOKIT, "SecureEnclave.MLKEM768", Plain("ML-KEM-768")),
    (
        CRYPTOKIT,
        "SecureEnclave.P256.KeyAgreement",
        Plain("ECDH:P-256"),
    ),
    (
        CRYPTOKIT,
        "SecureEnclave.P256.Signing",
        Plain("ECDSA:P-256"),
    ),
    (CRYPTOKIT, "XWingMLKEM768X25519", Plain("X-Wing")),
    (CRYPTOKIT, "_RSA.Encryption", Plain("RSAES-OAEP")),
    (CRYPTOKIT, "_RSA.Signing", Plain("RSASSA-PSS")),
    (
        CRYPTOSWIFT,
        "AEADChaCha20Poly1305",
        Plain("ChaCha20-Poly1305"),
    ),
    (CRYPTOSWIFT, "AES", Own(in_block_mode)),
    (CRYPTOSWIFT, "Blowfish", Own(in_block_mode)),
    (CRYPTOSWIFT, "CMAC", Plain("CMAC")),
    (CRYPTOSWIFT, "ChaCha20", Plain("ChaCha20")),
    (CRYPTOSWIFT, "Digest", Own(digest)),
    (CRYPTOSWIFT, "HKDF", Own(with_variant)),
    (CRYPTOSWIFT, "HMAC", Own(with_variant)),
    (CRYPTOSWIFT, "MD5", Plain("MD5")),
    (CRYPTOSWIFT, "PKCS5.PBKDF1", Plain("PBKDF1")),
    (CRYPTOSWIFT, "PKCS5.PBKDF2", Own(with_variant)),
    (CRYPTOSWIFT, "Poly1305", Plain("Poly1305")),
    (CRYPTOSWIFT, "RSA", Plain("RSA")),
    (CRYPTOSWIFT, "SHA1", Plain("SHA-1")),
    (CRYPTOSWIFT, "SHA2", Own(with_variant)),
    (CRYPTOSWIFT, "SHA3", Own(with_variant)),
    (CRYPTOSWIFT, "Scrypt", Plain("scrypt")),
    (NETWORK, "NWParameters.tls", Plain("TLS")),
    (NETWORK, "NWProtocolTLS", Plain("TLS")),
    (NIOSSL, "NIOSSLClientHandler", Plain("TLS")),
    (NIOSSL, "NIOSSLContext", Plain("TLS")),
    (NIOSSL, "NIOSSLServerHandler", Plain("TLS")),
    (NIOSSL, "TLSConfiguration", Plain("TLS")),
    (SECURITY, "SecKeyCopyKeyExchangeResult", Own(key_use)),
    (SECURITY, "SecKeyCreateDecryptedData", Own(key_use)),
    (SECURITY, "SecKeyCreateEncryptedData", Own(key_use)),
    (SECURITY, "SecKeyCreateSignature", Own(key_use)),
    (SECURITY, "SecKeyVerifySignature", Own(key_use)),
    (SECURITY, "kSecAttrKeyTypeEC", Own(key_type)),
    (SECURITY, "kSecAttrKeyTypeECDSA", Own(key_type)),
    (SECURITY, "kSecAttrKeyTypeECSECPrimeRandom", Own(key_type)),
    (SECURITY, "kSecAttrKeyTypeRSA", Own(key_type)),
    (
        SECURITY,
        "kSecAttrTokenIDSecureEnclave",
        For("EC:P-256", "keygen"),
    ),
    (
        SECURITY,
        "sec_protocol_options_append_tls_ciphersuite",
        Plain("TLS"),
    ),
    (
        SECURITY,
        "sec_protocol_options_set_max_tls_protocol_version",
        Own(tls_version),
    ),
    (
        SECURITY,
        "sec_protocol_options_set_min_tls_protocol_version",
        Own(tls_version),
    ),
    (VAPOR, "BCrypt", Plain("bcrypt")),
    (VAPOR, "BCryptDigest", Plain("bcrypt")),
    (VAPOR, "Bcrypt", Plain("bcrypt")),
    ("Bcrypt", "Bcrypt", Plain("bcrypt")),
    (FOUNDATION, "Data", Own(contents)),
    (FOUNDATION, "NSData", Own(contents)),
    (FOUNDATION, "NSString", Own(contents)),
    (FOUNDATION, "String", Own(contents)),
    (FOUNDATION, "URLSession", Nothing),
    (FOUNDATION, "XMLParser", Own(contents)),
    (MOYA, "MoyaProvider", Own(elsewhere)),
    (NETWORK, "NWConnection", Own(secured)),
    (NETWORK, "NWListener", Own(secured)),
    ("SwiftUI", "AsyncImage", Own(shown)),
    ("SwiftOTP", "HOTP", Plain("HMAC-SHA-1")),
    // Versions, by the names that Apple has for them.
    (SECURITY, "tls_protocol_version_t.TLSv10", Version("1.0")),
    (SECURITY, "tls_protocol_version_t.TLSv11", Version("1.1")),
    (SECURITY, "tls_protocol_version_t.TLSv12", Version("1.2")),
    (SECURITY, "tls_protocol_version_t.TLSv13", Version("1.3")),
];

const FOR: Arg = Arg(u32::MAX, "for");
const FROM: Arg = Arg(u32::MAX, "from");
const TO: Arg = Arg(u32::MAX, "to");
const WITH: Arg = Arg(u32::MAX, "with");

/// What is called on something whose type isn't followed.
static ASKING: &[Method] = &[
    common(ALAMOFIRE, "Session.download", FIRST),
    common(ALAMOFIRE, "Session.request", FIRST),
    common(ALAMOFIRE, "Session.streamRequest", FIRST),
    common(ALAMOFIRE, "Session.upload", TO),
    common(ALAMOFIRE, "Session.webSocketRequest", TO),
    common(FOUNDATION, "URLSession.bytes", FOR),
    common(FOUNDATION, "URLSession.bytes", FROM),
    common(FOUNDATION, "URLSession.data", FOR),
    common(FOUNDATION, "URLSession.data", FROM),
    common(FOUNDATION, "URLSession.download", FOR),
    common(FOUNDATION, "URLSession.download", FROM),
    common(FOUNDATION, "URLSession.upload", FOR),
    method(FOUNDATION, "URLSession.dataTask", WITH),
    method(FOUNDATION, "URLSession.dataTaskPublisher", FOR),
    method(FOUNDATION, "URLSession.downloadTask", WITH),
    method(FOUNDATION, "URLSession.uploadTask", WITH),
    method(FOUNDATION, "URLSession.webSocketTask", WITH),
    common(WEBKIT, "WKWebView.load", FIRST),
];

static ASKS: LazyLock<Methods> = LazyLock::new(|| address::methods(ASKING));

static ROWS: LazyLock<Rows> = LazyLock::new(|| uses::rows(TABLE));

/// Modules with the same names as another one.
const SAME: &[(&str, &str)] = &[
    ("Crypto", CRYPTOKIT),
    ("CryptoExtras", CRYPTOKIT),
    ("_CryptoExtras", CRYPTOKIT),
];

/// What C has, which needs no import.
const FROM_C: &[&str] = &[COMMON, SECURITY];

/// Comes with nearly every other module of Apple, so files leave it out.
const ALWAYS: &str = FOUNDATION;

/// What CryptoSwift adds to texts and bytes: `data.sha256()`.
const METHODS: &[(&str, &str)] = &[
    ("md5", "MD5"),
    ("sha1", "SHA-1"),
    ("sha224", "SHA-224"),
    ("sha256", "SHA-256"),
    ("sha384", "SHA-384"),
    ("sha512", "SHA-512"),
];

/// Part of the names of modules that have to do with cryptography, in lower case.
const HINTS: &[&str] = &[
    "25519",
    "argon2",
    "bcrypt",
    "blake",
    "cipher",
    "crypt",
    "elliptic",
    "jose",
    "jwt",
    "krypto",
    "nacl",
    "openssl",
    "boringssl",
    "pgp",
    "rsa",
    "secp",
    "sodium",
    "themis",
    "tink",
];
/// Modules that a table here is for, or that only name errors and random numbers.
const KNOWN: &[&str] = &[COMMON, "CryptoTokenKit"];
const MAX_NAMED: usize = 8;

const CONNECTS: &str = "opens connections through the system, which chooses how they are secured";
const KEY_USE: &str = "uses a key with an algorithm that is chosen when it runs";

/// Constants of CommonCrypto that stand in what a call is given.
fn constants<'a>(
    reader: &Reader<'_, 'a>,
    range: Option<(u32, u32)>,
) -> Option<(Vec<&'a str>, bool)> {
    let outline = reader.outline;
    let Some(range) = range else {
        return Some((Vec::new(), true));
    };
    let values = outline.values(range);
    let (mut names, mut is_open) = (Vec::new(), values.open);
    for (from, to) in values.places {
        let before = names.len();
        for at in from..to {
            outline.budget.spend(4)?;
            let word = outline.word(at);
            if word.starts_with("kCC") && names.len() < 64 {
                names.push(word);
                reader.take(COMMON, at);
            } else if outline.is_free(at) && outline.is_own(at) {
                // `CCAlgorithm(algorithm)`
                let inner = outline.values((at, at + 1));
                is_open |= inner.open;
                for at in inner.places.into_iter().flat_map(|(from, to)| from..to) {
                    outline.budget.spend(4)?;
                    let word = outline.word(at);
                    if word.starts_with("kCC") && names.len() < 64 {
                        names.push(word);
                        reader.take(COMMON, at);
                    }
                }
            }
        }
        // `CCOptions(0)`, for no options.
        let is_number = (from..to).any(|at| outline.number(at).is_some());
        is_open |= names.len() == before && !is_number;
    }
    Some((names, is_open))
}

fn cipher(name: &str) -> Option<Algorithm> {
    named(match name.strip_prefix("kCCAlgorithm")? {
        "AES" | "AES128" => "AES",
        "3DES" => "3DES",
        "Blowfish" => "Blowfish",
        "CAST" => "CAST5",
        "DES" => "DES",
        "RC2" => "RC2",
        "RC4" => "RC4",
        _ => return None,
    })
}

fn operation(names: &[&str]) -> Option<&'static str> {
    match names {
        ["kCCEncrypt"] => Some("encrypt"),
        ["kCCDecrypt"] => Some("decrypt"),
        _ => None,
    }
}

/// `kCCKeySizeAES256`
fn bits(names: &[&str]) -> Option<&'static str> {
    let mut sizes = names.iter().filter_map(|name| {
        let bits = name.strip_prefix("kCCKeySizeAES")?;
        size(bits.parse().ok()?)
    });
    sizes.next()
}

/// `CCCrypt(operation, algorithm, options, key, length, …)`
fn crypt(reader: &Reader, at: &At) -> Option<Found> {
    let open = at.last().given;
    let given = |index| constants(reader, reader.given(open, Arg(index, "")));
    let (operations, _) = given(0)?;
    let (ciphers, mut is_open) = given(1)?;
    let (options, is_free) = given(2)?;
    let (sizes, _) = given(4)?;
    let mode = match options.contains(&"kCCOptionECBMode") {
        true => Some("ecb"),
        // The other mode is what it does by itself.
        false => (!is_free).then_some("cbc"),
    };
    let mut found = Found::default();
    for name in ciphers {
        let Some(cipher) = cipher(name) else { continue };
        is_open |= is_free && cipher.primitive == Some("block-cipher");
        let cipher = match mode {
            Some(mode) if cipher.primitive == Some("block-cipher") => cipher.in_mode(mode),
            _ => cipher,
        };
        let is_aes = cipher.family == Some("AES");
        let bits = bits(&sizes).filter(|_| is_aes);
        found.algorithms.insert(cipher.with(bits));
    }
    found.functions.extend(operation(&operations));
    found.is_open = is_open;
    Some(found)
}

/// `CCCryptorCreateWithMode(operation, mode, algorithm, …)`
fn crypt_in_mode(reader: &Reader, at: &At) -> Option<Found> {
    let open = at.last().given;
    let given = |index| constants(reader, reader.given(open, Arg(index, "")));
    let (operations, _) = given(0)?;
    let (modes, is_free) = given(1)?;
    let (ciphers, is_open) = given(2)?;
    let mut found = Found::default();
    for cipher in ciphers.into_iter().filter_map(cipher) {
        let known = modes.iter().filter_map(|name| {
            Some(match name.strip_prefix("kCCMode")? {
                "ECB" => "ecb",
                "CBC" => "cbc",
                "CFB" | "CFB8" => "cfb",
                "CTR" => "ctr",
                "OFB" => "ofb",
                "GCM" => "gcm",
                "CCM" => "ccm",
                "XTS" => "xts",
                _ => return None,
            })
        });
        found
            .algorithms
            .extend(known.map(|mode| cipher.in_mode(mode)));
        if found.algorithms.is_empty() {
            found.algorithms.insert(cipher);
        }
    }
    found.functions.extend(operation(&operations));
    found.is_open = is_open || is_free;
    Some(found)
}

/// `kCCHmacAlgSHA256`, `kCCPRFHmacAlgSHA256`
fn mac_with(name: &str) -> Option<Algorithm> {
    let name = name.strip_prefix("kCC")?;
    hmac(name.trim_start_matches("PRF").strip_prefix("HmacAlg")?)
}

/// `CCHmac(algorithm, …)`, also with what to fill before it.
fn mac(reader: &Reader, at: &At) -> Option<Found> {
    let index = if at.row.1 == "CCHmac" { 0 } else { 1 };
    let given = reader.given(at.last().given, Arg(index, ""));
    let (names, is_open) = constants(reader, given)?;
    let mut found = Found::default();
    found
        .algorithms
        .extend(names.into_iter().filter_map(mac_with));
    if found.algorithms.is_empty() {
        found.algorithms.extend(named("HMAC"));
    }
    found.is_open = is_open;
    Some(found)
}

/// `CCKeyDerivationPBKDF(algorithm, password, length, salt, length, hash, …)`
fn derive(reader: &Reader, at: &At) -> Option<Found> {
    let given = reader.given(at.last().given, Arg(5, ""));
    let (names, is_open) = constants(reader, given)?;
    let mut found = Found::default();
    found.algorithms.extend(named("PBKDF2"));
    found
        .algorithms
        .extend(names.into_iter().filter_map(mac_with));
    found.is_open = is_open;
    Some(found)
}

fn constant(_: &Reader, at: &At) -> Option<Found> {
    let mut found = Found::default();
    let known = cipher(at.row.1).or_else(|| mac_with(at.row.1));
    found.algorithms.extend(known);
    Some(found)
}

/// `rsaSignatureMessagePKCS1v15SHA256`, as Swift calls the constants that begin
/// with `kSecKeyAlgorithm` in C.
fn key_algorithm(name: &str) -> Vec<Algorithm> {
    const KINDS: &[(&str, &str)] = &[
        ("rsaSignatureMessagePKCS1v15", "RSASSA-PKCS1"),
        ("rsaSignatureDigestPKCS1v15", "RSASSA-PKCS1"),
        ("rsaSignatureMessagePSS", "RSASSA-PSS"),
        ("rsaSignatureDigestPSS", "RSASSA-PSS"),
        ("rsaSignatureRaw", "RSA"),
        ("rsaEncryptionOAEP", "RSAES-OAEP"),
        ("rsaEncryptionPKCS1", "RSAES-PKCS1"),
        ("rsaEncryptionRaw", "RSA"),
        ("ecdsaSignature", "ECDSA"),
        ("eciesEncryption", "ECDH"),
        ("ecdhKeyExchange", "ECDH"),
    ];
    // Apple's own spelling of these differs only in the first letters.
    let Some((_, kind)) = KINDS.iter().find(|(start, _)| name.starts_with(start)) else {
        return Vec::new();
    };
    const HASHES: &[&str] = &["SHA1", "SHA224", "SHA256", "SHA384", "SHA512"];
    let digest = HASHES.iter().find(|digest| name.contains(**digest));
    let digest = digest.and_then(|digest| hash(digest));
    let sealed = name.contains("AESGCM").then(|| named("AES-GCM")).flatten();
    named(kind)
        .into_iter()
        .chain(digest)
        .chain(sealed)
        .collect()
}

/// `SecKeyCreateSignature(key, algorithm, …)`
fn key_use(reader: &Reader, at: &At) -> Option<Found> {
    let mut found = Found::default();
    found.functions.insert(match at.row.1 {
        "SecKeyCreateSignature" => "sign",
        "SecKeyVerifySignature" => "verify",
        "SecKeyCreateEncryptedData" => "encrypt",
        "SecKeyCreateDecryptedData" => "decrypt",
        _ => "keyderive",
    });
    let mut is_open = true;
    if let Some(range) = reader.given(at.last().given, Arg(1, "")) {
        let values = reader.outline.values(range);
        is_open = values.open || values.places.is_empty();
        for (from, to) in values.places {
            let known = match reader.outline.is_name(from, to) {
                true => key_algorithm(reader.outline.word(to - 1)),
                false => Vec::new(),
            };
            is_open |= known.is_empty();
            found.algorithms.extend(known);
            reader.take(SECURITY, to - 1);
        }
    }
    found.reason = is_open.then_some(KEY_USE);
    Some(found)
}

/// A key's kind, with the size that is beside it.
fn key_type(reader: &Reader, at: &At) -> Option<Found> {
    let outline = reader.outline;
    let mut found = Found::default();
    let is_rsa = at.row.1 == "kSecAttrKeyTypeRSA";
    // `[kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits: 2048]`
    let near = at.start.saturating_sub(48)..at.start + 48;
    outline.budget.spend(near.len() * 2)?;
    let mut sizes = near.filter(|at| outline.word(*at) == "kSecAttrKeySizeInBits");
    let bits = sizes.next().and_then(|at| {
        let value = (at + 1..at + 6).find(|at| matches!(outline.word(*at), ":" | "="))? + 1;
        let end = outline.value_end(value)?;
        // `2048 as Int`
        let end = (value..end).find(|at| outline.is(*at, "as")).unwrap_or(end);
        outline.number_of((value, end))
    });
    let bits = bits.and_then(|bits| size(bits.try_into().ok()?));
    let spec = match (is_rsa, bits) {
        (true, _) => "RSA",
        (_, Some("256")) => "EC:P-256",
        (_, Some("384")) => "EC:P-384",
        (_, Some("521")) => "EC:P-521",
        _ => "EC",
    };
    let known = algorithms(spec).map(|it| it.with(bits.filter(|_| is_rsa)));
    found.algorithms.extend(known);
    Some(found)
}

fn tls_version(reader: &Reader, at: &At) -> Option<Found> {
    let mut found = Found::default();
    found.algorithms.extend(algorithms("TLS"));
    if let Some(range) = reader.given(at.last().given, Arg(1, "")) {
        let values = reader.outline.values(range);
        let versions = values.places.iter().filter_map(|(_, to)| {
            Some(match reader.outline.word(to - 1) {
                "TLSv10" => "1.0",
                "TLSv11" => "1.1",
                "TLSv12" => "1.2",
                "TLSv13" => "1.3",
                _ => return None,
            })
        });
        found.version = versions.min();
    }
    Some(found)
}

/// `AES(key: key, blockMode: GCM(iv: iv))` of CryptoSwift.
fn in_block_mode(reader: &Reader, at: &At) -> Option<Found> {
    let mut found = Found::default();
    let cipher = named(at.row.1)?;
    let Some(range) = reader.given(at.last().given, Arg(u32::MAX, "blockMode")) else {
        // With texts for the key and the start, it takes this one.
        found.algorithms.insert(cipher.in_mode("cbc"));
        return Some(found);
    };
    let values = reader.outline.values(range);
    found.is_open = values.open;
    for (from, _) in values.places {
        let (links, _) = reader.outline.chain(from)?;
        let mode = match links.last().map(|link| link.name) {
            Some("CBC") => "cbc",
            Some("CFB") => "cfb",
            Some("CTR") => "ctr",
            Some("ECB") => "ecb",
            Some("GCM") => "gcm",
            Some("OFB") => "ofb",
            Some("CCM") => "ccm",
            _ => {
                found.is_open = true;
                continue;
            }
        };
        found.algorithms.insert(cipher.in_mode(mode));
    }
    if found.algorithms.is_empty() {
        found.algorithms.insert(cipher);
    }
    Some(found)
}

/// `Data(contentsOf: url)`, which is mostly given files.
fn contents(reader: &Reader, at: &At) -> Option<Found> {
    let which = Arg(u32::MAX, "contentsOf");
    let Some(range) = reader.given(at.last().given, which) else {
        return Some(Found::default());
    };
    Some(address::address(reader.outline, range)?.known())
}

/// `AsyncImage(url: url)`
fn shown(reader: &Reader, at: &At) -> Option<Found> {
    let Some(range) = reader.given(at.last().given, Arg(u32::MAX, "url")) else {
        return Some(Found::default());
    };
    Some(address::address(reader.outline, range)?.found())
}

/// Its addresses are in the type that it is made for.
fn elsewhere(_: &Reader, _: &At) -> Option<Found> {
    Some(Found {
        reason: Some(ADDRESS),
        ..Found::default()
    })
}

/// `NWConnection(host: host, port: 443, using: .tls)`
fn secured(reader: &Reader, at: &At) -> Option<Found> {
    let mut found = Found::default();
    let Some(range) = reader.given(at.last().given, Arg(u32::MAX, "using")) else {
        return Some(found);
    };
    for (from, to) in reader.outline.values(range).places {
        // `.tls`, and `NWParameters.tls` has a row of its own.
        if reader.outline.is(from, ".") && to == from + 2 && reader.outline.is(from + 1, "tls") {
            found.algorithms.extend(algorithms("TLS"));
        }
    }
    Some(found)
}

/// `Digest.sha256(bytes)`
fn digest(reader: &Reader, at: &At) -> Option<Found> {
    let mut found = Found::default();
    let Some(link) = at.links.get(at.length) else {
        return Some(found);
    };
    match link.name {
        "sha2" | "sha3" => {
            let range = reader.given(link.given, Arg(1, "variant"));
            return variant(reader, range, Some);
        }
        name => found.algorithms.extend(hash(name)),
    }
    Some(found)
}

/// `HMAC(key: key, variant: .sha2(.sha256))`
fn with_variant(reader: &Reader, at: &At) -> Option<Found> {
    let range = reader.given(at.last().given, Arg(u32::MAX, "variant"));
    let own = match at.row.1 {
        "HKDF" => named("HKDF"),
        "PKCS5.PBKDF2" => named("PBKDF2"),
        _ => None,
    };
    let is_hash = at.row.1.starts_with("SHA");
    // What it takes when nothing is said.
    if range.is_none() && at.last().given.is_some() && !is_hash {
        let mut found = Found::default();
        found.algorithms.extend(own);
        found.algorithms.extend(match at.row.1 {
            "HMAC" => named("HMAC-MD5"),
            _ => named("HMAC-SHA-256"),
        });
        return Some(found);
    }
    let mut found = variant(reader, range, |hash| match is_hash {
        true => Some(hash),
        false => hmac(hash.name).or(named("HMAC")),
    })?;
    if found.algorithms.is_empty() && at.row.1 == "HMAC" {
        found.algorithms.extend(named("HMAC"));
    }
    found.algorithms.extend(own);
    Some(found)
}

/// The hash in `.sha2(.sha256)`, `.sha256` and `SHA2.Variant.sha256`.
fn variant(
    reader: &Reader,
    range: Option<(u32, u32)>,
    with: impl Fn(Algorithm) -> Option<Algorithm>,
) -> Option<Found> {
    let mut found = Found::default();
    let Some(range) = range else {
        found.is_open = true;
        return Some(found);
    };
    let values = reader.outline.values(range);
    found.is_open = values.open;
    for (from, to) in values.places {
        reader.outline.budget.spend((to - from) as usize * 4)?;
        let mut words = (from..to).rev().map(|at| reader.outline.word(at));
        let known = words.find_map(|word| match word {
            // The older form of these, with other padding.
            "keccak256" => named("Keccak-256"),
            word => hash(word),
        });
        found.is_open |= known.is_none();
        found.algorithms.extend(known.and_then(&with));
    }
    Some(found)
}

#[derive(Default)]
struct Unit {
    path: String,
    imports: BTreeSet<String>,
    /// Those that all files of the same module have through this one.
    exports: BTreeSet<String>,
    /// Names of libraries that something here has for the whole module, and
    /// whether that surely takes their place.
    declared: BTreeMap<&'static str, bool>,
    /// Methods here that are called like those of CryptoSwift.
    methods: BTreeSet<&'static str>,
    /// Each word of the file.
    words: Vec<u32>,
    uses: Vec<Pending>,
    /// What turns the check of certificates off.
    checks: Vec<(Off, Occurrence)>,
    /// It has something that is called like what asks the system about a server.
    others: checks::Others,
}

struct Pending {
    package: &'static str,
    name: &'static str,
    found: Found,
    place: Occurrence,
    /// Which token of the file it is.
    index: u32,
    /// Only told if another file has this word.
    other_name: Option<u32>,
}

/// What waits until all files are known.
#[derive(Default)]
pub(in crate::crypto) struct Later {
    /// `Shop` for `ios/Shop.xcodeproj`, by the folder that it is in.
    projects: BTreeMap<String, BTreeSet<String>>,
    units: Vec<Unit>,
}

/// The project file of Xcode, whose folder has its name.
pub(in crate::crypto) fn project(into: &mut Cryptography, path: &str) {
    let Some((folder, _)) = path.rsplit_once('/') else {
        return;
    };
    let (around, name) = folder.rsplit_once('/').unwrap_or(("", folder));
    let Some(name) = name.strip_suffix(".xcodeproj") else {
        return;
    };
    if into.keep(around.len() + name.len()) {
        let projects = &mut into.swift.projects;
        let all = projects.entry(around.to_owned()).or_default();
        all.insert(name.to_owned());
    }
}

pub(in crate::crypto) fn read(into: &mut Cryptography, file: &File) -> Result<(), &'static str> {
    let text = std::str::from_utf8(file.bytes).map_err(|_| BROKEN)?;
    file.budget.spend(text.len()).ok_or(SPENT)?;
    let code = code::read(text, Language::Swift, file.budget)?;
    let outline = Outline::new(text, &code, Language::Swift, file.budget).ok_or(SPENT)?;
    let mut unit = Unit {
        path: file.path.to_owned(),
        ..Unit::default()
    };
    imports(&outline, &mut unit).ok_or(SPENT)?;
    let prefixes: HashSet<&str> = unit.imports.iter().map(String::as_str).collect();
    let reader = Reader::new(&outline, &ROWS, prefixes);
    let mut size =
        file.path.len() + 256 + unit.imports.iter().map(|it| it.len() + 64).sum::<usize>();
    for off in checks::swift(&outline).ok_or(SPENT)? {
        let place = Occurrence {
            evidence: Evidence::Source,
            location: file.path.to_owned(),
            line: Some(outline.line(off.at)),
            symbol: off.symbol.to_owned(),
            caller: outline.caller(off.at).map(|caller| short(&caller)),
            source: None,
        };
        size += place.size() + size_of::<(Off, Occurrence)>();
        unit.checks.push((off, place));
    }
    unit.others = checks::Others {
        is_replaced: checks::is_replaced(&outline).ok_or(SPENT)?,
        names_method: checks::names_method(&outline).ok_or(SPENT)?,
    };
    let mut connects = false;
    let has_session = (0..outline.count()).any(|at| outline.is(at, "URLSession"));
    // What a session connects to is told by its calls, if there are any here.
    let mut follows = false;
    let renamed = outline.renamed().into_iter().map(|index| (index, true));
    let all = (0..outline.count()).map(|index| (index, false));
    for (index, is_renamed) in all.chain(renamed) {
        let mut add = |row: (&'static str, &'static str), found: Found, other_name| {
            let place = Occurrence {
                evidence: Evidence::Source,
                location: file.path.to_owned(),
                line: Some(outline.line(index)),
                symbol: format!("{}.{}", row.0, row.1),
                caller: outline.caller(index).map(|caller| short(&caller)),
                source: None,
            };
            size += place.size() + found.size() + 2 * size_of::<Pending>();
            unit.uses.push(Pending {
                package: row.0,
                name: row.1.split('.').next().unwrap_or(row.1),
                found,
                place,
                index,
                other_name,
            });
            into.has_room(size)
        };
        let mut fits = true;
        if outline.is_member(index) {
            let word = outline.word(index);
            let known = key_algorithm(word);
            if !known.is_empty() && !reader.has_taken(SECURITY, index) {
                let mut found = Found::default();
                found.algorithms.extend(known);
                fits = add((SECURITY, "SecKeyAlgorithm"), found, None);
            }
            let method = METHODS.iter().find(|(name, _)| *name == word);
            // They take nothing. One that does is another one.
            let is_call = outline.is(index + 1, "(") && outline.is(index + 2, ")");
            if let Some((name, spec)) = method.filter(|_| is_call) {
                let mut found = Found::default();
                found.algorithms.extend(algorithms(spec));
                fits &= add((CRYPTOSWIFT, name), found, None);
            }
        }
        if outline.is_member(index) {
            for method in ASKS.get(outline.word(index)).into_iter().flatten() {
                let is_session = method.package == FOUNDATION;
                if is_session && method.is_common && !has_session {
                    continue;
                }
                let address = address::connects(&reader, index, method).ok_or(SPENT)?;
                let Some(address) = address else {
                    continue;
                };
                follows |= is_session;
                let found = address.found();
                if !found.is_nothing() {
                    fits &= add((method.package, method.name), found, None);
                }
            }
        }
        let all = match is_renamed {
            true => reader.renamed_at(index),
            false => reader.at(index),
        };
        let (_, all) = all.ok_or(SPENT)?;
        for at in all {
            if matches!(at.row.2, Nothing) {
                connects = true;
                continue;
            }
            if reader.is_taken(&at) {
                continue;
            }
            let found = reader.found(&at).ok_or(SPENT)?;
            if !found.is_nothing() {
                fits &= add((at.row.0, at.row.1), found, at.other_name);
            }
        }
        if !fits {
            return Err(MORE_PLACES);
        }
    }
    // A name for a constant can stand before the call that it is given to.
    unit.uses
        .retain(|one| !reader.has_taken(one.package, one.index));
    if connects && !follows {
        into.missed(file.path, CONNECTS);
    }
    let shared = outline.shared().into_iter();
    unit.declared = shared
        .filter_map(|(name, is_certain)| Some((*ROWS.get_key_value(name)?.0, is_certain)))
        .collect();
    let methods: HashSet<&str> = outline.methods_for_nothing().collect();
    let known = METHODS.iter().map(|(name, _)| *name);
    unit.methods = known.filter(|name| methods.contains(name)).collect();
    unit.words = outline.words().ok_or(SPENT)?;
    size += 8 * unit.words.len();
    if !into.keep(size) {
        return Err(MORE_PLACES);
    }
    into.swift.units.push(unit);
    Ok(())
}

/// More than this is too much work.
const MAX_IMPORTS: usize = 10_000;

/// `import CryptoKit`, `@_exported import Crypto`, `import struct CryptoKit.AES`
fn imports(outline: &Outline, unit: &mut Unit) -> Option<()> {
    for index in 0..outline.count() {
        outline.budget.spend(1)?;
        if !outline.is(index, "import") || !outline.is_free(index) {
            continue;
        }
        let mut name = index + 1;
        const KINDS: &[&str] = &[
            "class",
            "enum",
            "func",
            "let",
            "protocol",
            "struct",
            "typealias",
            "var",
        ];
        if KINDS.contains(&outline.word(name)) {
            name += 1;
        }
        let name = outline.word(name);
        let is_name = name.starts_with(|c: char| c.is_alphabetic() || c == '_');
        if !is_name || name.len() > 256 {
            continue;
        }
        if unit.imports.len() > MAX_IMPORTS {
            return None;
        }
        unit.imports.insert(name.to_owned());
        let before = index.saturating_sub(2)..index;
        if before
            .into_iter()
            .any(|at| matches!(outline.word(at), "_exported" | "public"))
        {
            unit.exports.insert(name.to_owned());
        }
    }
    Some(())
}

/// What the file belongs to: `Shop` for `Sources/Shop/Auth.swift`.
fn module(path: &str, projects: &BTreeMap<String, BTreeSet<String>>) -> Option<String> {
    let parts: Vec<&str> = path.split('/').collect();
    let folders = &parts[..parts.len() - 1];
    for (index, part) in folders.iter().enumerate().rev() {
        if matches!(*part, "Sources" | "Tests" | "Pods") {
            return folders.get(index + 1).map(|name| identifier(name));
        }
    }
    // `Shop/Auth.swift` beside `Shop.xcodeproj`
    (1..folders.len()).rev().find_map(|depth| {
        let around = folders[..depth].join("/");
        let is_it = projects.get(&around)?.contains(folders[depth]);
        is_it.then(|| identifier(folders[depth]))
    })
}

fn identifier(name: &str) -> String {
    name.replace(|c: char| !c.is_alphanumeric(), "_")
}

/// The module of the tables that has the names of this one.
fn row_package(name: &str) -> &str {
    let same = SAME.iter().find(|(other, _)| *other == name);
    same.map_or(name, |(_, own)| own)
}

pub(in crate::crypto) fn finish(into: &mut Cryptography) {
    let mut later = std::mem::take(&mut into.swift);
    // What a file has can come in any order.
    later.units.sort_by(|a, b| a.path.cmp(&b.path));
    let modules: Vec<Option<String>> = later
        .units
        .iter()
        .map(|unit| module(&unit.path, &later.projects))
        .collect();
    let mut exports: HashMap<&Option<String>, BTreeSet<&str>> = HashMap::new();
    let mut declared: HashMap<&Option<String>, BTreeMap<&str, bool>> = HashMap::new();
    let mut methods: HashMap<&Option<String>, BTreeSet<&str>> = HashMap::new();
    for (unit, module) in later.units.iter().zip(&modules) {
        let names = unit.exports.iter().map(|name| row_package(name));
        exports.entry(module).or_default().extend(names);
        let all = declared.entry(module).or_default();
        for (name, is_certain) in &unit.declared {
            // Without a module it isn't known who has it.
            *all.entry(name).or_default() |= is_certain & module.is_some();
        }
        methods.entry(module).or_default().extend(&unit.methods);
    }
    let words = count_words(later.units.iter().map(|unit| &unit.words));
    let others = checks::Others {
        is_replaced: later.units.iter().any(|unit| unit.others.is_replaced),
        names_method: later.units.iter().any(|unit| unit.others.names_method),
    };
    let own: HashSet<&str> = modules.iter().flatten().map(String::as_str).collect();
    let mut unknown: BTreeMap<&str, &str> = BTreeMap::new();
    for (unit, module) in later.units.iter().zip(&modules) {
        let imports: HashSet<&str> = unit.imports.iter().map(|it| row_package(it)).collect();
        for name in &unit.imports {
            if is_unknown(name) && !own.contains(&**name) {
                unknown.entry(name).or_insert(&unit.path);
            }
        }
        let within = |mut place: Occurrence| {
            if let Some(module) = module {
                place.caller = Some(match place.caller {
                    Some(caller) => format!("{module}.{caller}"),
                    None => module.clone(),
                });
            }
            place
        };
        for (off, place) in &unit.checks {
            off.tell(into, others, within(place.clone()));
        }
        for one in &unit.uses {
            let is_seen = FROM_C.contains(&one.package)
                || one.package == ALWAYS
                || imports.contains(one.package)
                || exports[module].contains(one.package);
            let is_method = METHODS.iter().any(|(name, _)| *name == one.name);
            let own = match is_method {
                true => methods[module].contains(one.name).then_some(false),
                false => declared[module].get(one.name).copied(),
            };
            match own {
                _ if !is_seen => {}
                _ if one.other_name.is_some_and(|name| words[&name] < 2) => {}
                None => settle(into, &one.found, within(one.place.clone())),
                Some(true) => {}
                Some(false) => into.missed(&one.place.location, uses::SHARED),
            }
        }
    }
    let first = unknown.values().min().copied();
    if let Some(first) = first {
        let mut names: Vec<_> = unknown.keys().map(|name| shortened(name, 64)).collect();
        let more = names.len() > MAX_NAMED;
        names.truncate(MAX_NAMED);
        let (names, more) = (names.join(", "), if more { " and others" } else { "" });
        let reason = format!("uses Swift modules whose cryptography is not known: {names}{more}");
        into.missed(first, reason);
    }
}

static PACKAGES: LazyLock<HashSet<&'static str>> =
    LazyLock::new(|| TABLE.iter().map(|row| row.0).collect());

fn is_unknown(module: &str) -> bool {
    let name = module.to_lowercase();
    !PACKAGES.contains(row_package(module))
        && !KNOWN.contains(&module)
        && HINTS.iter().any(|hint| name.contains(hint))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_name_in_the_table_is_a_known_one() {
        for (package, name, is) in TABLE {
            if let Plain(spec) | For(spec, _) = is {
                assert_eq!(algorithms(spec).count(), 1, "{package}.{name}: {spec}");
            }
        }
    }
}
