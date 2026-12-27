//! What well-known libraries do, by the names of their methods and constants. A
//! program that calls `DigestUtils.sha256Hex` uses SHA-256 itself, also where the
//! library isn't there to be read.

use crate::crypto::algorithms::{hash, hmac, named, token, Algorithm};

const CODEC: &str = "org/apache/commons/codec/digest/";
const HUTOOL: &str = "cn/hutool/crypto/";

/// Classes that are all told here, or have no cryptography to tell. An import of
/// another one of their library is reported as not told.
const TOLD: &[&str] = &[
    "com/auth0/jwt/",
    "com/google/common/hash/",
    "org/apache/commons/codec/digest/DigestUtils",
    "org/apache/commons/codec/digest/HmacAlgorithms",
    "org/apache/commons/codec/digest/HmacUtils",
    "org/apache/commons/codec/digest/MessageDigestAlgorithms",
    "org/apache/commons/codec/digest/MurmurHash",
    "org/apache/commons/codec/digest/PureJavaCrc32",
    "org/apache/commons/codec/digest/XXHash32",
    "org/mindrot/jbcrypt/BCrypt",
    "org/springframework/security/crypto/argon2/Argon2PasswordEncoder",
    "org/springframework/security/crypto/bcrypt/BCryptPasswordEncoder",
    "org/springframework/security/crypto/encrypt/Encryptors",
    "org/springframework/security/crypto/password/PasswordEncoder",
    "org/springframework/security/crypto/scrypt/SCryptPasswordEncoder",
    "org/springframework/util/DigestUtils",
];

/// Classes with a constant for each algorithm.
const CONSTANTS: &[&str] = &[
    "com/nimbusds/jose/EncryptionMethod",
    "com/nimbusds/jose/JWEAlgorithm",
    "com/nimbusds/jose/JWSAlgorithm",
    "io/jsonwebtoken/Jwts$ENC",
    "io/jsonwebtoken/Jwts$KEY",
    "io/jsonwebtoken/Jwts$SIG",
    "io/jsonwebtoken/SignatureAlgorithm",
    "org/apache/commons/codec/digest/HmacAlgorithms",
    "org/apache/commons/codec/digest/MessageDigestAlgorithms",
];

/// Classes of [`TOLD`] that do it by a method, each with those that do nothing by
/// themselves or that `asks` knows. Any other method that is not told is reported.
const METHODS: &[(&str, &[&str])] = &[
    (
        "com/auth0/jwt/algorithms/Algorithm",
        &["getSigningKeyId", "none", "sign", "verify"],
    ),
    (
        "com/google/common/hash/Hashing",
        &[
            "adler32",
            "combineOrdered",
            "combineUnordered",
            "concatenating",
            "consistentHash",
            "crc32",
            "crc32c",
            "farmHashFingerprint64",
            "fingerprint2011",
            "goodFastHash",
            "murmur3_128",
            "murmur3_32",
            "murmur3_32_fixed",
        ],
    ),
    (
        "org/apache/commons/codec/digest/DigestUtils",
        &[
            "<init>",
            "digest",
            "digestAsHex",
            "getDigest",
            "getMessageDigest",
            "isAvailable",
            "updateDigest",
        ],
    ),
    ("org/apache/commons/codec/digest/HmacAlgorithms", &[]),
    (
        "org/apache/commons/codec/digest/HmacUtils",
        &[
            "<init>",
            "getInitializedMac",
            "hmac",
            "hmacHex",
            "isAvailable",
            "updateHmac",
        ],
    ),
    (
        "org/apache/commons/codec/digest/MessageDigestAlgorithms",
        &[],
    ),
    (
        "org/springframework/security/crypto/argon2/Argon2PasswordEncoder",
        &[],
    ),
    (
        "org/springframework/security/crypto/encrypt/Encryptors",
        &["noOpText"],
    ),
    (
        "org/springframework/security/crypto/scrypt/SCryptPasswordEncoder",
        &[],
    ),
    ("org/springframework/util/DigestUtils", &[]),
];
/// What every object and constant has.
const COMMON: &[&str] = &[
    "compareTo",
    "equals",
    "getClass",
    "getDeclaringClass",
    "getName",
    "hashCode",
    "name",
    "ordinal",
    "toString",
];

/// Whether a class does its cryptography by its methods, so that one made from it
/// does as well.
pub(super) fn has_methods(class: &str) -> bool {
    METHODS.iter().any(|(known, _)| *known == class)
}

/// Whether this is a method of a known class that nobody has looked at.
pub(super) fn is_left(class: &str, method: &str) -> bool {
    let known = METHODS.iter().find(|(known, _)| *known == class);
    known.is_some_and(|(_, others)| {
        !others.contains(&method)
            && !COMMON.contains(&method)
            && by_call(class, method).is_none_or(|does| does.is_empty())
    })
}

/// Whether what a class with this path does is told, whoever uses it.
pub(super) fn is_told(path: &str) -> bool {
    TOLD.iter().any(|told| match told.ends_with('/') {
        true => path.starts_with(told),
        false => {
            let rest = path.strip_prefix(told);
            rest.is_some_and(|rest| rest.is_empty() || rest.starts_with(['/', '$']))
        }
    })
}

pub(super) fn has_constants(class: &str) -> bool {
    CONSTANTS.contains(&class)
}

/// Whether a class is of the library that this one is of. What a library does
/// with itself is no use of it.
pub(super) fn is_same(class: &str, other: &str) -> bool {
    let end = other.match_indices('/').map(|(at, _)| at).take(4).last();
    end.is_some_and(|end| class.starts_with(&other[..=end]))
}

/// Whether a class of a library asks another one of it, with a name that it was
/// given itself.
pub(super) fn is_own(class: &str, owner: &str) -> bool {
    owner.starts_with(CODEC) && class.starts_with(CODEC)
}

/// Classes whose lightweight calls are resolved from the owner and descriptor.
pub(super) fn lightweight_owner(class: &str) -> Option<&'static str> {
    let class = class.as_bytes();
    if class == crate::mark(const { &crate::turned(b"org/bouncycastle/crypto/generators/SCrypt") })
    {
        Some("scrypt")
    } else if class
        == crate::mark(const { &crate::turned(b"org/bouncycastle/crypto/engines/Salsa20Engine") })
    {
        Some("Salsa20")
    } else {
        None
    }
}

pub(super) fn lightweight(class: &str, method: &str, kind: &str) -> Option<Algorithm> {
    let algorithm = lightweight_owner(class)?;
    let method = method.as_bytes();
    let known = match algorithm {
        "scrypt" => {
            kind == "([B[BIIII)[B" && method == crate::mark(const { &crate::turned(b"generate") })
        }
        _ => kind == "(I[I[I)V" && method == crate::mark(const { &crate::turned(b"salsaCore") }),
    };
    known.then(|| named(algorithm)).flatten()
}

/// A name that survives shrinking in the descriptor of a key derivation.
pub(super) fn scrypt_parameters(parameters: &[&str], back: &str) -> bool {
    let [password, parameters] = parameters else {
        return false;
    };
    matches!(*password, "[B" | "[C")
        && matches!(
            back,
            "Ljavax/crypto/SecretKey;" | "Ljavax/crypto/spec/SecretKeySpec;"
        )
        && parameters.starts_with('L')
        && parameters.as_bytes().ends_with(&crate::mark(
            const { &crate::turned(b"/SCryptParameters;") },
        ))
}

/// What a method uses. `None` for one that isn't known here.
pub(super) fn by_call(class: &str, method: &str) -> Option<Vec<Algorithm>> {
    let all = |names: &[&str]| Some(names.iter().filter_map(|name| named(name)).collect());
    let one = |algorithm: Option<Algorithm>| algorithm.map(|algorithm| vec![algorithm]);
    match class {
        "org/apache/commons/codec/digest/DigestUtils" => {
            let name = method.strip_prefix("get").unwrap_or(method);
            let name = name.strip_suffix("Digest").unwrap_or(name);
            one(hash(name.strip_suffix("Hex").unwrap_or(name)))
        }
        "org/apache/commons/codec/digest/HmacUtils" => {
            let name = method.strip_prefix("get").unwrap_or(method);
            let name = name.strip_suffix("Hex").unwrap_or(name);
            one(mac(name))
        }
        "com/google/common/hash/Hashing" => match method {
            "sipHash24" => all(&["SipHash"]),
            _ => one(hash(method).or_else(|| mac(method))),
        },
        "org/springframework/util/DigestUtils" => match method {
            "md5Digest" | "md5DigestAsHex" | "appendMd5DigestAsHex" => all(&["MD5"]),
            _ => None,
        },
        "org/springframework/security/crypto/argon2/Argon2PasswordEncoder" => all(&["Argon2"]),
        "org/springframework/security/crypto/scrypt/SCryptPasswordEncoder" => all(&["scrypt"]),
        "org/springframework/security/crypto/encrypt/Encryptors" => match method {
            "queryableText" | "standard" | "text" => all(&["AES-CBC", "PBKDF2"]),
            "stronger" | "delux" => all(&["AES-GCM", "PBKDF2"]),
            _ => None,
        },
        "com/auth0/jwt/algorithms/Algorithm" => {
            let start = method.find(|c: char| c.is_ascii_digit())?;
            let (kind, size) = method.split_at(start);
            let kind = match kind {
                "HMAC" => "HS",
                "RSA" => "RS",
                "ECDSA" => "ES",
                _ => return None,
            };
            Some(token(&format!("{kind}{size}"))).filter(|found| !found.is_empty())
        }
        "de/mkammerer/argon2/Argon2Factory" => all(&["Argon2"]),
        "at/favre/lib/crypto/bcrypt/BCrypt" => all(&["bcrypt"]),
        "at/favre/lib/hkdf/HKDF" => all(&["HKDF"]),
        _ => {
            let class = class.strip_prefix(HUTOOL)?;
            match (class, method) {
                ("SecureUtil", "aes") => all(&["AES"]),
                ("SecureUtil", "des") => all(&["DES"]),
                ("SecureUtil", "desede") => all(&["3DES"]),
                ("SecureUtil", "rsa") => all(&["RSA"]),
                ("SecureUtil", _) => one(hash(method).or_else(|| mac(method))),
                ("digest/DigestUtil", _) => one(hash(method.strip_suffix("Hex").unwrap_or(method))),
                _ => None,
            }
        }
    }
}

/// `hmacSha256`, `HMAC_SHA_256`
fn mac(name: &str) -> Option<Algorithm> {
    let start = name.get(..4)?;
    (start.eq_ignore_ascii_case("hmac"))
        .then(|| hmac(&name[4..]))
        .flatten()
}

/// What a constant stands for.
pub(super) fn by_constant(class: &str, name: &str) -> Vec<Algorithm> {
    if name.len() > 64 || !has_constants(class) {
        return Vec::new();
    }
    if class.starts_with(CODEC) {
        return mac(name).or_else(|| hash(name)).into_iter().collect();
    }
    // The same agreement, with the sender's key in it as well.
    let name = &name.replace("ECDH_1PU", "ECDH_ES");
    let name = name.strip_suffix("_DEPRECATED").unwrap_or(name);
    // `ECDH_ES_A128KW` is `ECDH-ES+A128KW`.
    match name.rsplit_once('_') {
        Some((start, wrap)) if wrap.ends_with("KW") => {
            token(&format!("{}+{wrap}", start.replace('_', "-")))
        }
        _ if name == "RSA1_5" => token(name),
        _ => token(&name.replace('_', "-")),
    }
}

/// `DigestUtils.sha256Hex`, `Jwts.SIG.HS256`
pub(super) fn symbol(class: &str, name: &str) -> String {
    let class = class.rsplit('/').next().unwrap_or(class);
    match name {
        "<init>" => class.replace('$', "."),
        _ => format!("{}.{name}", class.replace('$', ".")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_say_what_a_library_does() {
        let of = |found: Option<Vec<Algorithm>>| -> Vec<String> {
            let found = found.unwrap_or_default().into_iter();
            found.map(Algorithm::full_name).collect()
        };
        for (class, method, expected) in [
            (
                "org/apache/commons/codec/digest/DigestUtils",
                "sha256Hex",
                &["SHA-256"][..],
            ),
            (
                "org/apache/commons/codec/digest/DigestUtils",
                "sha",
                &["SHA-1"],
            ),
            (
                "org/apache/commons/codec/digest/DigestUtils",
                "getSha3_256Digest",
                &["SHA3-256"],
            ),
            (
                "org/apache/commons/codec/digest/DigestUtils",
                "sha512_256Hex",
                &["SHA-512/256"],
            ),
            (
                "org/apache/commons/codec/digest/DigestUtils",
                "updateDigest",
                &[],
            ),
            (
                "org/apache/commons/codec/digest/HmacUtils",
                "hmacSha1Hex",
                &["HMAC-SHA-1"],
            ),
            ("com/google/common/hash/Hashing", "sha512", &["SHA-512"]),
            (
                "com/google/common/hash/Hashing",
                "hmacSha256",
                &["HMAC-SHA-256"],
            ),
            ("com/google/common/hash/Hashing", "murmur3_128", &[]),
            (
                "com/auth0/jwt/algorithms/Algorithm",
                "RSA256",
                &["RSASSA-PKCS1", "SHA-256"],
            ),
            ("com/auth0/jwt/algorithms/Algorithm", "none", &[]),
            ("cn/hutool/crypto/SecureUtil", "md5", &["MD5"]),
        ] {
            assert_eq!(of(by_call(class, method)), expected, "{class}.{method}");
        }
        for (class, name, expected) in [
            (
                "io/jsonwebtoken/SignatureAlgorithm",
                "HS256",
                &["HMAC-SHA-256"][..],
            ),
            ("io/jsonwebtoken/SignatureAlgorithm", "NONE", &[]),
            (
                "io/jsonwebtoken/Jwts$ENC",
                "A128CBC_HS256",
                &["AES-CBC-128", "HMAC-SHA-256"],
            ),
            (
                "io/jsonwebtoken/Jwts$KEY",
                "ECDH_ES_A128KW",
                &["ECDH", "AES-KW-128"],
            ),
            (
                "com/nimbusds/jose/JWEAlgorithm",
                "RSA_OAEP_256",
                &["RSAES-OAEP"],
            ),
            ("com/nimbusds/jose/JWEAlgorithm", "RSA1_5", &["RSAES-PKCS1"]),
            (
                "com/nimbusds/jose/JWEAlgorithm",
                "PBES2_HS256_A128KW",
                &["PBKDF2", "AES-KW-128"],
            ),
            (
                "org/apache/commons/codec/digest/HmacAlgorithms",
                "HMAC_SHA_256",
                &["HMAC-SHA-256"],
            ),
            (
                "org/apache/commons/codec/digest/MessageDigestAlgorithms",
                "SHA3_512",
                &["SHA3-512"],
            ),
        ] {
            assert_eq!(
                of(Some(by_constant(class, name))),
                expected,
                "{class}.{name}"
            );
        }
    }

    #[test]
    fn every_constant_is_known() {
        for (class, names) in [
            (
                "com/nimbusds/jose/JWSAlgorithm",
                "HS256 HS384 HS512 RS256 RS384 RS512 ES256 ES256K ES384 ES512 PS256 PS384 PS512 \
                 EdDSA Ed25519 Ed448",
            ),
            (
                "com/nimbusds/jose/JWEAlgorithm",
                "RSA1_5 RSA_OAEP RSA_OAEP_256 RSA_OAEP_384 RSA_OAEP_512 A128KW A192KW A256KW \
                 ECDH_ES ECDH_ES_A128KW ECDH_ES_A192KW ECDH_ES_A256KW ECDH_1PU ECDH_1PU_A128KW \
                 ECDH_1PU_A192KW ECDH_1PU_A256KW A128GCMKW A192GCMKW A256GCMKW \
                 PBES2_HS256_A128KW PBES2_HS384_A192KW PBES2_HS512_A256KW",
            ),
            (
                "com/nimbusds/jose/EncryptionMethod",
                "A128CBC_HS256 A192CBC_HS384 A256CBC_HS512 A128CBC_HS256_DEPRECATED \
                 A256CBC_HS512_DEPRECATED A128GCM A192GCM A256GCM XC20P",
            ),
            (
                "org/apache/commons/codec/digest/HmacAlgorithms",
                "HMAC_MD5 HMAC_SHA_1 HMAC_SHA_224 HMAC_SHA_256 HMAC_SHA_384 HMAC_SHA_512",
            ),
            (
                "org/apache/commons/codec/digest/MessageDigestAlgorithms",
                "MD2 MD5 SHA_1 SHA_224 SHA_256 SHA_384 SHA_512 SHA_512_224 SHA_512_256 SHA3_224 \
                 SHA3_256 SHA3_384 SHA3_512",
            ),
        ] {
            for name in names.split_whitespace() {
                assert!(!by_constant(class, name).is_empty(), "{class}.{name}");
            }
        }
    }

    #[test]
    fn a_library_is_not_its_own_user() {
        let codec = "org/apache/commons/codec/digest/DigestUtils";
        assert!(is_same("org/apache/commons/codec/digest/Md5Crypt", codec));
        assert!(!is_same("org/apache/commons/lang3/A", codec));
        assert!(!is_same("org/shop/A", codec));
        let tokens = "io/jsonwebtoken/SignatureAlgorithm";
        assert!(is_same("io/jsonwebtoken/impl/A", tokens) && !is_same("io/shop/A", tokens));
    }
}
