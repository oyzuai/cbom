//! What well-known libraries do, by the names of their methods and constants. A
//! program that calls `DigestUtils.sha256Hex` uses SHA-256 itself, also where the
//! library isn't there to be read.

use crate::{
    crypto::{
        algorithms::{hash, hmac, named, size, token, Algorithm},
        library_meanings::{
            matches, reveal, Class,
            Meaning::{Algorithms, Token, Unknown},
            Rule,
        },
    },
    turned,
};

macro_rules! symbols {
    ($($name:literal),* $(,)?) => { &[$(&turned($name)),*] };
}

const QUIET: crate::crypto::library_meanings::Meaning = Algorithms(&[]);
const HASH_BUILDER: &[u8] = &turned(b"com/password4j/HashBuilder");
const JSCH_SESSION: &[u8] = &turned(b"com/jcraft/jsch/Session");
const JWT_BUILDER: &[u8] = &turned(b"io/jsonwebtoken/JwtBuilder");
const MINA_CLIENT: &[u8] = &turned(b"org/apache/sshd/client/SshClient");

// Names and overloads checked against the versioned Maven Central source jars.
const CLASSES: &[Class] = &[
    // Password4j 1.8.4. `check` can also take a Hash and return a boolean.
    Class {
        owners: symbols!(b"com/password4j/Password"),
        methods: &[Rule::new(symbols!(b"hash"), Unknown).returning(HASH_BUILDER)],
        constants: &[],
    },
    Class {
        owners: &[HASH_BUILDER],
        methods: &[
            Rule::new(symbols!(b"addSalt", b"addPepper", b"addRandomSalt"), QUIET)
                .returning(HASH_BUILDER),
            Rule::new(symbols!(b"withBcrypt"), Algorithms(&["bcrypt"])),
            Rule::new(symbols!(b"withArgon2"), Algorithms(&["Argon2"])),
            Rule::new(symbols!(b"withScrypt"), Algorithms(&["scrypt"])),
            Rule::new(
                symbols!(b"withPBKDF2", b"withCompressedPBKDF2"),
                Algorithms(&["PBKDF2"]),
            ),
        ],
        constants: &[],
    },
    Class {
        owners: symbols!(b"com/password4j/HashChecker"),
        methods: &[
            Rule::new(symbols!(b"addSalt", b"addPepper"), QUIET)
                .returning(&turned(b"com/password4j/HashChecker")),
            Rule::new(symbols!(b"withBcrypt"), Algorithms(&["bcrypt"])),
            Rule::new(symbols!(b"withArgon2"), Algorithms(&["Argon2"])),
            Rule::new(symbols!(b"withScrypt"), Algorithms(&["scrypt"])),
            Rule::new(
                symbols!(b"withPBKDF2", b"withCompressedPBKDF2"),
                Algorithms(&["PBKDF2"]),
            ),
        ],
        constants: &[],
    },
    // Jasypt 1.9.3. The basic wrapper uses StandardByteDigester.DEFAULT_ALGORITHM.
    Class {
        owners: symbols!(b"org/jasypt/util/password/BasicPasswordEncryptor"),
        methods: &[Rule::new(
            symbols!(b"<init>", b"encryptPassword", b"checkPassword"),
            Algorithms(&["MD5"]),
        )],
        constants: &[],
    },
    Class {
        owners: symbols!(b"org/jasypt/util/password/StrongPasswordEncryptor"),
        methods: &[Rule::new(
            symbols!(b"<init>", b"encryptPassword", b"checkPassword"),
            Algorithms(&["SHA-256"]),
        )],
        constants: &[],
    },
    Class {
        owners: symbols!(b"org/jasypt/encryption/pbe/StandardPBEStringEncryptor"),
        methods: &[],
        constants: &[],
    },
    Class {
        owners: symbols!(b"org/jasypt/util/text/BasicTextEncryptor"),
        methods: &[
            Rule::new(
                symbols!(b"encrypt", b"decrypt"),
                Algorithms(&["PBES1", "MD5", "DES"]),
            ),
            Rule::new(
                symbols!(b"<init>", b"setPassword", b"setPasswordCharArray"),
                QUIET,
            ),
        ],
        constants: &[],
    },
    Class {
        owners: symbols!(b"org/jasypt/util/text/AES256TextEncryptor"),
        methods: &[
            Rule::new(
                symbols!(b"encrypt", b"decrypt"),
                Algorithms(&["PBES2", "AES", "HMAC-SHA-512"]),
            ),
            Rule::new(
                symbols!(b"<init>", b"setPassword", b"setPasswordCharArray"),
                QUIET,
            ),
        ],
        constants: &[],
    },
    // Nimbus JOSE + JWT 9.47. MACSigner and MACVerifier accept several digests.
    Class {
        owners: symbols!(b"com/nimbusds/jose/crypto/Ed25519Signer"),
        methods: &[Rule::new(
            symbols!(b"<init>", b"sign"),
            Algorithms(&["Ed25519"]),
        )],
        constants: &[],
    },
    Class {
        owners: symbols!(b"com/nimbusds/jose/crypto/Ed25519Verifier"),
        methods: &[Rule::new(
            symbols!(b"<init>", b"verify"),
            Algorithms(&["Ed25519"]),
        )],
        constants: &[],
    },
    // JJWT 0.12.6. hmacShaKeyFor chooses by key length, signWith can do so too.
    Class {
        owners: symbols!(b"io/jsonwebtoken/security/Keys"),
        methods: &[],
        constants: &[],
    },
    Class {
        owners: symbols!(b"io/jsonwebtoken/Claims"),
        methods: &[Rule::new(
            symbols!(
                b"get",
                b"getIssuer",
                b"getSubject",
                b"getAudience",
                b"getExpiration",
                b"getNotBefore",
                b"getIssuedAt",
                b"getId"
            ),
            QUIET,
        )],
        constants: &[],
    },
    Class {
        owners: symbols!(b"io/jsonwebtoken/Jwts"),
        methods: &[Rule::new(symbols!(b"builder"), QUIET).returning(JWT_BUILDER)],
        constants: &[],
    },
    Class {
        owners: &[JWT_BUILDER],
        methods: &[Rule::new(
            symbols!(
                b"subject",
                b"issuer",
                b"issuedAt",
                b"expiration",
                b"claim",
                b"id",
                b"notBefore",
                b"content"
            ),
            QUIET,
        )
        .returning(JWT_BUILDER)],
        constants: &[],
    },
    // jose4j 0.9.6. These strings may be inlined by the JVM compilers.
    Class {
        owners: symbols!(b"org/jose4j/jws/AlgorithmIdentifiers"),
        methods: &[],
        constants: &[
            Rule::new(symbols!(b"NONE"), QUIET),
            Rule::new(symbols!(b"HMAC_SHA256"), Token("HS256")),
            Rule::new(symbols!(b"HMAC_SHA384"), Token("HS384")),
            Rule::new(symbols!(b"HMAC_SHA512"), Token("HS512")),
            Rule::new(symbols!(b"RSA_USING_SHA256"), Token("RS256")),
            Rule::new(symbols!(b"RSA_USING_SHA384"), Token("RS384")),
            Rule::new(symbols!(b"RSA_USING_SHA512"), Token("RS512")),
            Rule::new(symbols!(b"RSA_PSS_USING_SHA256"), Token("PS256")),
            Rule::new(symbols!(b"RSA_PSS_USING_SHA384"), Token("PS384")),
            Rule::new(symbols!(b"RSA_PSS_USING_SHA512"), Token("PS512")),
            Rule::new(
                symbols!(b"ECDSA_USING_P256_CURVE_AND_SHA256"),
                Token("ES256"),
            ),
            Rule::new(
                symbols!(b"ECDSA_USING_P384_CURVE_AND_SHA384"),
                Token("ES384"),
            ),
            Rule::new(
                symbols!(b"ECDSA_USING_P521_CURVE_AND_SHA512"),
                Token("ES512"),
            ),
            Rule::new(
                symbols!(b"ECDSA_USING_SECP256K1_CURVE_AND_SHA256"),
                Token("ES256K"),
            ),
            Rule::new(symbols!(b"EDDSA"), Token("EdDSA")),
        ],
    },
    Class {
        owners: symbols!(b"org/jose4j/jwe/ContentEncryptionAlgorithmIdentifiers"),
        methods: &[],
        constants: &[
            Rule::new(
                symbols!(b"AES_128_CBC_HMAC_SHA_256"),
                Token("A128CBC-HS256"),
            ),
            Rule::new(
                symbols!(b"AES_192_CBC_HMAC_SHA_384"),
                Token("A192CBC-HS384"),
            ),
            Rule::new(
                symbols!(b"AES_256_CBC_HMAC_SHA_512"),
                Token("A256CBC-HS512"),
            ),
            Rule::new(symbols!(b"AES_128_GCM"), Token("A128GCM")),
            Rule::new(symbols!(b"AES_192_GCM"), Token("A192GCM")),
            Rule::new(symbols!(b"AES_256_GCM"), Token("A256GCM")),
        ],
    },
    // Tink 1.15.0. The size is fixed for these parameter constants.
    Class {
        owners: symbols!(b"com/google/crypto/tink/aead/PredefinedAeadParameters"),
        methods: &[],
        constants: &[
            Rule::new(symbols!(b"AES128_GCM"), Token("A128GCM")),
            Rule::new(symbols!(b"AES256_GCM"), Token("A256GCM")),
            Rule::new(symbols!(b"AES128_EAX"), Algorithms(&["AES-EAX-128"])),
            Rule::new(symbols!(b"AES256_EAX"), Algorithms(&["AES-EAX-256"])),
            Rule::new(
                symbols!(b"AES128_CTR_HMAC_SHA256"),
                Algorithms(&["AES-CTR-128", "HMAC-SHA-256"]),
            ),
            Rule::new(
                symbols!(b"AES256_CTR_HMAC_SHA256"),
                Algorithms(&["AES-CTR-256", "HMAC-SHA-256"]),
            ),
            Rule::new(
                symbols!(b"CHACHA20_POLY1305"),
                Algorithms(&["ChaCha20-Poly1305"]),
            ),
            Rule::new(
                symbols!(b"XCHACHA20_POLY1305"),
                Algorithms(&["XChaCha20-Poly1305"]),
            ),
        ],
    },
    Class {
        owners: symbols!(b"com/google/crypto/tink/KeyTemplates"),
        // The existing argument reader follows the registry name.
        methods: &[Rule::new(symbols!(b"get"), QUIET)],
        constants: &[],
    },
    // bcprov-jdk18on 1.80. AESWrapEngine wraps with AES via RFC3394WrapEngine.
    Class {
        owners: symbols!(b"org/bouncycastle/crypto/engines/AESWrapEngine"),
        methods: &[
            Rule::new(
                symbols!(b"<init>", b"wrap", b"unwrap"),
                Algorithms(&["AES-KW"]),
            ),
            Rule::new(symbols!(b"getAlgorithmName", b"init"), QUIET),
        ],
        constants: &[],
    },
    // Lazysodium Java 5.1.4. Both concrete Java types use the same Hash.Native methods.
    Class {
        owners: symbols!(
            b"com/goterl/lazysodium/LazySodium",
            b"com/goterl/lazysodium/LazySodiumJava",
            b"com/goterl/lazysodium/interfaces/Hash$Native"
        ),
        methods: &[
            Rule::new(symbols!(b"<init>"), QUIET),
            Rule::new(
                symbols!(
                    b"cryptoHashSha256",
                    b"cryptoHashSha256Init",
                    b"cryptoHashSha256Update",
                    b"cryptoHashSha256Final"
                ),
                Algorithms(&["SHA-256"]),
            ),
            Rule::new(
                symbols!(
                    b"cryptoHashSha512",
                    b"cryptoHashSha512Init",
                    b"cryptoHashSha512Update",
                    b"cryptoHashSha512Final"
                ),
                Algorithms(&["SHA-512"]),
            ),
        ],
        constants: &[],
    },
    // SSHJ 0.39.0, JSch 0.2.21, Apache MINA SSHD 2.14.0. The peers negotiate the algorithms.
    Class {
        owners: symbols!(b"net/schmizz/sshj/SSHClient", b"com/jcraft/jsch/Session"),
        methods: &[
            Rule::new(symbols!(b"<init>"), QUIET),
            Rule::new(symbols!(b"connect"), Algorithms(&["SSH"])),
        ],
        constants: &[],
    },
    Class {
        owners: &[MINA_CLIENT],
        methods: &[
            Rule::new(symbols!(b"<init>", b"start", b"stop"), QUIET),
            Rule::new(symbols!(b"setUpDefaultClient"), QUIET).returning(MINA_CLIENT),
            Rule::new(symbols!(b"connect"), Algorithms(&["SSH"])),
        ],
        constants: &[],
    },
    Class {
        owners: symbols!(b"com/jcraft/jsch/JSch"),
        methods: &[
            Rule::new(symbols!(b"<init>"), QUIET),
            Rule::new(symbols!(b"getSession"), QUIET).returning(JSCH_SESSION),
        ],
        constants: &[],
    },
    // JSch 0.2.21. Logger hooks only control and receive log messages.
    Class {
        owners: symbols!(b"com/jcraft/jsch/Logger"),
        methods: &[Rule::new(symbols!(b"isEnabled", b"log"), QUIET)],
        constants: &[],
    },
];

fn class_info(class: &str) -> Option<&'static Class> {
    CLASSES.iter().find(|known| matches(known.owners, class))
}

pub(super) fn returns(class: &str, method: &str) -> Option<String> {
    let rule = class_info(class)?
        .methods
        .iter()
        .find(|rule| matches(rule.symbols, method))?;
    rule.returns.map(reveal)
}

pub(super) fn is_accounted(class: &str) -> bool {
    class_info(class).is_some()
}

/// Bouncy Castle's shared data structures, exceptions and provider registration are not a
/// use of a cryptographic implementation on their own.
pub(super) fn is_bouncy_support(class: &str) -> bool {
    let package = class.split('/').nth(2).unwrap_or_default();
    let name = class.rsplit('/').next().unwrap_or_default();
    let outer = name.split('$').next().unwrap_or(name);
    matches(symbols!(b"asn1", b"util", b"math"), package)
        || outer.ends_with("Exception")
        || matches(
            symbols!(
                b"BouncyCastleProvider",
                b"BouncyCastleFipsProvider",
                b"BouncyCastleJsseProvider",
                b"BouncyCastlePQCProvider"
            ),
            outer,
        )
}

/// An external import is worth reporting if one whole word names cryptography.
/// Java and Kotlin use both acronym runs (`JWTParser`) and camel case (`JwtParser`).
pub(super) fn looks_like_crypto(path: &str) -> bool {
    const WORDS: &[&[u8]] = symbols!(
        b"crypto",
        b"cryptography",
        b"bcrypt",
        b"jwt",
        b"argon2",
        b"scrypt",
        b"pbkdf2",
        b"hkdf",
        b"hmac"
    );
    let is_word = |word: &[u8]| {
        WORDS.iter().any(|wanted| {
            wanted.len() == word.len()
                && std::hint::black_box(*wanted)
                    .iter()
                    .zip(word)
                    .all(|(wanted, byte)| !wanted == byte.to_ascii_lowercase())
        })
    };
    for part in path.as_bytes().split(|byte| !byte.is_ascii_alphanumeric()) {
        let mut start = 0;
        for at in 1..part.len() {
            let upper = part[at].is_ascii_uppercase();
            let before = part[at - 1].is_ascii_uppercase();
            let after = part.get(at + 1).is_some_and(u8::is_ascii_lowercase);
            if upper && (!before || after) {
                if is_word(&part[start..at]) {
                    return true;
                }
                start = at;
            }
        }
        if is_word(&part[start..]) {
            return true;
        }
    }
    false
}

pub(super) fn platform_import(path: &str) -> bool {
    const ROOTS: &[&[u8]] = symbols!(
        b"java",
        b"javax",
        b"jdk",
        b"sun",
        b"com.sun",
        b"kotlin",
        b"android",
        b"platform",
        b"org.w3c",
        b"org.xml"
    );
    ROOTS.iter().any(|root| {
        let Some(head) = path.get(..root.len()) else {
            return false;
        };
        matches(&[*root], head) && matches!(path.as_bytes().get(root.len()), None | Some(b'.'))
    })
}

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
    is_accounted(class) || METHODS.iter().any(|(known, _)| *known == class)
}

/// Whether this is a method of a known class that nobody has looked at.
pub(super) fn is_left(class: &str, method: &str) -> bool {
    if is_accounted(class) {
        return !COMMON.contains(&method) && by_call(class, method).is_none();
    }
    let known = METHODS.iter().find(|(known, _)| *known == class);
    known.is_some_and(|(_, others)| {
        !others.contains(&method)
            && !COMMON.contains(&method)
            && by_call(class, method).is_none_or(|does| does.is_empty())
    })
}

/// Whether what a class with this path does is told, whoever uses it.
pub(super) fn is_told(path: &str) -> bool {
    is_accounted(path)
        || TOLD.iter().any(|told| match told.ends_with('/') {
            true => path.starts_with(told),
            false => {
                let rest = path.strip_prefix(told);
                rest.is_some_and(|rest| rest.is_empty() || rest.starts_with(['/', '$']))
            }
        })
}

pub(super) fn has_constants(class: &str) -> bool {
    CONSTANTS.contains(&class) || class_info(class).is_some_and(|info| !info.constants.is_empty())
}

pub(super) fn constant_is_left(class: &str, name: &str) -> bool {
    class_info(class).is_some_and(|info| {
        !info.constants.is_empty()
            && !info
                .constants
                .iter()
                .any(|rule| matches(rule.symbols, name))
    })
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
    if let Some(info) = class_info(class) {
        return info
            .methods
            .iter()
            .find(|rule| matches(rule.symbols, method))?
            .uses
            .algorithms();
    }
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
    if let Some(info) = class_info(class) {
        let Some(rule) = info
            .constants
            .iter()
            .find(|rule| matches(rule.symbols, name))
        else {
            return Vec::new();
        };
        let Algorithms(names) = rule.uses else {
            return rule.uses.algorithms().unwrap_or_default();
        };
        return names
            .iter()
            .map(|&name| {
                named(name)
                    .or_else(|| {
                        let (algorithm, bits) = name.rsplit_once('-')?;
                        Some(named(algorithm)?.with(Some(size(bits.parse().ok()?)?)))
                    })
                    .expect("library table has known algorithms and sizes")
            })
            .collect();
    }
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
    fn library_words_need_identifier_boundaries() {
        for path in [
            "example.thirdparty.crypto.Tool",
            "example.thirdparty.JsonJwtVerifier",
            "example.thirdparty.JWTVerifier",
            "example.thirdparty.Auth.HMAC",
            "example.thirdparty.CryptoCurrency",
        ] {
            assert!(looks_like_crypto(path), "{path}");
        }
        for path in [
            "example.thirdparty.microcrypto.Tool",
            "example.thirdparty.CipherOptionProto",
            "example.thirdparty.HashMap",
        ] {
            assert!(!looks_like_crypto(path), "{path}");
        }
    }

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
