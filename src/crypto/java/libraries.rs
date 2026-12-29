//! What well-known libraries do, by the names of their methods and constants. A
//! program that calls `DigestUtils.sha256Hex` uses SHA-256 itself, also where the
//! library isn't there to be read.

use crate::{
    crypto::{
        algorithms::{hash, hmac, named, size, token, Algorithm},
        library_meanings::{
            matches, reveal, Class,
            Meaning::{Algorithms, Partial, Token, Unknown},
            Rule,
        },
    },
    turned,
};

macro_rules! symbols {
    ($($name:literal),* $(,)?) => { &[$(&turned($name)),*] };
}

macro_rules! parameter_spec {
    ($owner:literal, $methods:expr, $($field:literal => $algorithm:literal),+ $(,)?) => {
        Class {
            owners: symbols!($owner),
            methods: $methods,
            constants: &[$(Rule::new(symbols!($field), Algorithms(&[$algorithm]))),+],
        }
    };
}

macro_rules! operations {
    ($owner:literal, $algorithm:literal, [$($quiet:literal),+], $($method:literal),+ $(,)?) => {
        Class {
            owners: symbols!($owner),
            methods: &[
                Rule::new(symbols!($($quiet),+), QUIET),
                Rule::new(symbols!($($method),+), Algorithms(&[$algorithm])),
            ],
            constants: &[],
        }
    };
}

const QUIET: crate::crypto::library_meanings::Meaning = Algorithms(&[]);
const HASH_BUILDER: &[u8] = &turned(b"com/password4j/HashBuilder");
const JSCH_SESSION: &[u8] = &turned(b"com/jcraft/jsch/Session");
const JWT_BUILDER: &[u8] = &turned(b"io/jsonwebtoken/JwtBuilder");
const MINA_CLIENT: &[u8] = &turned(b"org/apache/sshd/client/SshClient");
const MASTER_KEY: &[u8] = &turned(b"androidx/security/crypto/MasterKey");
const MASTER_KEY_BUILDER: &[u8] = &turned(b"androidx/security/crypto/MasterKey$Builder");
const ENCRYPTED_FILE: &[u8] = &turned(b"androidx/security/crypto/EncryptedFile");
const ENCRYPTED_FILE_BUILDER: &[u8] = &turned(b"androidx/security/crypto/EncryptedFile$Builder");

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
    // OpenJDK 26, NamedParameterSpec. These fields are parameter selections.
    Class {
        owners: symbols!(b"java/security/spec/NamedParameterSpec"),
        methods: &[Rule::new(symbols!(b"<init>", b"getName"), QUIET)],
        constants: &[
            Rule::new(symbols!(b"ML_DSA_44"), Algorithms(&["ML-DSA-44"])),
            Rule::new(symbols!(b"ML_DSA_65"), Algorithms(&["ML-DSA-65"])),
            Rule::new(symbols!(b"ML_DSA_87"), Algorithms(&["ML-DSA-87"])),
            Rule::new(symbols!(b"ML_KEM_512"), Algorithms(&["ML-KEM-512"])),
            Rule::new(symbols!(b"ML_KEM_768"), Algorithms(&["ML-KEM-768"])),
            Rule::new(symbols!(b"ML_KEM_1024"), Algorithms(&["ML-KEM-1024"])),
            Rule::new(symbols!(b"X25519"), QUIET),
            Rule::new(symbols!(b"X448"), QUIET),
            Rule::new(symbols!(b"ED25519"), QUIET),
            Rule::new(symbols!(b"ED448"), QUIET),
        ],
    },
    // Bouncy Castle 1.82. Private constructors don't take a parameter choice.
    parameter_spec!(
        b"org/bouncycastle/jcajce/spec/MLKEMParameterSpec",
        &[Rule::new(symbols!(b"getName"), QUIET)],
        b"ml_kem_512" => "ML-KEM-512",
        b"ml_kem_768" => "ML-KEM-768",
        b"ml_kem_1024" => "ML-KEM-1024",
    ),
    parameter_spec!(
        b"org/bouncycastle/jcajce/spec/MLDSAParameterSpec",
        &[Rule::new(symbols!(b"getName"), QUIET)],
        b"ml_dsa_44" => "ML-DSA-44",
        b"ml_dsa_65" => "ML-DSA-65",
        b"ml_dsa_87" => "ML-DSA-87",
    ),
    parameter_spec!(
        b"org/bouncycastle/jcajce/spec/SLHDSAParameterSpec",
        &[Rule::new(symbols!(b"getName"), QUIET)],
        b"slh_dsa_sha2_128f" => "SLH-DSA-SHA2-128f",
        b"slh_dsa_sha2_128s" => "SLH-DSA-SHA2-128s",
        b"slh_dsa_sha2_192f" => "SLH-DSA-SHA2-192f",
        b"slh_dsa_sha2_192s" => "SLH-DSA-SHA2-192s",
        b"slh_dsa_sha2_256f" => "SLH-DSA-SHA2-256f",
        b"slh_dsa_sha2_256s" => "SLH-DSA-SHA2-256s",
        b"slh_dsa_shake_128f" => "SLH-DSA-SHAKE-128f",
        b"slh_dsa_shake_128s" => "SLH-DSA-SHAKE-128s",
        b"slh_dsa_shake_192f" => "SLH-DSA-SHAKE-192f",
        b"slh_dsa_shake_192s" => "SLH-DSA-SHAKE-192s",
        b"slh_dsa_shake_256f" => "SLH-DSA-SHAKE-256f",
        b"slh_dsa_shake_256s" => "SLH-DSA-SHAKE-256s",
    ),
    // Bouncy Castle 1.77 and 1.82 use these legacy spellings.
    parameter_spec!(
        b"org/bouncycastle/pqc/jcajce/spec/KyberParameterSpec",
        &[Rule::new(symbols!(b"getName"), QUIET)],
        b"kyber512" => "Kyber512",
        b"kyber768" => "Kyber768",
        b"kyber1024" => "Kyber1024",
    ),
    parameter_spec!(
        b"org/bouncycastle/pqc/jcajce/spec/DilithiumParameterSpec",
        &[Rule::new(symbols!(b"getName"), QUIET)],
        b"dilithium2" => "Dilithium2",
        b"dilithium3" => "Dilithium3",
        b"dilithium5" => "Dilithium5",
    ),
    parameter_spec!(
        b"org/bouncycastle/pqc/jcajce/spec/SPHINCSPlusParameterSpec",
        &[Rule::new(symbols!(b"getName"), QUIET)],
        b"sha2_128f_robust" => "SPHINCS+-SHA2-128f-robust",
        b"sha2_128s_robust" => "SPHINCS+-SHA2-128s-robust",
        b"sha2_192f_robust" => "SPHINCS+-SHA2-192f-robust",
        b"sha2_192s_robust" => "SPHINCS+-SHA2-192s-robust",
        b"sha2_256f_robust" => "SPHINCS+-SHA2-256f-robust",
        b"sha2_256s_robust" => "SPHINCS+-SHA2-256s-robust",
        b"sha2_128f" => "SPHINCS+-SHA2-128f-simple",
        b"sha2_128s" => "SPHINCS+-SHA2-128s-simple",
        b"sha2_192f" => "SPHINCS+-SHA2-192f-simple",
        b"sha2_192s" => "SPHINCS+-SHA2-192s-simple",
        b"sha2_256f" => "SPHINCS+-SHA2-256f-simple",
        b"sha2_256s" => "SPHINCS+-SHA2-256s-simple",
        b"shake_128f_robust" => "SPHINCS+-SHAKE-128f-robust",
        b"shake_128s_robust" => "SPHINCS+-SHAKE-128s-robust",
        b"shake_192f_robust" => "SPHINCS+-SHAKE-192f-robust",
        b"shake_192s_robust" => "SPHINCS+-SHAKE-192s-robust",
        b"shake_256f_robust" => "SPHINCS+-SHAKE-256f-robust",
        b"shake_256s_robust" => "SPHINCS+-SHAKE-256s-robust",
        b"shake_128f" => "SPHINCS+-SHAKE-128f-simple",
        b"shake_128s" => "SPHINCS+-SHAKE-128s-simple",
        b"shake_192f" => "SPHINCS+-SHAKE-192f-simple",
        b"shake_192s" => "SPHINCS+-SHAKE-192s-simple",
        b"shake_256f" => "SPHINCS+-SHAKE-256f-simple",
        b"shake_256s" => "SPHINCS+-SHAKE-256s-simple",
        b"haraka_128f" => "SPHINCS+-Haraka-128f-robust",
        b"haraka_128s" => "SPHINCS+-Haraka-128s-robust",
        b"haraka_256f" => "SPHINCS+-Haraka-256f-robust",
        b"haraka_256s" => "SPHINCS+-Haraka-256s-robust",
        b"haraka_192f" => "SPHINCS+-Haraka-192f-robust",
        b"haraka_192s" => "SPHINCS+-Haraka-192s-robust",
        b"haraka_128f_simple" => "SPHINCS+-Haraka-128f-simple",
        b"haraka_128s_simple" => "SPHINCS+-Haraka-128s-simple",
        b"haraka_192f_simple" => "SPHINCS+-Haraka-192f-simple",
        b"haraka_192s_simple" => "SPHINCS+-Haraka-192s-simple",
        b"haraka_256f_simple" => "SPHINCS+-Haraka-256f-simple",
        b"haraka_256s_simple" => "SPHINCS+-Haraka-256s-simple",
    ),
    parameter_spec!(
        b"org/bouncycastle/pqc/jcajce/spec/FalconParameterSpec",
        &[Rule::new(symbols!(b"getName"), QUIET)],
        b"falcon_512" => "Falcon-512",
        b"falcon_1024" => "Falcon-1024",
    ),
    // RFC 8391 and the Bouncy Castle 1.82 factories for its parameter sets.
    parameter_spec!(
        b"org/bouncycastle/pqc/jcajce/spec/XMSSParameterSpec",
        &[Rule::new(symbols!(b"<init>"), Partial(&["XMSS"])), Rule::new(symbols!(b"getTreeDigest", b"getHeight"), QUIET)],
        b"SHA2_10_256" => "XMSS-SHA2_10_256",
        b"SHA2_16_256" => "XMSS-SHA2_16_256",
        b"SHA2_20_256" => "XMSS-SHA2_20_256",
        b"SHAKE_10_256" => "XMSS-SHAKE_10_256",
        b"SHAKE_16_256" => "XMSS-SHAKE_16_256",
        b"SHAKE_20_256" => "XMSS-SHAKE_20_256",
        b"SHA2_10_512" => "XMSS-SHA2_10_512",
        b"SHA2_16_512" => "XMSS-SHA2_16_512",
        b"SHA2_20_512" => "XMSS-SHA2_20_512",
        b"SHAKE_10_512" => "XMSS-SHAKE_10_512",
        b"SHAKE_16_512" => "XMSS-SHAKE_16_512",
        b"SHAKE_20_512" => "XMSS-SHAKE_20_512",
    ),
    parameter_spec!(
        b"org/bouncycastle/pqc/jcajce/spec/XMSSMTParameterSpec",
        &[Rule::new(symbols!(b"<init>"), Partial(&["XMSSMT"])), Rule::new(symbols!(b"getTreeDigest", b"getHeight", b"getLayers"), QUIET)],
        b"XMSSMT_SHA2_20d2_256" => "XMSSMT-SHA2_20/2_256",
        b"XMSSMT_SHA2_20d4_256" => "XMSSMT-SHA2_20/4_256",
        b"XMSSMT_SHA2_40d2_256" => "XMSSMT-SHA2_40/2_256",
        b"XMSSMT_SHA2_40d4_256" => "XMSSMT-SHA2_40/4_256",
        b"XMSSMT_SHA2_40d8_256" => "XMSSMT-SHA2_40/8_256",
        b"XMSSMT_SHA2_60d3_256" => "XMSSMT-SHA2_60/3_256",
        b"XMSSMT_SHA2_60d6_256" => "XMSSMT-SHA2_60/6_256",
        b"XMSSMT_SHA2_60d12_256" => "XMSSMT-SHA2_60/12_256",
        b"XMSSMT_SHA2_20d2_512" => "XMSSMT-SHA2_20/2_512",
        b"XMSSMT_SHA2_20d4_512" => "XMSSMT-SHA2_20/4_512",
        b"XMSSMT_SHA2_40d2_512" => "XMSSMT-SHA2_40/2_512",
        b"XMSSMT_SHA2_40d4_512" => "XMSSMT-SHA2_40/4_512",
        b"XMSSMT_SHA2_40d8_512" => "XMSSMT-SHA2_40/8_512",
        b"XMSSMT_SHA2_60d3_512" => "XMSSMT-SHA2_60/3_512",
        b"XMSSMT_SHA2_60d6_512" => "XMSSMT-SHA2_60/6_512",
        b"XMSSMT_SHA2_60d12_512" => "XMSSMT-SHA2_60/12_512",
        b"XMSSMT_SHAKE_20d2_256" => "XMSSMT-SHAKE_20/2_256",
        b"XMSSMT_SHAKE_20d4_256" => "XMSSMT-SHAKE_20/4_256",
        b"XMSSMT_SHAKE_40d2_256" => "XMSSMT-SHAKE_40/2_256",
        b"XMSSMT_SHAKE_40d4_256" => "XMSSMT-SHAKE_40/4_256",
        b"XMSSMT_SHAKE_40d8_256" => "XMSSMT-SHAKE_40/8_256",
        b"XMSSMT_SHAKE_60d3_256" => "XMSSMT-SHAKE_60/3_256",
        b"XMSSMT_SHAKE_60d6_256" => "XMSSMT-SHAKE_60/6_256",
        b"XMSSMT_SHAKE_60d12_256" => "XMSSMT-SHAKE_60/12_256",
        b"XMSSMT_SHAKE_20d2_512" => "XMSSMT-SHAKE_20/2_512",
        b"XMSSMT_SHAKE_20d4_512" => "XMSSMT-SHAKE_20/4_512",
        b"XMSSMT_SHAKE_40d2_512" => "XMSSMT-SHAKE_40/2_512",
        b"XMSSMT_SHAKE_40d4_512" => "XMSSMT-SHAKE_40/4_512",
        b"XMSSMT_SHAKE_40d8_512" => "XMSSMT-SHAKE_40/8_512",
        b"XMSSMT_SHAKE_60d3_512" => "XMSSMT-SHAKE_60/3_512",
        b"XMSSMT_SHAKE_60d6_512" => "XMSSMT-SHAKE_60/6_512",
        b"XMSSMT_SHAKE_60d12_512" => "XMSSMT-SHAKE_60/12_512",
    ),
    // RFC 8554. The constructors combine several arguments to choose a set.
    Class {
        owners: symbols!(b"org/bouncycastle/pqc/jcajce/spec/LMSKeyGenParameterSpec"),
        methods: &[Rule::new(symbols!(b"<init>"), Partial(&["LMS"]))],
        constants: &[],
    },
    Class {
        owners: symbols!(b"org/bouncycastle/pqc/jcajce/spec/LMSParameterSpec"),
        methods: &[Rule::new(symbols!(b"<init>"), Partial(&["LMS"]))],
        constants: &[],
    },
    Class {
        owners: symbols!(b"org/bouncycastle/pqc/jcajce/spec/LMSHSSKeyGenParameterSpec"),
        methods: &[Rule::new(symbols!(b"<init>"), Partial(&["HSS"]))],
        constants: &[],
    },
    Class {
        owners: symbols!(b"org/bouncycastle/pqc/jcajce/spec/LMSHSSParameterSpec"),
        methods: &[Rule::new(symbols!(b"<init>"), Partial(&["HSS"]))],
        constants: &[],
    },
    // Bouncy Castle 1.82, the named sets in each parameter specification.
    parameter_spec!(
        b"org/bouncycastle/pqc/jcajce/spec/HQCParameterSpec",
        &[Rule::new(symbols!(b"getName"), QUIET)],
        b"hqc128" => "HQC-128",
        b"hqc192" => "HQC-192",
        b"hqc256" => "HQC-256",
    ),
    parameter_spec!(
        b"org/bouncycastle/pqc/jcajce/spec/BIKEParameterSpec",
        &[Rule::new(symbols!(b"getName"), QUIET)],
        b"bike128" => "BIKE-128",
        b"bike192" => "BIKE-192",
        b"bike256" => "BIKE-256",
    ),
    parameter_spec!(
        b"org/bouncycastle/pqc/jcajce/spec/CMCEParameterSpec",
        &[Rule::new(symbols!(b"getName"), QUIET)],
        b"mceliece348864" => "Classic-McEliece-348864",
        b"mceliece348864f" => "Classic-McEliece-348864f",
        b"mceliece460896" => "Classic-McEliece-460896",
        b"mceliece460896f" => "Classic-McEliece-460896f",
        b"mceliece6688128" => "Classic-McEliece-6688128",
        b"mceliece6688128f" => "Classic-McEliece-6688128f",
        b"mceliece6960119" => "Classic-McEliece-6960119",
        b"mceliece6960119f" => "Classic-McEliece-6960119f",
        b"mceliece8192128" => "Classic-McEliece-8192128",
        b"mceliece8192128f" => "Classic-McEliece-8192128f",
    ),
    parameter_spec!(
        b"org/bouncycastle/pqc/jcajce/spec/FrodoParameterSpec",
        &[Rule::new(symbols!(b"getName"), QUIET)],
        b"frodokem640aes" => "FrodoKEM-640-AES",
        b"frodokem640shake" => "FrodoKEM-640-SHAKE",
        b"frodokem976aes" => "FrodoKEM-976-AES",
        b"frodokem976shake" => "FrodoKEM-976-SHAKE",
        b"frodokem1344aes" => "FrodoKEM-1344-AES",
        b"frodokem1344shake" => "FrodoKEM-1344-SHAKE",
    ),
    parameter_spec!(
        b"org/bouncycastle/pqc/jcajce/spec/SNTRUPrimeParameterSpec",
        &[Rule::new(symbols!(b"getName"), QUIET)],
        b"sntrup653" => "sntrup653",
        b"sntrup761" => "sntrup761",
        b"sntrup857" => "sntrup857",
        b"sntrup953" => "sntrup953",
        b"sntrup1013" => "sntrup1013",
        b"sntrup1277" => "sntrup1277",
    ),
    parameter_spec!(
        b"org/bouncycastle/pqc/jcajce/spec/NTRULPRimeParameterSpec",
        &[Rule::new(symbols!(b"getName"), QUIET)],
        b"ntrulpr653" => "ntrulpr653",
        b"ntrulpr761" => "ntrulpr761",
        b"ntrulpr857" => "ntrulpr857",
        b"ntrulpr953" => "ntrulpr953",
        b"ntrulpr1013" => "ntrulpr1013",
        b"ntrulpr1277" => "ntrulpr1277",
    ),
    // Bouncy Castle 1.77 lightweight submission implementations.
    operations!(
        b"org/bouncycastle/pqc/crypto/crystals/kyber/KyberKeyPairGenerator",
        "Kyber",
        [b"<init>", b"init"],
        b"generateKeyPair"
    ),
    operations!(
        b"org/bouncycastle/pqc/crypto/crystals/kyber/KyberKEMGenerator",
        "Kyber",
        [b"<init>"],
        b"generateEncapsulated"
    ),
    operations!(
        b"org/bouncycastle/pqc/crypto/crystals/kyber/KyberKEMExtractor",
        "Kyber",
        [b"<init>", b"getEncapsulationLength"],
        b"extractSecret"
    ),
    operations!(
        b"org/bouncycastle/pqc/crypto/crystals/dilithium/DilithiumKeyPairGenerator",
        "Dilithium",
        [b"<init>", b"init"],
        b"generateKeyPair"
    ),
    operations!(
        b"org/bouncycastle/pqc/crypto/crystals/dilithium/DilithiumSigner",
        "Dilithium",
        [b"<init>", b"init"],
        b"generateSignature",
        b"verifySignature"
    ),
    // Bouncy Castle 1.82 lightweight implementations under the pqc package.
    operations!(
        b"org/bouncycastle/pqc/crypto/bike/BIKEKeyPairGenerator",
        "BIKE",
        [b"<init>", b"init"],
        b"generateKeyPair"
    ),
    operations!(
        b"org/bouncycastle/pqc/crypto/bike/BIKEKEMGenerator",
        "BIKE",
        [b"<init>"],
        b"generateEncapsulated"
    ),
    operations!(
        b"org/bouncycastle/pqc/crypto/bike/BIKEKEMExtractor",
        "BIKE",
        [b"<init>", b"getEncapsulationLength"],
        b"extractSecret"
    ),
    operations!(
        b"org/bouncycastle/pqc/crypto/cmce/CMCEKeyPairGenerator",
        "Classic-McEliece",
        [b"<init>", b"init"],
        b"generateKeyPair"
    ),
    operations!(
        b"org/bouncycastle/pqc/crypto/cmce/CMCEKEMGenerator",
        "Classic-McEliece",
        [b"<init>"],
        b"generateEncapsulated"
    ),
    operations!(
        b"org/bouncycastle/pqc/crypto/cmce/CMCEKEMExtractor",
        "Classic-McEliece",
        [b"<init>", b"getEncapsulationLength"],
        b"extractSecret"
    ),
    operations!(
        b"org/bouncycastle/pqc/crypto/frodo/FrodoKeyPairGenerator",
        "FrodoKEM",
        [b"<init>", b"init"],
        b"generateKeyPair"
    ),
    operations!(
        b"org/bouncycastle/pqc/crypto/frodo/FrodoKEMGenerator",
        "FrodoKEM",
        [b"<init>"],
        b"generateEncapsulated"
    ),
    operations!(
        b"org/bouncycastle/pqc/crypto/frodo/FrodoKEMExtractor",
        "FrodoKEM",
        [b"<init>", b"getEncapsulationLength"],
        b"extractSecret"
    ),
    operations!(
        b"org/bouncycastle/pqc/crypto/hqc/HQCKeyPairGenerator",
        "HQC",
        [b"<init>", b"init"],
        b"generateKeyPair"
    ),
    operations!(
        b"org/bouncycastle/pqc/crypto/hqc/HQCKEMGenerator",
        "HQC",
        [b"<init>"],
        b"generateEncapsulated"
    ),
    operations!(
        b"org/bouncycastle/pqc/crypto/hqc/HQCKEMExtractor",
        "HQC",
        [b"<init>", b"getEncapsulationLength"],
        b"extractSecret"
    ),
    operations!(
        b"org/bouncycastle/pqc/crypto/ntruprime/NTRULPRimeKeyPairGenerator",
        "NTRU LPRime",
        [b"<init>", b"init"],
        b"generateKeyPair"
    ),
    operations!(
        b"org/bouncycastle/pqc/crypto/ntruprime/NTRULPRimeKEMGenerator",
        "NTRU LPRime",
        [b"<init>"],
        b"generateEncapsulated"
    ),
    operations!(
        b"org/bouncycastle/pqc/crypto/ntruprime/NTRULPRimeKEMExtractor",
        "NTRU LPRime",
        [b"<init>", b"getEncapsulationLength"],
        b"extractSecret"
    ),
    operations!(
        b"org/bouncycastle/pqc/crypto/falcon/FalconKeyPairGenerator",
        "Falcon",
        [b"<init>", b"init"],
        b"generateKeyPair"
    ),
    operations!(
        b"org/bouncycastle/pqc/crypto/falcon/FalconSigner",
        "Falcon",
        [b"<init>", b"init"],
        b"generateSignature",
        b"verifySignature"
    ),
    operations!(
        b"org/bouncycastle/pqc/crypto/lms/LMSKeyPairGenerator",
        "LMS",
        [b"<init>", b"init"],
        b"generateKeyPair"
    ),
    operations!(
        b"org/bouncycastle/pqc/crypto/lms/LMSSigner",
        "LMS",
        [b"<init>", b"init"],
        b"generateSignature",
        b"verifySignature"
    ),
    operations!(
        b"org/bouncycastle/pqc/crypto/lms/HSSKeyPairGenerator",
        "HSS",
        [b"<init>", b"init"],
        b"generateKeyPair"
    ),
    operations!(
        b"org/bouncycastle/pqc/crypto/lms/HSSSigner",
        "HSS",
        [b"<init>", b"init"],
        b"generateSignature",
        b"verifySignature"
    ),
    operations!(
        b"org/bouncycastle/pqc/crypto/xmss/XMSSKeyPairGenerator",
        "XMSS",
        [b"<init>", b"init"],
        b"generateKeyPair"
    ),
    Class {
        owners: symbols!(b"org/bouncycastle/pqc/crypto/xmss/XMSSSigner"),
        methods: &[
            Rule::new(
                symbols!(
                    b"<init>",
                    b"init",
                    b"getUpdatedPrivateKey",
                    b"getUsagesRemaining"
                ),
                QUIET,
            ),
            Rule::new(
                symbols!(b"generateSignature", b"verifySignature"),
                Algorithms(&["XMSS"]),
            ),
        ],
        constants: &[],
    },
    operations!(
        b"org/bouncycastle/pqc/crypto/xmss/XMSSMTKeyPairGenerator",
        "XMSSMT",
        [b"<init>", b"init"],
        b"generateKeyPair"
    ),
    Class {
        owners: symbols!(b"org/bouncycastle/pqc/crypto/xmss/XMSSMTSigner"),
        methods: &[
            Rule::new(
                symbols!(
                    b"<init>",
                    b"init",
                    b"getUpdatedPrivateKey",
                    b"getUsagesRemaining"
                ),
                QUIET,
            ),
            Rule::new(
                symbols!(b"generateSignature", b"verifySignature"),
                Algorithms(&["XMSSMT"]),
            ),
        ],
        constants: &[],
    },
    operations!(
        b"org/bouncycastle/pqc/crypto/sphincsplus/SPHINCSPlusKeyPairGenerator",
        "SPHINCS+",
        [b"<init>", b"init"],
        b"generateKeyPair"
    ),
    operations!(
        b"org/bouncycastle/pqc/crypto/sphincsplus/SPHINCSPlusSigner",
        "SPHINCS+",
        [b"<init>", b"init"],
        b"generateSignature",
        b"verifySignature"
    ),
    // AndroidX Security Crypto 1.1.0.
    Class {
        owners: symbols!(b"androidx/security/crypto/EncryptedFile$FileEncryptionScheme"),
        methods: &[],
        constants: &[Rule::new(
            symbols!(b"AES256_GCM_HKDF_4KB"),
            Algorithms(&["AES-GCM-256"]),
        )],
    },
    Class {
        owners: symbols!(b"androidx/security/crypto/MasterKey$KeyScheme"),
        methods: &[],
        constants: &[Rule::new(
            symbols!(b"AES256_GCM"),
            Algorithms(&["AES-GCM-256"]),
        )],
    },
    Class {
        owners: symbols!(b"androidx/security/crypto/MasterKeys"),
        methods: &[Rule::new(symbols!(b"getOrCreate"), QUIET)],
        constants: &[Rule::new(
            symbols!(b"AES256_GCM_SPEC"),
            Algorithms(&["AES-GCM-256"]),
        )],
    },
    Class {
        owners: &[MASTER_KEY],
        methods: &[Rule::new(
            symbols!(
                b"getKeyAlias",
                b"isKeyStoreBacked",
                b"isUserAuthenticationRequired",
                b"getUserAuthenticationValidityDurationSeconds",
                b"isStrongBoxBacked"
            ),
            QUIET,
        )],
        constants: &[Rule::new(symbols!(b"DEFAULT_MASTER_KEY_ALIAS"), QUIET)],
    },
    Class {
        owners: &[MASTER_KEY_BUILDER],
        methods: &[
            Rule::new(symbols!(b"<init>"), QUIET),
            Rule::new(
                symbols!(
                    b"setUserAuthenticationRequired",
                    b"setRequestStrongBoxBacked"
                ),
                QUIET,
            )
            .returning(MASTER_KEY_BUILDER),
            Rule::new(symbols!(b"setKeyScheme"), Token("A256GCM")).returning(MASTER_KEY_BUILDER),
            Rule::new(symbols!(b"setKeyGenParameterSpec"), Unknown).returning(MASTER_KEY_BUILDER),
            Rule::new(symbols!(b"build"), QUIET).returning(MASTER_KEY),
        ],
        constants: &[],
    },
    Class {
        owners: &[ENCRYPTED_FILE],
        methods: &[Rule::new(
            symbols!(b"openFileInput", b"openFileOutput"),
            Token("A256GCM"),
        )],
        constants: &[],
    },
    Class {
        owners: &[ENCRYPTED_FILE_BUILDER],
        methods: &[
            Rule::new(symbols!(b"<init>"), Token("A256GCM")),
            Rule::new(symbols!(b"setKeysetAlias", b"setKeysetPrefName"), QUIET)
                .returning(ENCRYPTED_FILE_BUILDER),
            Rule::new(symbols!(b"build"), QUIET).returning(ENCRYPTED_FILE),
        ],
        constants: &[],
    },
    // AndroidX Security Crypto KTX 1.1.0. Kotlin writes these facades for the wrappers.
    Class {
        owners: symbols!(b"androidx/security/crypto/MasterKeyKt"),
        methods: &[Rule::new(
            symbols!(b"MasterKey", b"MasterKey$default"),
            Token("A256GCM"),
        )
        .returning(MASTER_KEY)],
        constants: &[],
    },
    Class {
        owners: symbols!(b"androidx/security/crypto/EncryptedFileKt"),
        methods: &[Rule::new(
            symbols!(b"EncryptedFile", b"EncryptedFile$default"),
            Token("A256GCM"),
        )
        .returning(ENCRYPTED_FILE)],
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
    super::password::encoder(class).is_some()
        || is_accounted(class)
        || METHODS.iter().any(|(known, _)| *known == class)
}

pub(super) fn has_simple_class(name: &str) -> bool {
    METHODS
        .iter()
        .filter_map(|(class, _)| class.rsplit_once('/'))
        .any(|(_, simple)| simple == name)
}

/// Methods whose names can identify a use even when dispatch has no owner.
pub(super) fn has_call_name(method: &str) -> bool {
    [
        "org/apache/commons/codec/digest/DigestUtils",
        "org/apache/commons/codec/digest/HmacUtils",
        "com/google/common/hash/Hashing",
        "org/springframework/util/DigestUtils",
        super::GROOVY_ENCODING,
    ]
    .iter()
    .any(|class| by_call(class, method).is_some_and(|algorithms| !algorithms.is_empty()))
}

/// Whether this is a method of a known class that nobody has looked at.
pub(super) fn is_left(class: &str, method: &str) -> bool {
    if let Some(encoder) = super::password::encoder(class) {
        return !COMMON.contains(&method) && !encoder.uses(method) && !encoder.neutral(method);
    }
    if let Some(info) = class_info(class) {
        return !COMMON.contains(&method)
            && info
                .methods
                .iter()
                .find(|rule| matches(rule.symbols, method))
                .is_none_or(|rule| matches!(rule.uses, Unknown | Partial(_)));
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
    super::password::encoder(path).is_some()
        || super::password::argument_type(path)
        || super::password::bouncy(path).is_some()
        || super::password::argon2_builder().strip_suffix("$Builder") == Some(path)
        || is_accounted(path)
        || TOLD.iter().any(|told| match told.ends_with('/') {
            true => path.starts_with(told),
            false => {
                let rest = path.strip_prefix(told);
                rest.is_some_and(|rest| rest.is_empty() || rest.starts_with(['/', '$']))
            }
        })
}

pub(super) fn has_constants(class: &str) -> bool {
    super::password::argument_type(class)
        || class == super::password::argon2_builder()
        || CONSTANTS.contains(&class)
        || class_info(class).is_some_and(|info| !info.constants.is_empty())
}

pub(super) fn java_field_query(member: &str) -> bool {
    matches(
        symbols!(
            b"getField",
            b"getDeclaredField",
            b"getFields",
            b"getDeclaredFields"
        ),
        member,
    )
}

pub(super) fn kotlin_class_property(member: &str) -> bool {
    matches(symbols!(b"members", b"fields", b"declaredFields"), member)
}

pub(super) fn kotlin_field_extension(package: &str, member: &str) -> bool {
    matches(symbols!(b"kotlin/reflect/full"), package)
        && matches(
            symbols!(
                b"declaredMembers",
                b"memberProperties",
                b"declaredMemberProperties",
                b"staticProperties"
            ),
            member,
        )
}

pub(super) fn bytecode_field_query(owner: &str, member: &str) -> bool {
    if owner == "java/lang/Class" {
        return java_field_query(member);
    }
    (matches(
        symbols!(
            b"kotlin/reflect/KClass",
            b"kotlin/reflect/KDeclarationContainer"
        ),
        owner,
    ) && matches(symbols!(b"getMembers"), member))
        || (matches(symbols!(b"kotlin/reflect/full/KClasses"), owner)
            && matches(
                symbols!(
                    b"getDeclaredMembers",
                    b"getMemberProperties",
                    b"getDeclaredMemberProperties",
                    b"getStaticProperties"
                ),
                member,
            ))
}

pub(super) fn class_object_conversion(owner: &str, member: &str) -> bool {
    (matches(symbols!(b"kotlin/jvm/internal/Reflection"), owner)
        && matches(
            symbols!(b"getOrCreateKotlinClass", b"createKotlinClass"),
            member,
        ))
        || (matches(symbols!(b"kotlin/jvm/JvmClassMappingKt"), owner)
            && matches(
                symbols!(b"getJavaClass", b"getJavaObjectType", b"getKotlinClass"),
                member,
            ))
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
    if let Some(encoder) = super::password::encoder(class) {
        return (!encoder.neutral(method)).then(|| vec![encoder.algorithm()]);
    }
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
        super::GROOVY_ENCODING => match method {
            "md5" => all(&["MD5"]),
            "sha256" => all(&["SHA-256"]),
            _ => None,
        },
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
    use super::super::class::Class;
    use super::*;
    use crate::Budget;

    #[test]
    fn published_parameter_classes_agree_with_the_java_table() {
        for (bytes, owner, parameter_fields) in [
            (
                include_bytes!("../../../tests/corpus/published/java-newer-algorithms/FalconParameterSpec.class").as_slice(),
                "org/bouncycastle/pqc/jcajce/spec/FalconParameterSpec",
                &[("falcon_512", "Falcon-512"), ("falcon_1024", "Falcon-1024")][..],
            ),
            (
                include_bytes!("../../../tests/corpus/published/java-newer-algorithms/MasterKey$KeyScheme.class").as_slice(),
                "androidx/security/crypto/MasterKey$KeyScheme",
                &[("AES256_GCM", "AES-GCM-256")][..],
            ),
            (
                include_bytes!("../../../tests/corpus/published/java-newer-algorithms/EncryptedFile$FileEncryptionScheme.class").as_slice(),
                "androidx/security/crypto/EncryptedFile$FileEncryptionScheme",
                &[("AES256_GCM_HKDF_4KB", "AES-GCM-256")][..],
            ),
        ] {
            let budget = Budget::of(1 << 20);
            let class = Class::read(bytes, &budget).expect("published class");
            assert_eq!(class.name, owner);
            assert!(class.methods.iter().any(|method| method.code.is_some()));
            for &(field, expected) in parameter_fields {
                let member = class.fields.iter().find(|member| member.name == field).unwrap();
                assert!(member.is_static());
                let algorithms: Vec<_> = by_constant(class.name, member.name)
                    .into_iter()
                    .map(Algorithm::full_name)
                    .collect();
                assert_eq!(algorithms, [expected], "{owner}.{field}");
            }
        }
    }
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
