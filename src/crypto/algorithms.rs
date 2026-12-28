//! Algorithms by one name each, whatever a language calls them. Families and
//! primitives are the words of CycloneDX 1.7.

pub(crate) mod security_levels;

/// One algorithm or protocol. Two uses with the same name are the same thing.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, serde::Serialize)]
pub(crate) struct Algorithm {
    pub name: &'static str,
    /// `None` for a protocol or a generator outside cryptography.
    pub primitive: Option<&'static str>,
    pub family: Option<&'static str>,
    pub parameter: Option<&'static str>,
    pub mode: Option<&'static str>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub in_signature: bool,
}

impl<'de> serde::Deserialize<'de> for Algorithm {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use crate::wire::Label;
        #[derive(serde::Deserialize)]
        struct Saved {
            name: Label,
            primitive: Option<Label>,
            family: Option<Label>,
            parameter: Option<Label>,
            mode: Option<Label>,
            #[serde(default)]
            in_signature: bool,
        }
        let Saved {
            name,
            primitive,
            family,
            parameter,
            mode,
            in_signature,
        } = serde::Deserialize::deserialize(deserializer)?;
        Ok(Self {
            name: name.0,
            primitive: primitive.map(|one| one.0),
            family: family.map(|one| one.0),
            parameter: parameter.map(|one| one.0),
            mode: mode.map(|one| one.0),
            in_signature,
        })
    }
}

impl Algorithm {
    const fn new(
        name: &'static str,
        primitive: &'static str,
        family: Option<&'static str>,
        parameter: Option<&'static str>,
    ) -> Self {
        Self {
            name,
            primitive: Some(primitive),
            family,
            parameter,
            mode: None,
            in_signature: false,
        }
    }

    /// The same algorithm with a size or curve that was seen.
    pub(super) fn with(self, parameter: Option<&'static str>) -> Self {
        Self {
            parameter: self.parameter.or(parameter),
            ..self
        }
    }

    /// `RSA` with 2048 bits is `RSA-2048`; `SHA-256` says it already.
    pub(super) fn full_name(self) -> String {
        let mode = self.mode.map(str::to_ascii_uppercase);
        let name = match mode {
            Some(mode) if !self.name.contains(&mode) => format!("{}-{mode}", self.name),
            _ => self.name.to_owned(),
        };
        match self.parameter {
            Some(parameter) if !self.name.contains(parameter) => format!("{name}-{parameter}"),
            _ => name,
        }
    }

    /// The same cipher in a mode, by the name CycloneDX has for it.
    pub(super) fn in_mode(self, mode: &str) -> Self {
        // Known pairs have a name of their own.
        if let Some(own) = named(&format!("{}-{}", self.name, mode.to_ascii_uppercase())) {
            return own.with(self.parameter);
        }
        let mode = MODES.iter().find(|(_, known)| *known == mode);
        Self {
            mode: mode.map(|(_, known)| *known).or(self.mode),
            ..self
        }
    }

    /// What it can only be used for. A signature can be made or checked, and a
    /// cipher can go either way, so those have to be seen.
    pub(super) fn only_function(self) -> Option<&'static str> {
        match self.primitive? {
            "hash" => Some("digest"),
            "mac" => Some("tag"),
            "kdf" => Some("keyderive"),
            "drbg" => Some("generate"),
            _ => None,
        }
    }

    pub(super) fn is_generator(self) -> bool {
        matches!(self, MT19937 | MATH_RANDOM)
    }

    /// The caller or signature name identifies how this algorithm is used.
    pub(super) fn for_signature(self) -> Self {
        Self {
            in_signature: true,
            ..self
        }
    }

    pub(super) fn without_use(self) -> Self {
        Self {
            in_signature: false,
            ..self
        }
    }
}

pub(super) const MT19937: Algorithm = Algorithm {
    name: "MT19937",
    primitive: None,
    family: None,
    parameter: None,
    mode: None,
    in_signature: false,
};

pub(super) const MATH_RANDOM: Algorithm = Algorithm {
    name: "Math.random",
    ..MT19937
};

pub(super) const GENERATOR_NOTE: &str = "Its documentation says it is not for secrets.";

/// Combining values only preserves a generator when the other parts are fixed.
/// A result from a secure generator has a runtime value, so it is open here.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum GeneratorPart<T> {
    Fixed,
    From(T),
    Open,
}

impl<T: Copy + Eq> GeneratorPart<T> {
    pub(super) fn with(self, other: Self) -> Self {
        match (self, other) {
            (Self::Fixed, part) | (part, Self::Fixed) => part,
            (Self::From(a), Self::From(b)) if a == b => self,
            _ => Self::Open,
        }
    }

    pub(super) fn source(self) -> Option<T> {
        match self {
            Self::From(source) => Some(source),
            _ => None,
        }
    }
}

/// Keep the list to credential names and specific qualified names. A name is
/// considered only after the reader has resolved the source of the value.
pub(super) fn names_secret(name: &[u8], is_return: bool) -> bool {
    use crate::turned;

    const NAMES: &[&[u8]] = &[
        &turned(b"password"),
        &turned(b"token"),
        &turned(b"otp"),
        &turned(b"pin"),
        &turned(b"secret"),
        &turned(b"salt"),
        &turned(b"nonce"),
        &turned(b"iv"),
        &turned(b"resettoken"),
        &turned(b"authtoken"),
        &turned(b"accesstoken"),
        &turned(b"sessiontoken"),
        &turned(b"verificationcode"),
        &turned(b"recoverycode"),
        &turned(b"encryptionkey"),
        &turned(b"signingkey"),
        &turned(b"secretkey"),
        &turned(b"csrftoken"),
        &turned(b"apitoken"),
        &turned(b"apikey"),
        &turned(b"invitetoken"),
        &turned(b"verificationtoken"),
        &turned(b"temppassword"),
        &turned(b"temporarypassword"),
        &turned(b"newpassword"),
        &turned(b"userpassword"),
        &turned(b"defaultpassword"),
        &turned(b"passwordsalt"),
        &turned(b"otpcode"),
        &turned(b"pincode"),
        &turned(b"sessionkey"),
        &turned(b"jwtsecret"),
    ];
    const VERBS: &[&[u8]] = &[
        &turned(b"generate"),
        &turned(b"create"),
        &turned(b"make"),
        &turned(b"issue"),
        &turned(b"new"),
    ];
    if name.len() > 48 || !name.is_ascii() {
        return false;
    }
    let name = name.strip_prefix(b"$").unwrap_or(name);
    let mut folded = [0; 48];
    let mut len = 0;
    for byte in name.iter().filter(|&&byte| byte != b'_') {
        folded[len] = !byte.to_ascii_lowercase();
        len += 1;
    }
    let name = &folded[..len];
    let names = std::hint::black_box(NAMES);
    names.contains(&name)
        || is_return
            && std::hint::black_box(VERBS).iter().any(|verb| {
                name.strip_prefix(*verb)
                    .is_some_and(|rest| names.contains(&rest))
            })
}

pub(super) fn test_name(word: &[u8]) -> bool {
    const TEST: [u8; 4] = crate::turned(b"test");
    word.strip_prefix(&crate::mark(&TEST)).is_some_and(|rest| {
        rest.first()
            .is_none_or(|byte| *byte == b'_' || byte.is_ascii_uppercase())
    })
}

/// Name, primitive, family, parameter set.
type Row = (
    &'static str,
    &'static str,
    Option<&'static str>,
    Option<&'static str>,
);

const ALGORITHMS: &[Row] = &[
    ("3DES", "block-cipher", Some("3DES"), None),
    // What .NET calls MACTripleDES.
    ("3DES-MAC", "mac", Some("3DES"), None),
    ("AES", "block-cipher", Some("AES"), None),
    ("AES-CBC", "block-cipher", Some("AES"), None),
    ("AES-CCM", "ae", Some("AES"), None),
    ("AES-CFB", "block-cipher", Some("AES"), None),
    ("AES-CTR", "block-cipher", Some("AES"), None),
    ("AES-EAX", "ae", Some("AES"), None),
    ("AES-ECB", "block-cipher", Some("AES"), None),
    ("AES-EAX", "ae", Some("AES"), None),
    ("AES-GCM", "ae", Some("AES"), None),
    ("AES-GCM-SIV", "ae", Some("AES"), None),
    ("AES-KW", "key-wrap", Some("AES"), None),
    ("AES-OCB", "ae", Some("AES"), None),
    ("AES-OFB", "block-cipher", Some("AES"), None),
    ("AES-SIV", "ae", Some("AES"), None),
    ("AES-XTS", "block-cipher", Some("AES"), None),
    // CycloneDX has no family for it.
    ("ANSI X9.63 KDF", "kdf", None, None),
    ("ARIA", "block-cipher", Some("ARIA"), None),
    ("Argon2", "kdf", Some("Argon2"), None),
    // Which of them can't always be told.
    ("BLAKE2", "hash", Some("BLAKE2"), None),
    ("BLAKE2b", "hash", Some("BLAKE2"), None),
    ("BLAKE2b-160", "hash", Some("BLAKE2"), Some("160")),
    ("BLAKE2b-256", "hash", Some("BLAKE2"), Some("256")),
    ("BLAKE2b-384", "hash", Some("BLAKE2"), Some("384")),
    ("BLAKE2b-512", "hash", Some("BLAKE2"), Some("512")),
    ("BLAKE2s", "hash", Some("BLAKE2"), None),
    ("BLAKE2s-128", "hash", Some("BLAKE2"), Some("128")),
    ("BLAKE2s-160", "hash", Some("BLAKE2"), Some("160")),
    ("BLAKE2s-224", "hash", Some("BLAKE2"), Some("224")),
    ("BLAKE2s-256", "hash", Some("BLAKE2"), Some("256")),
    ("BLAKE3", "hash", Some("BLAKE3"), None),
    ("Blowfish", "block-cipher", Some("Blowfish"), None),
    ("CAST5", "block-cipher", Some("CAST5"), None),
    ("CMAC", "mac", Some("CMAC"), None),
    ("Camellia", "block-cipher", Some("CAMELLIA"), None),
    // With any number of rounds: random numbers are often made with fewer.
    ("ChaCha", "stream-cipher", Some("ChaCha"), None),
    ("ChaCha20", "stream-cipher", Some("ChaCha20"), None),
    ("ChaCha20-Poly1305", "ae", Some("ChaCha20"), None),
    // CycloneDX has no family for it.
    ("ConcatKDF", "kdf", None, None),
    ("DES", "block-cipher", Some("DES"), None),
    ("DH", "key-agree", Some("FFDH"), None),
    // Of Windows, which chooses the algorithms.
    ("DPAPI", "other", None, None),
    ("DRBG", "drbg", None, None),
    ("DSA", "signature", Some("DSA"), None),
    ("EC", "other", None, None),
    ("ECDH", "key-agree", Some("ECDH"), None),
    ("ECDSA", "signature", Some("ECDSA"), None),
    (
        "ECDSA-secp256k1",
        "signature",
        Some("ECDSA"),
        Some("secp256k1"),
    ),
    ("Ed25519", "signature", Some("EdDSA"), Some("Ed25519")),
    ("Ed448", "signature", Some("EdDSA"), Some("Ed448")),
    ("EdDSA", "signature", Some("EdDSA"), None),
    ("ElGamal", "pke", Some("ElGamal"), None),
    // Of OpenSSL, which CycloneDX has no family for.
    ("EVP_BytesToKey", "kdf", None, None),
    ("HKDF", "kdf", Some("HKDF"), None),
    ("HMAC", "mac", Some("HMAC"), None),
    ("HMAC-MD5", "mac", Some("HMAC"), Some("MD5")),
    ("HMAC-RIPEMD-160", "mac", Some("HMAC"), Some("RIPEMD-160")),
    ("HMAC-SHA-1", "mac", Some("HMAC"), Some("SHA-1")),
    ("HMAC-SHA-224", "mac", Some("HMAC"), Some("SHA-224")),
    ("HMAC-SHA-256", "mac", Some("HMAC"), Some("SHA-256")),
    ("HMAC-SHA-384", "mac", Some("HMAC"), Some("SHA-384")),
    ("HMAC-SHA-512", "mac", Some("HMAC"), Some("SHA-512")),
    ("HMAC-SHA3-256", "mac", Some("HMAC"), Some("SHA3-256")),
    ("HMAC-SHA3-384", "mac", Some("HMAC"), Some("SHA3-384")),
    ("HMAC-SHA3-512", "mac", Some("HMAC"), Some("SHA3-512")),
    ("HPKE", "combiner", Some("HPKE"), None),
    ("IDEA", "block-cipher", Some("IDEA"), None),
    ("KMAC128", "mac", None, Some("128")),
    ("KMAC256", "mac", None, Some("256")),
    ("MD2", "hash", Some("MD2"), None),
    ("MD4", "hash", Some("MD4"), None),
    ("MD5", "hash", Some("MD5"), None),
    ("ML-DSA", "signature", Some("ML-DSA"), None),
    ("ML-DSA-44", "signature", Some("ML-DSA"), Some("44")),
    ("ML-DSA-65", "signature", Some("ML-DSA"), Some("65")),
    ("ML-DSA-87", "signature", Some("ML-DSA"), Some("87")),
    ("ML-KEM", "kem", Some("ML-KEM"), None),
    ("ML-KEM-1024", "kem", Some("ML-KEM"), Some("1024")),
    ("ML-KEM-512", "kem", Some("ML-KEM"), Some("512")),
    ("ML-KEM-768", "kem", Some("ML-KEM"), Some("768")),
    ("PBES1", "other", Some("PBES1"), None),
    ("PBES2", "other", Some("PBES2"), None),
    ("PBKDF1", "kdf", Some("PBKDF1"), None),
    ("PBKDF2", "kdf", Some("PBKDF2"), None),
    ("Poly1305", "mac", Some("Poly1305"), None),
    ("RC2", "block-cipher", Some("RC2"), None),
    ("RC4", "stream-cipher", Some("RC4"), None),
    ("RIPEMD-128", "hash", Some("RIPEMD"), Some("128")),
    ("RIPEMD-160", "hash", Some("RIPEMD"), Some("160")),
    ("RIPEMD-256", "hash", Some("RIPEMD"), Some("256")),
    ("RIPEMD-320", "hash", Some("RIPEMD"), Some("320")),
    // A key alone doesn't say what it is for, and CycloneDX has no family for
    // that.
    ("RSA", "other", None, None),
    ("RSAES-OAEP", "pke", Some("RSAES-OAEP"), None),
    ("RSAES-PKCS1", "pke", Some("RSAES-PKCS1"), None),
    ("RSASSA-PKCS1", "signature", Some("RSASSA-PKCS1"), None),
    ("RSASSA-PSS", "signature", Some("RSASSA-PSS"), None),
    ("SEED", "block-cipher", Some("SEED"), None),
    ("SHA-1", "hash", Some("SHA-1"), None),
    ("SHA-224", "hash", Some("SHA-2"), Some("224")),
    ("SHA-256", "hash", Some("SHA-2"), Some("256")),
    ("SHA-384", "hash", Some("SHA-2"), Some("384")),
    ("SHA-512", "hash", Some("SHA-2"), Some("512")),
    ("SHA-512/224", "hash", Some("SHA-2"), Some("512/224")),
    ("SHA-512/256", "hash", Some("SHA-2"), Some("512/256")),
    ("SHA1PRNG", "drbg", None, None),
    // Which of them can't always be told.
    ("SHA-3", "hash", Some("SHA-3"), None),
    ("SHA3-224", "hash", Some("SHA-3"), Some("224")),
    ("SHA3-256", "hash", Some("SHA-3"), Some("256")),
    ("SHA3-384", "hash", Some("SHA-3"), Some("384")),
    ("SHA3-512", "hash", Some("SHA-3"), Some("512")),
    ("SHAKE128", "xof", Some("SHA-3"), Some("128")),
    ("SHAKE256", "xof", Some("SHA-3"), Some("256")),
    ("SP800-108", "kdf", Some("SP800-108"), None),
    ("cSHAKE128", "xof", Some("SHA-3"), Some("128")),
    ("cSHAKE256", "xof", Some("SHA-3"), Some("256")),
    ("SipHash", "mac", Some("SipHash"), None),
    ("SLH-DSA", "signature", Some("SLH-DSA"), None),
    ("SM2", "other", Some("SM2"), None),
    ("SM3", "hash", Some("SM3"), None),
    ("SM4", "block-cipher", Some("SM4"), None),
    ("Keccak-256", "hash", Some("SHA-3"), None),
    ("Serpent", "block-cipher", Some("Serpent"), None),
    ("CAST6", "block-cipher", Some("CAST6"), None),
    ("Kyber", "kem", Some("ML-KEM"), None),
    ("XSalsa20-Poly1305", "ae", Some("Salsa20"), None),
    ("Whirlpool", "hash", Some("Whirlpool"), None),
    ("Salsa20", "stream-cipher", Some("Salsa20"), None),
    ("Streamlined NTRU Prime", "kem", None, None),
    ("Tiger", "hash", None, None),
    ("Twofish", "block-cipher", Some("Twofish"), None),
    ("UMAC", "mac", Some("UMAC"), None),
    // A mode was seen, and the cipher in it couldn't be told.
    ("Unknown cipher", "block-cipher", None, None),
    ("X-Wing", "kem", None, None),
    ("X25519", "key-agree", Some("ECDH"), Some("X25519")),
    ("X448", "key-agree", Some("ECDH"), Some("X448")),
    ("XChaCha20-Poly1305", "ae", Some("ChaCha20"), None),
    // The first encryption of zip files, which is broken.
    ("ZipCrypto", "stream-cipher", None, None),
    ("bcrypt", "kdf", Some("bcrypt"), None),
    ("md5crypt", "kdf", Some("md5crypt"), None),
    ("sha256crypt", "kdf", Some("sha256crypt"), None),
    ("sha512crypt", "kdf", Some("sha512crypt"), None),
    ("yescrypt", "kdf", Some("yescrypt"), None),
    ("scrypt", "kdf", Some("scrypt"), None),
    // One half of the usual key exchange of SSH.
    ("sntrup761", "kem", None, None),
];

const MODES: &[(&str, &str)] = &[
    ("AES-CBC", "cbc"),
    ("AES-CCM", "ccm"),
    ("AES-CFB", "cfb"),
    ("AES-CTR", "ctr"),
    ("AES-ECB", "ecb"),
    ("AES-GCM", "gcm"),
    ("AES-OFB", "ofb"),
];

/// The catalog used to validate the selectors in a rules file.
pub(crate) fn rule_catalog() -> impl Iterator<Item = Algorithm> {
    ALGORITHMS
        .iter()
        .map(|&(name, primitive, family, parameter)| Algorithm {
            mode: mode_of(name),
            ..Algorithm::new(name, primitive, family, parameter)
        })
        .chain([tls(), ssh(), MT19937, MATH_RANDOM])
}

pub(crate) fn rule_curve(name: &str) -> bool {
    curve(name) == Some(name) || matches!(name, "X25519" | "X448" | "Ed25519" | "Ed448")
}

pub(super) fn tls() -> Algorithm {
    protocol("TLS")
}

pub(super) fn ssh() -> Algorithm {
    protocol("SSH")
}

pub(super) fn ffdhe(group: &'static str) -> Option<Algorithm> {
    security_levels::ffdhe_strength(group)?;
    Some(named("DH")?.with(Some(group)))
}

fn protocol(name: &'static str) -> Algorithm {
    Algorithm {
        name,
        primitive: None,
        family: None,
        parameter: None,
        mode: None,
        in_signature: false,
    }
}

/// The algorithm with exactly this name.
pub(super) fn named(name: &str) -> Option<Algorithm> {
    let (name, primitive, family, parameter) = *ALGORITHMS.iter().find(|row| row.0 == name)?;
    Some(Algorithm {
        mode: mode_of(name),
        ..Algorithm::new(name, primitive, family, parameter)
    })
}

fn mode_of(name: &str) -> Option<&'static str> {
    MODES
        .iter()
        .find(|(of, _)| *of == name)
        .map(|(_, mode)| *mode)
}

/// The key sizes that are in use.
pub(super) fn size(bits: i32) -> Option<&'static str> {
    const SIZES: &[&str] = &[
        "56", "112", "128", "160", "168", "192", "224", "256", "384", "512", "521", "768", "1024",
        "1536", "2048", "2432", "3072", "3200", "4096", "6144", "7680", "8192", "15360", "16384",
    ];
    let bits = bits.to_string();
    SIZES.iter().find(|size| **size == bits).copied()
}

/// A curve by any of its names.
pub(super) fn curve(name: &str) -> Option<&'static str> {
    Some(
        match name.to_ascii_lowercase().replace(['-', '_'], "").as_str() {
            "secp192r1" | "nistp192" | "p192" | "prime192v1" => "P-192",
            "secp224r1" | "nistp224" | "p224" => "P-224",
            "secp256r1" | "nistp256" | "p256" | "prime256v1" => "P-256",
            "secp384r1" | "nistp384" | "p384" => "P-384",
            "secp521r1" | "nistp521" | "p521" => "P-521",
            "secp256k1" => "secp256k1",
            "brainpoolp160r1" => "brainpoolP160r1",
            "brainpoolp160t1" => "brainpoolP160t1",
            "brainpoolp192r1" => "brainpoolP192r1",
            "brainpoolp192t1" => "brainpoolP192t1",
            "brainpoolp224r1" => "brainpoolP224r1",
            "brainpoolp224t1" => "brainpoolP224t1",
            "brainpoolp256r1" => "brainpoolP256r1",
            "brainpoolp256t1" => "brainpoolP256t1",
            "brainpoolp320r1" => "brainpoolP320r1",
            "brainpoolp320t1" => "brainpoolP320t1",
            "brainpoolp384r1" => "brainpoolP384r1",
            "brainpoolp384t1" => "brainpoolP384t1",
            "brainpoolp512r1" => "brainpoolP512r1",
            "brainpoolp512t1" => "brainpoolP512t1",
            _ => return super::material::curve(name),
        },
    )
}

/// A hash by the many ways to write it: `SHA256`, `sha-256`, `SHA3_256`.
pub(super) fn hash(name: &str) -> Option<Algorithm> {
    let plain: String = name
        .chars()
        .filter(|c| !matches!(c, '-' | '_' | '/' | '.'))
        .collect::<String>()
        .to_ascii_uppercase();
    named(match plain.as_str() {
        "MD2" => "MD2",
        "MD4" => "MD4",
        "MD5" => "MD5",
        "SHA" | "SHA1" => "SHA-1",
        "SHA224" => "SHA-224",
        "SHA256" => "SHA-256",
        "SHA384" => "SHA-384",
        "SHA512" => "SHA-512",
        "SHA512224" => "SHA-512/224",
        "SHA512256" => "SHA-512/256",
        "SHA3224" => "SHA3-224",
        "SHA3256" => "SHA3-256",
        "SHA3384" => "SHA3-384",
        "SHA3512" => "SHA3-512",
        "SHAKE128" => "SHAKE128",
        "SHAKE256" => "SHAKE256",
        "BLAKE2B" => "BLAKE2b",
        "BLAKE2B160" => "BLAKE2b-160",
        "BLAKE2B256" => "BLAKE2b-256",
        "BLAKE2B384" => "BLAKE2b-384",
        "BLAKE2B512" => "BLAKE2b-512",
        "BLAKE2S" => "BLAKE2s",
        "BLAKE2S128" => "BLAKE2s-128",
        "BLAKE2S160" => "BLAKE2s-160",
        "BLAKE2S224" => "BLAKE2s-224",
        "BLAKE2S256" => "BLAKE2s-256",
        "RIPEMD128" | "RMD128" => "RIPEMD-128",
        "RIPEMD160" | "RMD160" => "RIPEMD-160",
        "RIPEMD256" | "RMD256" => "RIPEMD-256",
        "RIPEMD320" | "RMD320" => "RIPEMD-320",
        "SM3" => "SM3",
        "TIGER" => "Tiger",
        "WHIRLPOOL" => "Whirlpool",
        _ => return None,
    })
}

/// The names of JSON Web Tokens, from RFC 7518 and those after it.
pub(super) fn token(name: &str) -> Vec<Algorithm> {
    let with = |name: &str, detail: &str| {
        let detail = curve(detail).or_else(|| detail.parse().ok().and_then(size));
        named(name).map(|algorithm| algorithm.with(detail))
    };
    let plain = |name| named(name);
    let all = match name {
        "HS256" => [hmac("SHA256"), None],
        "HS384" => [hmac("SHA384"), None],
        "HS512" => [hmac("SHA512"), None],
        "RS256" => [plain("RSASSA-PKCS1"), plain("SHA-256")],
        "RS384" => [plain("RSASSA-PKCS1"), plain("SHA-384")],
        "RS512" => [plain("RSASSA-PKCS1"), plain("SHA-512")],
        "PS256" => [plain("RSASSA-PSS"), plain("SHA-256")],
        "PS384" => [plain("RSASSA-PSS"), plain("SHA-384")],
        "PS512" => [plain("RSASSA-PSS"), plain("SHA-512")],
        "ES256" => [with("ECDSA", "P-256"), plain("SHA-256")],
        "ES256K" => [plain("ECDSA-secp256k1"), plain("SHA-256")],
        "ES384" => [with("ECDSA", "P-384"), plain("SHA-384")],
        "ES512" => [with("ECDSA", "P-521"), plain("SHA-512")],
        "EdDSA" => [plain("EdDSA"), None],
        "Ed25519" | "Ed448" => [plain(name), None],
        "XC20P" => [plain("XChaCha20-Poly1305"), None],
        "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87" => [plain(name), None],
        "RSA1_5" => [plain("RSAES-PKCS1"), None],
        "RSA-OAEP" | "RSA-OAEP-256" | "RSA-OAEP-384" | "RSA-OAEP-512" => {
            [plain("RSAES-OAEP"), None]
        }
        "ECDH-ES" => [plain("ECDH"), None],
        "ECDH-ES+A128KW" => [plain("ECDH"), with("AES-KW", "128")],
        "ECDH-ES+A192KW" => [plain("ECDH"), with("AES-KW", "192")],
        "ECDH-ES+A256KW" => [plain("ECDH"), with("AES-KW", "256")],
        "A128KW" => [with("AES-KW", "128"), None],
        "A192KW" => [with("AES-KW", "192"), None],
        "A256KW" => [with("AES-KW", "256"), None],
        "A128GCM" | "A128GCMKW" => [with("AES-GCM", "128"), None],
        "A192GCM" | "A192GCMKW" => [with("AES-GCM", "192"), None],
        "A256GCM" | "A256GCMKW" => [with("AES-GCM", "256"), None],
        "A128CBC-HS256" => [with("AES-CBC", "128"), hmac("SHA256")],
        "A192CBC-HS384" => [with("AES-CBC", "192"), hmac("SHA384")],
        "A256CBC-HS512" => [with("AES-CBC", "256"), hmac("SHA512")],
        "PBES2-HS256+A128KW" => [plain("PBKDF2"), with("AES-KW", "128")],
        "PBES2-HS384+A192KW" => [plain("PBKDF2"), with("AES-KW", "192")],
        "PBES2-HS512+A256KW" => [plain("PBKDF2"), with("AES-KW", "256")],
        _ => [None, None],
    };
    all.into_iter().flatten().collect()
}

/// HMAC with this hash, by any spelling of the hash. An HMAC with a hash that
/// has no row is still an HMAC.
pub(super) fn hmac(hashed: &str) -> Option<Algorithm> {
    let hash = hash(hashed.trim_start_matches('-'))?;
    named(&format!("HMAC-{}", hash.name)).or_else(|| named("HMAC"))
}

/// The classes of Tink that are made for one algorithm.
pub(super) fn tink(class: &str) -> Option<(Algorithm, Option<&'static str>)> {
    let name = match class {
        "AesCmac" | "PrfAesCmac" => "CMAC",
        "AesCtrJceCipher" | "AesCtrHmacAeadKeyManager" | "AesCtrHmacStreaming" => "AES-CTR",
        "AesEaxJce" | "AesEaxKeyManager" => "AES-EAX",
        "AesGcmJce" | "AesGcmHkdfStreaming" | "AesGcmKeyManager" | "AesGcmParameters" => "AES-GCM",
        "AesGcmSiv" | "AesGcmSivKeyManager" => "AES-GCM-SIV",
        "AesSiv" | "AesSivKeyManager" => "AES-SIV",
        "ChaCha20Poly1305" | "ChaCha20Poly1305KeyManager" => "ChaCha20-Poly1305",
        "EcdsaSignJce" | "EcdsaVerifyJce" | "EcdsaSignKeyManager" => "ECDSA",
        "Ed25519Sign" | "Ed25519Verify" | "Ed25519PrivateKeyManager" => "Ed25519",
        "Hkdf" | "HkdfPrfKeyManager" => "HKDF",
        "HmacKeyManager" | "PrfHmacJce" => "HMAC",
        "HpkePrivateKeyManager" | "HpkeParameters" => "HPKE",
        "RsaSsaPkcs1SignJce" | "RsaSsaPkcs1VerifyJce" => "RSASSA-PKCS1",
        "RsaSsaPssSignJce" | "RsaSsaPssVerifyJce" => "RSASSA-PSS",
        "X25519" => "X25519",
        "XChaCha20Poly1305" | "XChaCha20Poly1305KeyManager" => "XChaCha20-Poly1305",
        _ => return None,
    };
    Some((named(name)?, None))
}

/// The classes of Bouncy Castle, which has the same ones for Java and .NET.
/// `None` for one that names no algorithm, such as a key or a padding.
pub(super) fn bouncy_castle(class: &str) -> Option<(Algorithm, Option<&'static str>)> {
    let class = class.to_ascii_lowercase();
    if let Some(name) = class.strip_suffix("digest") {
        return hash(name).map(|hash| (hash, None));
    }
    let (name, function) = match class.as_str() {
        "aesengine" | "aeslightengine" | "aesfastengine" | "aesutilities" => ("AES", None),
        "ariaengine" => ("ARIA", None),
        "blowfishengine" => ("Blowfish", None),
        "camelliaengine" => ("Camellia", None),
        "cast5engine" => ("CAST5", None),
        "chacha7539engine" | "chachaengine" => ("ChaCha20", None),
        "chacha20poly1305" => ("ChaCha20-Poly1305", None),
        "desengine" => ("DES", None),
        "desedeengine" | "desedeengine2" => ("3DES", None),
        "ideaengine" => ("IDEA", None),
        "rc2engine" => ("RC2", None),
        "rc4engine" => ("RC4", None),
        "salsa20engine" => ("Salsa20", None),
        "seedengine" => ("SEED", None),
        "sm4engine" => ("SM4", None),
        "twofishengine" => ("Twofish", None),
        "rsaengine" | "rsablindedengine" => ("RSA", None),
        "rsakeypairgenerator" => ("RSA", Some("keygen")),
        "oaepencoding" => ("RSAES-OAEP", None),
        "pkcs1encoding" => ("RSAES-PKCS1", None),
        "psssigner" => ("RSASSA-PSS", None),
        "rsadigestsigner" => ("RSASSA-PKCS1", None),
        "dsasigner" => ("DSA", None),
        "ecdsasigner" => ("ECDSA", None),
        "ed25519signer" => ("Ed25519", None),
        "ed448signer" => ("Ed448", None),
        "eckeypairgenerator" => ("EC", Some("keygen")),
        "ecdhbasicagreement" | "ecdhcbasicagreement" => ("ECDH", Some("keyderive")),
        "x25519agreement" => ("X25519", Some("keyderive")),
        "x448agreement" => ("X448", Some("keyderive")),
        "dhbasicagreement" | "dhagreement" => ("DH", Some("keyderive")),
        "elgamalengine" => ("ElGamal", None),
        "hmac" => ("HMAC", None),
        "cmac" => ("CMAC", None),
        "poly1305" => ("Poly1305", None),
        "hkdfbytesgenerator" => ("HKDF", None),
        "pkcs5s2parametersgenerator" => ("PBKDF2", None),
        "argon2bytesgenerator" => ("Argon2", None),
        "bcrypt" | "openbsdbcrypt" => ("bcrypt", None),
        "scrypt" => ("scrypt", None),
        "mlkemgenerator" => ("ML-KEM", Some("encapsulate")),
        "mlkemextractor" => ("ML-KEM", Some("decapsulate")),
        "mlkemkeypairgenerator" => ("ML-KEM", Some("keygen")),
        "mldsasigner" => ("ML-DSA", None),
        "mldsakeypairgenerator" => ("ML-DSA", Some("keygen")),
        "slhdsasigner" => ("SLH-DSA", None),
        "sntruprimekemgenerator" => ("Streamlined NTRU Prime", Some("encapsulate")),
        "sntruprimekemextractor" => ("Streamlined NTRU Prime", Some("decapsulate")),
        "sntruprimekeypairgenerator" => ("Streamlined NTRU Prime", Some("keygen")),
        _ => return None,
    };
    Some((named(name)?, function))
}
