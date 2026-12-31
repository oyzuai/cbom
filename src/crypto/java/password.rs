//! Work parameters at typed Spring Security calls.

use super::{named, Algorithm, Cryptography, Occurrence, WorkValue};
use crate::crypto::WorkParameters;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Encoder {
    Bcrypt,
    Pbkdf2,
    Scrypt,
    Argon2,
}

macro_rules! matches_class {
    ($owner:expr, $class:literal) => {{
        static CLASS: [u8; $class.len()] = crate::turned($class);
        $owner.as_bytes() == crate::mark(&CLASS)
    }};
}

macro_rules! matches_spring {
    ($owner:expr, $class:literal) => {{
        static CLASS: [u8; $class.len()] = crate::turned($class);
        $owner
            .as_bytes()
            .strip_suffix(crate::mark(&CLASS).as_slice())
            .is_some_and(|prefix| prefix.is_empty() || prefix.ends_with(b"/"))
    }};
}

pub(super) fn encoder(owner: &str) -> Option<Encoder> {
    if matches_spring!(
        owner,
        b"org/springframework/security/crypto/bcrypt/BCryptPasswordEncoder"
    ) {
        Some(Encoder::Bcrypt)
    } else if matches_spring!(
        owner,
        b"org/springframework/security/crypto/password/Pbkdf2PasswordEncoder"
    ) {
        Some(Encoder::Pbkdf2)
    } else if matches_spring!(
        owner,
        b"org/springframework/security/crypto/scrypt/SCryptPasswordEncoder"
    ) {
        Some(Encoder::Scrypt)
    } else if matches_spring!(
        owner,
        b"org/springframework/security/crypto/argon2/Argon2PasswordEncoder"
    ) {
        Some(Encoder::Argon2)
    } else {
        None
    }
}

pub(super) fn pbkdf2_preset(method: &str) -> Option<(&'static str, u64)> {
    match method {
        "defaultsForSpringSecurity_v5_5" => Some(("SHA-1", 185000)),
        "defaultsForSpringSecurity_v5_8" => Some(("SHA-256", 310000)),
        _ => None,
    }
}

const API: &str = "https://docs.spring.io/spring-security/site/docs/6.4.2/api/index-all.html";
const BCRYPT_API: &str = "https://docs.spring.io/spring-security/site/docs/6.4.2/api/org/springframework/security/crypto/bcrypt/BCryptPasswordEncoder.html";
fn version(owner: &str) -> bool {
    matches_spring!(
        owner,
        b"org/springframework/security/crypto/bcrypt/BCryptPasswordEncoder$BCryptVersion"
    )
}

fn prf(owner: &str) -> bool {
    matches_spring!(owner, b"org/springframework/security/crypto/password/Pbkdf2PasswordEncoder$SecretKeyFactoryAlgorithm")
}

pub(super) fn argument_type(owner: &str) -> bool {
    version(owner) || prf(owner)
}

#[derive(Clone, Copy, Default)]
pub(super) struct Argument {
    pub number: Option<i32>,
    pub integer: bool,
    pub bcrypt_version: bool,
    pub random: bool,
    pub digest: Option<&'static str>,
}

impl Argument {
    pub(super) fn typed(owner: &str, field: &str) -> Self {
        Self {
            bcrypt_version: version(owner),
            random: owner == "java/security/SecureRandom",
            digest: prf(owner).then(|| digest(field)).flatten(),
            ..Self::default()
        }
    }
}

fn digest(field: &str) -> Option<&'static str> {
    Some(match field {
        "PBKDF2WithHmacSHA1" => "SHA-1",
        "PBKDF2WithHmacSHA256" => "SHA-256",
        "PBKDF2WithHmacSHA512" => "SHA-512",
        _ => return None,
    })
}

impl Encoder {
    pub(super) fn algorithm(self) -> Algorithm {
        named(match self {
            Self::Bcrypt => "bcrypt",
            Self::Pbkdf2 => "PBKDF2",
            Self::Scrypt => "scrypt",
            Self::Argon2 => "Argon2",
        })
        .expect("Spring password algorithm")
    }

    pub(super) fn configures(self, method: &str) -> bool {
        method == "<init>" || method.starts_with("defaultsForSpringSecurity_")
    }

    pub(super) fn uses(self, method: &str) -> bool {
        self.configures(method)
            || matches!(method, "encode" | "matches" | "upgradeEncoding")
            || self == Self::Pbkdf2 && method == "setAlgorithm"
    }

    pub(super) fn neutral(self, method: &str) -> bool {
        self == Self::Pbkdf2 && method == "setEncodeHashAsBase64"
    }

    pub(super) fn constructor(self, types: &[&str]) -> bool {
        let object = |descriptor: &str, matches: fn(&str) -> bool| {
            descriptor
                .strip_prefix('L')
                .and_then(|kind| kind.strip_suffix(';'))
                .is_some_and(matches)
        };
        match (self, types) {
            (_, []) => true,
            (Self::Bcrypt, ["I"] | ["I", "Ljava/security/SecureRandom;"]) => true,
            (
                Self::Bcrypt,
                [kind]
                | [kind, "I" | "Ljava/security/SecureRandom;"]
                | [kind, "I", "Ljava/security/SecureRandom;"],
            ) => object(kind, version),
            (
                Self::Pbkdf2,
                ["Ljava/lang/CharSequence;"]
                | ["Ljava/lang/CharSequence;", "I"]
                | ["Ljava/lang/CharSequence;", "I", "I"]
                | ["Ljava/lang/CharSequence;", "I", "I", "I"],
            ) => true,
            (Self::Pbkdf2, ["Ljava/lang/CharSequence;", "I", "I", kind]) => object(kind, prf),
            (Self::Argon2 | Self::Scrypt, ["I", "I", "I", "I", "I"]) => true,
            _ => false,
        }
    }

    pub(super) fn unrecognized(self, into: &mut Cryptography, at: Occurrence) {
        into.missed(
            &at.location,
            "uses a Spring password encoder in an unknown form",
        );
        into.found(self.algorithm(), None, at);
    }

    pub(super) fn reads(
        self,
        into: &mut Cryptography,
        method: &str,
        count: usize,
        argument: impl Fn(usize) -> Argument,
        mutable_prf: bool,
        at: Occurrence,
    ) {
        let number = |index| WorkValue::number(argument(index).number.map(i64::from));
        let default = |value| WorkValue::DocumentedDefault(value, API);
        let bcrypt = WorkValue::DocumentedDefault(10, BCRYPT_API);
        let iterations = |count| -> WorkParameters { Box::new([("iterations", count)]) };
        let cost = |count| -> WorkParameters { Box::new([("cost", count)]) };
        let scrypt = |n, r, p| -> WorkParameters { Box::new([("n", n), ("r", r), ("p", p)]) };
        let argon = |t, m, p| -> WorkParameters {
            Box::new([("passes", t), ("memory-kib", m), ("lanes", p)])
        };
        let default_applies = WorkValue::Default;
        let (digest, work) = match (self, method, count) {
            (Self::Bcrypt, "<init>", 0) => (None, cost(bcrypt)),
            (Self::Bcrypt, "<init>", 1..=3) => {
                let first = argument(0);
                let second = argument(1);
                let strength = if count == 3
                    || first.bcrypt_version && (second.integer || second.number.is_some())
                {
                    second.number
                } else if first.integer || first.number.is_some() {
                    first.number
                } else {
                    None
                };
                let omitted = strength == Some(-1)
                    || first.bcrypt_version && (count == 1 || count == 2 && second.random);
                (
                    None,
                    cost(if omitted {
                        bcrypt
                    } else {
                        WorkValue::number(strength.map(i64::from))
                    }),
                )
            }
            (Self::Pbkdf2, "<init>", 0..=2) => (None, iterations(default_applies)),
            (Self::Pbkdf2, "<init>", 3) => (None, iterations(number(1))),
            (Self::Pbkdf2, "<init>", 4) => {
                let last = argument(3);
                let digest = if last.integer || last.number.is_some() {
                    Some("SHA-1")
                } else {
                    last.digest
                };
                (digest, iterations(number(2)))
            }
            (Self::Pbkdf2, preset, 0) => {
                let Some((digest, rounds)) = pbkdf2_preset(preset) else {
                    self.unrecognized(into, at);
                    return;
                };
                (Some(digest), iterations(default(rounds)))
            }
            (Self::Scrypt, "<init>", 0) => (
                None,
                scrypt(default_applies, default_applies, default_applies),
            ),
            (Self::Scrypt, "<init>", 5) => (None, scrypt(number(0), number(1), number(2))),
            (Self::Scrypt, "defaultsForSpringSecurity_v4_1", 0) => {
                (None, scrypt(default(16384), default(8), default(1)))
            }
            (Self::Scrypt, "defaultsForSpringSecurity_v5_8", 0) => {
                (None, scrypt(default(65536), default(8), default(1)))
            }
            (Self::Argon2, "<init>", 0) => (
                None,
                argon(default_applies, default_applies, default_applies),
            ),
            (Self::Argon2, "<init>", 5) => (None, argon(number(4), number(3), number(2))),
            (Self::Argon2, "defaultsForSpringSecurity_v5_2", 0) => {
                (None, argon(default(3), default(4096), default(1)))
            }
            (Self::Argon2, "defaultsForSpringSecurity_v5_8", 0) => {
                (None, argon(default(2), default(16384), default(1)))
            }
            _ => {
                self.unrecognized(into, at);
                return;
            }
        };
        let digest = if mutable_prf { None } else { digest };
        into.found_with_work(self.algorithm().with(digest), None, at, work);
    }
}

#[derive(Clone, Copy)]
pub(super) enum Bouncy {
    Pbkdf2,
    Scrypt,
    Argon2,
}

pub(super) fn bouncy(owner: &str) -> Option<Bouncy> {
    if matches_class!(
        owner,
        b"org/bouncycastle/crypto/generators/PKCS5S2ParametersGenerator"
    ) {
        Some(Bouncy::Pbkdf2)
    } else if matches_class!(owner, b"org/bouncycastle/crypto/generators/SCrypt") {
        Some(Bouncy::Scrypt)
    } else if owner == argon2_builder() {
        Some(Bouncy::Argon2)
    } else {
        None
    }
}

pub(super) fn argon2_builder() -> &'static str {
    const NAME: &[u8] = b"org/bouncycastle/crypto/params/Argon2Parameters$Builder";
    static MARK: [u8; NAME.len()] =
        crate::turned(b"org/bouncycastle/crypto/params/Argon2Parameters$Builder");
    static CLASS: std::sync::OnceLock<[u8; NAME.len()]> = std::sync::OnceLock::new();
    std::str::from_utf8(CLASS.get_or_init(|| crate::mark(&MARK))).expect("a Java class name")
}

impl Bouncy {
    pub(super) fn parameters(self, method: &str) -> bool {
        match self {
            Self::Pbkdf2 => method == "init",
            Self::Scrypt => method == "generate",
            Self::Argon2 => !matches!(
                method,
                "<init>"
                    | "build"
                    | "withSalt"
                    | "withSecret"
                    | "withAdditional"
                    | "withVersion"
                    | "withCharToByteConverter"
                    | "clear"
            ),
        }
    }

    pub(super) fn reads(
        self,
        into: &mut Cryptography,
        method: &str,
        count: usize,
        number: impl Fn(usize) -> Option<i32>,
        at: Occurrence,
    ) {
        let work = |index| WorkValue::number(number(index).map(i64::from));
        let (algorithm, parameters): (Encoder, WorkParameters) = match (self, method, count) {
            (Self::Pbkdf2, "init", 3) => (Encoder::Pbkdf2, Box::new([("iterations", work(2))])),
            (Self::Scrypt, "generate", 6) => (
                Encoder::Scrypt,
                Box::new([("n", work(2)), ("r", work(3)), ("p", work(4))]),
            ),
            (Self::Argon2, "withIterations", 1) => {
                (Encoder::Argon2, Box::new([("passes", work(0))]))
            }
            (Self::Argon2, "withParallelism", 1) => {
                (Encoder::Argon2, Box::new([("lanes", work(0))]))
            }
            (Self::Argon2, "withMemoryAsKB", 1) => {
                (Encoder::Argon2, Box::new([("memory-kib", work(0))]))
            }
            (Self::Argon2, "withMemoryPowOfTwo", 1) => {
                let kib = number(0)
                    .and_then(|power| u32::try_from(power).ok())
                    .filter(|power| *power < 31)
                    .map(|power| 1_i64 << power);
                (
                    Encoder::Argon2,
                    Box::new([("memory-kib", WorkValue::number(kib))]),
                )
            }
            _ => {
                into.missed(
                    &at.location,
                    "uses a Bouncy Castle password generator in an unknown form",
                );
                return;
            }
        };
        into.found_with_work(algorithm.algorithm(), None, at, parameters);
    }
}
