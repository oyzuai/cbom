//! Versioned third-party .NET APIs shared by the source and assembly readers.
use super::super::{
    library_meanings::{matches, reveal, Class, Meaning, Rule},
    Cryptography,
};
use crate::turned;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::LazyLock,
};

macro_rules! names {
    ($($name:literal),+ $(,)?) => { &[$(&turned($name)),+] };
}

macro_rules! rule {
    ($algorithm:literal; $($member:literal),+ $(,)?) => {
        Rule::new(names![$($member),+], Meaning::Algorithms(&[$algorithm]))
    };
    (?; $($member:literal),+ $(,)?) => {
        Rule::new(names![$($member),+], Meaning::Unknown)
    };
}

macro_rules! class {
    ($owners:expr, $methods:expr) => {
        Class {
            owners: $owners,
            methods: $methods,
            constants: &[],
        }
    };
    ($owners:expr, $methods:expr, $constants:expr) => {
        Class {
            owners: $owners,
            methods: $methods,
            constants: $constants,
        }
    };
}

const BUILDER: &[u8] = &turned(b"JWT.Builder.JwtBuilder");
const BLAKE3: &[u8] = &turned(b"Blake3.Hasher");

const CLASSES: &[Class] = &[
    class!(
        names![
            b"Amazon.KeyManagementService.AmazonKeyManagementServiceClient",
            b"Amazon.KeyManagementService.IAmazonKeyManagementService"
        ],
        &[
            rule!(?; b"EncryptAsync", b"DecryptAsync", b"SignAsync", b"VerifyAsync",
                 b"GenerateDataKeyAsync", b"GenerateMacAsync", b"VerifyMacAsync"),
        ]
    ),
    class!(
        names![b"Azure.Security.KeyVault.Keys.Cryptography.CryptographyClient"],
        &[
            rule!(?; b"Encrypt", b"EncryptAsync", b"Decrypt", b"DecryptAsync",
                 b"Sign", b"SignAsync", b"SignData", b"SignDataAsync", b"Verify", b"VerifyAsync",
                 b"WrapKey", b"WrapKeyAsync", b"UnwrapKey", b"UnwrapKeyAsync"),
        ]
    ),
    class!(
        names![b"BCrypt.Net.BCrypt"],
        &[
            rule!("bcrypt"; b"HashPassword", b"Verify", b"EnhancedHashPassword", b"EnhancedVerify",
                       b"ValidateAndUpgradeHash"),
        ]
    ),
    class!(
        names![b"Blake3.Hasher"],
        &[
            rule!("BLAKE3"; b"Hash", b"Update", b"UpdateWithJoin", b"Finalize"),
            rule!("BLAKE3"; b"New", b"NewKeyed", b"NewDeriveKey").returning(BLAKE3),
            Rule::new(names![b"Dispose", b"Reset"], Meaning::Algorithms(&[])),
        ]
    ),
    class!(
        names![b"CryptSharp.Crypter"],
        &[rule!(?; b"Crypt", b"CheckPassword", b"GetCrypter"),]
    ),
    class!(
        names![b"CryptSharp.Utility.SCrypt"],
        &[rule!("scrypt"; b"ComputeDerivedKey", b"GetEffectivePbkdf2Salt", b"GetStream")]
    ),
    class!(
        names![b"CryptSharp.Utility.Pbkdf2"],
        &[rule!("PBKDF2"; b".ctor", b"ComputeDerivedKey", b"Read")]
    ),
    class!(
        names![b"Isopoh.Cryptography.Argon2.Argon2"],
        &[rule!("Argon2"; b".ctor", b"Hash", b"Verify"),]
    ),
    class!(
        names![b"JWT.Algorithms.HMACSHA256Algorithm"],
        &[rule!("HMAC-SHA-256"; b".ctor", b"Sign"),]
    ),
    class!(
        names![b"JWT.Algorithms.HMACSHA384Algorithm"],
        &[rule!("HMAC-SHA-384"; b".ctor", b"Sign"),]
    ),
    class!(
        names![b"JWT.Algorithms.HMACSHA512Algorithm"],
        &[rule!("HMAC-SHA-512"; b".ctor", b"Sign"),]
    ),
    class!(
        names![b"JWT.Builder.JwtBuilder"],
        &[
            Rule::new(
                names![
                    b".ctor",
                    b"Create",
                    b"AddClaim",
                    b"AddClaims",
                    b"AddHeader",
                    b"WithSecret",
                    b"MustVerifySignature",
                    b"WithVerifySignature"
                ],
                Meaning::Algorithms(&[]),
            )
            .returning(BUILDER),
            rule!(?; b"WithAlgorithm", b"WithAlgorithmFactory").returning(BUILDER),
            rule!(?; b"Encode", b"Decode"),
        ]
    ),
    class!(
        names![b"Jose.JWT"],
        &[rule!(?; b"Encode", b"EncodeBytes", b"Decode", b"DecodeBytes", b"Verify", b"Decrypt"),]
    ),
    class!(
        names![b"Jose.JwsAlgorithm"],
        &[],
        &[
            Rule::new(names![b"HS256"], Meaning::Token("HS256")),
            Rule::new(names![b"HS384"], Meaning::Token("HS384")),
            Rule::new(names![b"HS512"], Meaning::Token("HS512")),
            Rule::new(names![b"RS256"], Meaning::Token("RS256")),
            Rule::new(names![b"PS256"], Meaning::Token("PS256")),
            Rule::new(names![b"ES256"], Meaning::Token("ES256")),
        ]
    ),
    class!(
        names![
            b"Konscious.Security.Cryptography.Argon2",
            b"Konscious.Security.Cryptography.Argon2d",
            b"Konscious.Security.Cryptography.Argon2i",
            b"Konscious.Security.Cryptography.Argon2id"
        ],
        &[rule!("Argon2"; b".ctor", b"GetBytes", b"GetBytesAsync"),]
    ),
    class!(
        names![b"Microsoft.AspNetCore.Cryptography.KeyDerivation.KeyDerivation"],
        &[rule!("PBKDF2"; b"Pbkdf2"),]
    ),
    class!(
        names![b"Microsoft.AspNetCore.Cryptography.KeyDerivation.KeyDerivationPrf"],
        &[],
        &[
            rule!("HMAC-SHA-1"; b"HMACSHA1"),
            rule!("HMAC-SHA-256"; b"HMACSHA256"),
            rule!("HMAC-SHA-512"; b"HMACSHA512"),
        ]
    ),
    class!(
        names![
            b"Microsoft.AspNetCore.DataProtection.IDataProtector",
            b"Microsoft.AspNetCore.DataProtection.DataProtectionCommonExtensions"
        ],
        &[rule!(?; b"Protect", b"Unprotect", b"CreateProtector"),]
    ),
    class!(
        names![b"Microsoft.Extensions.DependencyInjection.JwtBearerExtensions"],
        &[rule!(?; b"AddJwtBearer"),]
    ),
    class!(
        names![
            b"Microsoft.IdentityModel.JsonWebTokens.JsonWebTokenHandler",
            b"System.IdentityModel.Tokens.Jwt.JwtSecurityTokenHandler"
        ],
        &[
            rule!(?; b"CreateToken", b"CreateEncodedJwt", b"CreateJwtSecurityToken",
                 b"WriteToken", b"ValidateToken", b"ValidateTokenAsync"),
            Rule::new(names![b".ctor"], Meaning::Algorithms(&[])),
        ]
    ),
    class!(
        names![
            b"Microsoft.IdentityModel.Tokens.SigningCredentials",
            b"Microsoft.IdentityModel.Tokens.EncryptingCredentials"
        ],
        &[rule!(?; b".ctor"),]
    ),
    class!(
        names![b"Microsoft.IdentityModel.Tokens.SecurityAlgorithms"],
        &[],
        &[
            rule!("HMAC-SHA-256"; b"HmacSha256", b"HmacSha256Signature"),
            rule!("HMAC-SHA-384"; b"HmacSha384", b"HmacSha384Signature"),
            rule!("HMAC-SHA-512"; b"HmacSha512", b"HmacSha512Signature"),
            Rule::new(
                names![b"RsaSha256", b"RsaSha256Signature"],
                Meaning::Token("RS256")
            ),
            Rule::new(
                names![b"RsaSha384", b"RsaSha384Signature"],
                Meaning::Token("RS384")
            ),
            Rule::new(
                names![b"RsaSha512", b"RsaSha512Signature"],
                Meaning::Token("RS512")
            ),
            Rule::new(
                names![b"RsaSsaPssSha256", b"RsaSsaPssSha256Signature"],
                Meaning::Token("PS256")
            ),
            Rule::new(
                names![b"RsaSsaPssSha384", b"RsaSsaPssSha384Signature"],
                Meaning::Token("PS384")
            ),
            Rule::new(
                names![b"RsaSsaPssSha512", b"RsaSsaPssSha512Signature"],
                Meaning::Token("PS512")
            ),
            Rule::new(names![b"EcdsaSha256"], Meaning::Token("ES256")),
            Rule::new(names![b"EcdsaSha384"], Meaning::Token("ES384")),
            Rule::new(names![b"EcdsaSha512"], Meaning::Token("ES512")),
            Rule::new(names![b"Aes128Gcm"], Meaning::Token("A128GCM")),
            Rule::new(names![b"Aes192Gcm"], Meaning::Token("A192GCM")),
            Rule::new(names![b"Aes256Gcm"], Meaning::Token("A256GCM")),
        ]
    ),
    class!(
        names![
            b"MimeKit.Cryptography.OpenPgpContext",
            b"MimeKit.Cryptography.SecureMimeContext"
        ],
        &[rule!(?; b"Encrypt", b"Decrypt", b"Sign", b"SignAndEncrypt", b"Verify"),]
    ),
    class!(
        names![b"NSec.Cryptography.HashAlgorithm"],
        &[],
        &[
            rule!("BLAKE2b"; b"Blake2b_256", b"Blake2b_512"),
            rule!("SHA-256"; b"Sha256"),
            rule!("SHA-512"; b"Sha512"),
            rule!("SHA-512 (truncated to 256 bits)"; b"Sha512_256"),
        ]
    ),
    class!(
        names![b"NSec.Cryptography.KeyAgreementAlgorithm"],
        &[],
        &[rule!("X25519"; b"X25519"),]
    ),
    class!(
        names![b"NSec.Cryptography.SignatureAlgorithm"],
        &[],
        &[rule!("Ed25519"; b"Ed25519"),]
    ),
    class!(
        names![b"NSec.Cryptography.MacAlgorithm"],
        &[],
        &[
            rule!("HMAC-SHA-256"; b"HmacSha256"),
            rule!("HMAC-SHA-512"; b"HmacSha512"),
        ]
    ),
    class!(
        names![b"NSec.Cryptography.PasswordBasedKeyDerivationAlgorithm"],
        &[rule!("scrypt"; b"Scrypt"),]
    ),
    class!(
        names![b"Org.BouncyCastle.Crypto.Digests.Sha256Digest"],
        &[rule!("SHA-256"; b".ctor", b"Update", b"BlockUpdate", b"DoFinal"),]
    ),
    class!(
        names![b"Org.BouncyCastle.Crypto.Engines.AesWrapEngine"],
        &[rule!("AES-KW"; b".ctor", b"Wrap", b"Unwrap"),]
    ),
    class!(
        names![
            b"Org.BouncyCastle.Security.CipherUtilities",
            b"Org.BouncyCastle.Security.DigestUtilities",
            b"Org.BouncyCastle.Security.SignerUtilities"
        ],
        &[rule!(?; b"GetCipher", b"GetDigest", b"GetSigner"),]
    ),
    class!(
        names![
            b"Renci.SshNet.BaseClient",
            b"Renci.SshNet.SshClient",
            b"Renci.SshNet.SftpClient",
            b"Renci.SshNet.ScpClient"
        ],
        &[
            rule!("SSH"; b"Connect", b"ConnectAsync"),
            Rule::new(
                names![b".ctor", b"Dispose", b"Disconnect"],
                Meaning::Algorithms(&[])
            ),
        ]
    ),
    class!(
        names![b"Scrypt.ScryptEncoder"],
        &[
            rule!("scrypt"; b"Encode", b"Compare"),
            Rule::new(names![b".ctor"], Meaning::Algorithms(&[])),
        ]
    ),
    class!(
        names![b"Sodium.CryptoHash"],
        &[
            rule!("SHA-256"; b"Sha256"),
            rule!("SHA-512"; b"Sha512", b"Hash"),
        ]
    ),
    class!(
        names![b"Sodium.OneTimeAuth"],
        &[rule!("Poly1305"; b"Sign", b"Verify"),]
    ),
    class!(
        names![b"Sodium.PasswordHash"],
        &[
            rule!("Argon2"; b"ArgonHashBinary", b"ArgonHashString", b"ArgonHashStringVerify"),
            rule!("scrypt"; b"ScryptHashBinary", b"ScryptHashString", b"ScryptHashStringVerify"),
        ]
    ),
    class!(
        names![b"Sodium.PublicKeyAuth"],
        &[
            rule!("Ed25519"; b"Sign", b"SignDetached", b"Verify", b"VerifyDetached",
                         b"GenerateKeyPair"),
        ]
    ),
    class!(
        names![b"Sodium.SecretBox"],
        &[rule!("XSalsa20-Poly1305"; b"Create", b"CreateDetached", b"Open", b"OpenDetached"),]
    ),
    class!(
        names![b"Sodium.SecretAeadXChaCha20Poly1305"],
        &[rule!("XChaCha20-Poly1305"; b"Encrypt", b"Decrypt"),]
    ),
];

/// Includes libraries whose API is too broad or too old to assign a meaning yet.
const PREFIXES: &[&[u8]] = names![
    b"Amazon.KeyManagementService",
    b"Azure.Security.KeyVault",
    b"BCrypt.Net",
    b"Blake3",
    b"CryptSharp",
    b"HashLib",
    b"Isopoh.Cryptography",
    b"JWT",
    b"Jose",
    b"Konscious.Security.Cryptography",
    b"Microsoft.AspNetCore.Authentication.JwtBearer",
    b"Microsoft.AspNetCore.Cryptography",
    b"Microsoft.AspNetCore.DataProtection",
    b"Microsoft.Extensions.DependencyInjection.JwtBearerExtensions",
    b"Microsoft.IdentityModel.JsonWebTokens",
    b"Microsoft.IdentityModel.Tokens",
    b"MimeKit.Cryptography",
    b"NSec.Cryptography",
    b"Org.BouncyCastle",
    b"Renci.SshNet",
    b"Scrypt",
    b"Sodium",
    b"System.IdentityModel.Tokens",
];

pub(super) struct Owner {
    pub path: &'static str,
    pub space: &'static str,
    pub name: &'static str,
    pub class: &'static Class,
}

static OWNERS: LazyLock<Vec<Owner>> = LazyLock::new(|| {
    CLASSES
        .iter()
        .flat_map(|class| {
            class.owners.iter().map(|owner| {
                let path = text(owner);
                let (space, name) = path.rsplit_once('.').expect("a namespace and type");
                Owner {
                    path,
                    space,
                    name,
                    class,
                }
            })
        })
        .collect()
});

static BY_NAME: LazyLock<HashMap<(&str, &str), &Class>> = LazyLock::new(|| {
    owners()
        .map(|owner| ((owner.space, owner.name), owner.class))
        .collect()
});

static SPACES: LazyLock<Vec<&str>> = LazyLock::new(|| PREFIXES.iter().map(|p| text(p)).collect());

static TELLING: LazyLock<HashSet<&str>> = LazyLock::new(|| {
    SPACES
        .iter()
        .map(|path| path.rsplit('.').next().unwrap())
        .filter(|name| !matches!(*name, "Net" | "Tokens"))
        .collect()
});

pub(super) fn text(turned: &[u8]) -> &'static str {
    Box::leak(reveal(turned).into_boxed_str())
}

pub(super) fn owners() -> impl Iterator<Item = &'static Owner> {
    OWNERS.iter()
}

pub(super) fn spaces() -> impl Iterator<Item = &'static str> {
    SPACES.iter().copied()
}

pub(super) fn call_names() -> impl Iterator<Item = &'static str> {
    const NAMES: &[&[u8]] = names![
        b"HashPassword",
        b"EnhancedHashPassword",
        b"ValidateAndUpgradeHash",
        b"Pbkdf2",
        b"AddJwtBearer",
        b"ArgonHashString",
        b"ScryptHashString",
    ];
    NAMES.iter().map(|name| text(name))
}

pub(super) fn known(path: &str) -> bool {
    catalog(path).is_some()
}

pub(super) fn catalog(path: &str) -> Option<&'static str> {
    spaces().find(|prefix| {
        path == *prefix
            || path
                .strip_prefix(*prefix)
                .is_some_and(|tail| tail.starts_with('.'))
    })
}

#[derive(Default)]
pub(super) struct Gaps(BTreeMap<&'static str, String>);

impl Gaps {
    pub fn add(&mut self, library: &'static str, reason: impl FnOnce() -> String) {
        self.0.entry(library).or_insert_with(reason);
    }

    pub fn report(self, into: &mut Cryptography, path: &str) {
        for reason in self.0.into_values() {
            into.missed(path, reason);
        }
    }
}

pub(super) fn class(space: &str, kind: &str) -> Option<&'static Class> {
    BY_NAME.get(&(space, kind)).copied()
}

pub(super) fn meaning(class: &Class, name: &str) -> Option<Meaning> {
    let method = class
        .methods
        .iter()
        .find(|rule| matches(rule.symbols, name));
    let name = name.strip_prefix("get_").unwrap_or(name);
    method
        .or_else(|| {
            class
                .constants
                .iter()
                .find(|rule| matches(rule.symbols, name))
        })
        .map(|rule| rule.uses)
}

pub(super) fn is_telling(name: &str) -> bool {
    TELLING.contains(name) || keyword(name)
}

fn keyword(name: &str) -> bool {
    const KEYWORDS: &[&[u8]] = names![
        b"crypto",
        b"cryptography",
        b"bcrypt",
        b"scrypt",
        b"argon2",
        b"jwt",
        b"jose"
    ];
    KEYWORDS.iter().any(|word| {
        name.len() == word.len()
            && std::hint::black_box(*word)
                .iter()
                .zip(name.bytes())
                .all(|(byte, letter)| !byte == letter.to_ascii_lowercase())
    })
}

pub(super) fn unlisted(path: &str) -> bool {
    let mut parts = path.split('.');
    let first = parts.next().unwrap_or("");
    !matches!(first, "System" | "Internal") && (keyword(first) || parts.any(keyword))
}

pub(super) fn reason(path: &str) -> String {
    if known(path) {
        format!("uses {path}, whose cryptography is not known")
    } else {
        format!("uses an unknown cryptography library: {path}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_dotnet_owner_belongs_to_a_known_library() {
        for owner in owners() {
            assert!(known(owner.path), "{}", owner.path);
            for rule in owner.class.methods.iter().chain(owner.class.constants) {
                rule.uses.algorithms();
            }
        }
    }
}
