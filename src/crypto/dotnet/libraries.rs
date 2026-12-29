//! Versioned third-party .NET APIs shared by the source and assembly readers.
use super::super::{
    algorithms::{hash, named, token, Algorithm},
    java::names,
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

macro_rules! jwa {
    ($id:literal; $($member:literal),+ $(,)?) => {
        Rule::new(names![$($member),+], Meaning::Token($id))
    };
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
        names![b"BCrypt.Net.HashType"],
        &[],
        &[
            rule!("SHA-256"; b"SHA256"),
            rule!("SHA-384"; b"SHA384"),
            rule!("SHA-512"; b"SHA512"),
            Rule::new(names![b"None"], Meaning::Algorithms(&[]))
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
        names![b"JWT.Algorithms.RS256Algorithm"],
        &[Rule::new(
            names![b".ctor", b"Sign", b"Verify"],
            Meaning::Algorithms(&["RSASSA-PKCS1", "SHA-256"])
        )]
    ),
    class!(
        names![b"JWT.Algorithms.RS384Algorithm"],
        &[Rule::new(
            names![b".ctor", b"Sign", b"Verify"],
            Meaning::Algorithms(&["RSASSA-PKCS1", "SHA-384"])
        )]
    ),
    class!(
        names![b"JWT.Algorithms.RS512Algorithm"],
        &[Rule::new(
            names![b".ctor", b"Sign", b"Verify"],
            Meaning::Algorithms(&["RSASSA-PKCS1", "SHA-512"])
        )]
    ),
    class!(
        names![b"JWT.Algorithms.ES256Algorithm"],
        &[Rule::new(
            names![b".ctor", b"Sign", b"Verify"],
            Meaning::Algorithms(&["ECDSA", "SHA-256"])
        )]
    ),
    class!(
        names![b"JWT.Algorithms.ES384Algorithm"],
        &[Rule::new(
            names![b".ctor", b"Sign", b"Verify"],
            Meaning::Algorithms(&["ECDSA", "SHA-384"])
        )]
    ),
    class!(
        names![b"JWT.Algorithms.ES512Algorithm"],
        &[Rule::new(
            names![b".ctor", b"Sign", b"Verify"],
            Meaning::Algorithms(&["ECDSA", "SHA-512"])
        )]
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
            jwa!("RS384"; b"RS384"),
            jwa!("RS512"; b"RS512"),
            jwa!("PS384"; b"PS384"),
            jwa!("PS512"; b"PS512"),
            jwa!("ES384"; b"ES384"),
            jwa!("ES512"; b"ES512"),
        ]
    ),
    class!(
        names![b"Jose.JweAlgorithm"],
        &[],
        &[
            jwa!("RSA1_5"; b"RSA1_5"),
            jwa!("RSA-OAEP"; b"RSA_OAEP"),
            jwa!("RSA-OAEP-256"; b"RSA_OAEP_256"),
            jwa!("RSA-OAEP-384"; b"RSA_OAEP_384"),
            jwa!("RSA-OAEP-512"; b"RSA_OAEP_512"),
            jwa!("A128KW"; b"A128KW"),
            jwa!("A192KW"; b"A192KW"),
            jwa!("A256KW"; b"A256KW"),
            jwa!("ECDH-ES"; b"ECDH_ES"),
            jwa!("ECDH-ES+A128KW"; b"ECDH_ES_A128KW"),
            jwa!("ECDH-ES+A192KW"; b"ECDH_ES_A192KW"),
            jwa!("ECDH-ES+A256KW"; b"ECDH_ES_A256KW"),
            jwa!("PBES2-HS256+A128KW"; b"PBES2_HS256_A128KW"),
            jwa!("PBES2-HS384+A192KW"; b"PBES2_HS384_A192KW"),
            jwa!("PBES2-HS512+A256KW"; b"PBES2_HS512_A256KW"),
            jwa!("A128GCMKW"; b"A128GCMKW"),
            jwa!("A192GCMKW"; b"A192GCMKW"),
            jwa!("A256GCMKW"; b"A256GCMKW"),
            Rule::new(names![b"DIR"], Meaning::Algorithms(&[]))
        ]
    ),
    class!(
        names![b"Jose.JweEncryption"],
        &[],
        &[
            jwa!("A128CBC-HS256"; b"A128CBC_HS256"),
            jwa!("A192CBC-HS384"; b"A192CBC_HS384"),
            jwa!("A256CBC-HS512"; b"A256CBC_HS512"),
            jwa!("A128GCM"; b"A128GCM"),
            jwa!("A192GCM"; b"A192GCM"),
            jwa!("A256GCM"; b"A256GCM")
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
            jwa!("HS256"; b"HmacSha256"),
            jwa!("HS384"; b"HmacSha384"),
            jwa!("HS512"; b"HmacSha512"),
            rule!("HMAC-SHA-256"; b"HmacSha256Signature"),
            rule!("HMAC-SHA-384"; b"HmacSha384Signature"),
            rule!("HMAC-SHA-512"; b"HmacSha512Signature"),
            Rule::new(
                names![b"EcdsaSha256Signature"],
                Meaning::Algorithms(&["ECDSA", "SHA-256"])
            ),
            Rule::new(
                names![b"EcdsaSha384Signature"],
                Meaning::Algorithms(&["ECDSA", "SHA-384"])
            ),
            Rule::new(
                names![b"EcdsaSha512Signature"],
                Meaning::Algorithms(&["ECDSA", "SHA-512"])
            ),
            rule!("SHA-256"; b"Sha256", b"Sha256Digest"),
            rule!("SHA-384"; b"Sha384", b"Sha384Digest"),
            rule!("SHA-512"; b"Sha512", b"Sha512Digest"),
            rule!("RIPEMD-160"; b"Ripemd160Digest"),
            jwa!("A128KW"; b"Aes128KW", b"Aes128KeyWrap"),
            jwa!("A192KW"; b"Aes192KW", b"Aes192KeyWrap"),
            jwa!("A256KW"; b"Aes256KW", b"Aes256KeyWrap"),
            jwa!("RSA1_5"; b"RsaPKCS1", b"RsaV15KeyWrap"),
            jwa!("RSA-OAEP"; b"RsaOAEP", b"RsaOaepKeyWrap"),
            jwa!("A128CBC-HS256"; b"Aes128CbcHmacSha256"),
            jwa!("A192CBC-HS384"; b"Aes192CbcHmacSha384"),
            jwa!("A256CBC-HS512"; b"Aes256CbcHmacSha512"),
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
        names![b"Microsoft.IdentityModel.Tokens.EpochTime"],
        &[Rule::new(
            names![b"GetIntDate", b"DateTime"],
            Meaning::Algorithms(&[])
        )],
        &[Rule::new(names![b"UnixEpoch"], Meaning::Algorithms(&[]))]
    ),
    class!(
        names![b"Microsoft.IdentityModel.Tokens.Base64UrlEncoder"],
        &[Rule::new(
            names![b"Encode", b"Decode", b"DecodeBytes"],
            Meaning::Algorithms(&[])
        )]
    ),
    class!(
        names![b"Microsoft.IdentityModel.Tokens.ValidatedToken"],
        &[Rule::new(
            names![b".ctor", b"Log"],
            Meaning::Algorithms(&[])
        )],
        &[Rule::new(
            names![b"Claims", b"ClaimsIdentity"],
            Meaning::Algorithms(&[])
        )]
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
        &[
            rule!("Ed25519"; b"Ed25519"),
            rule!("Ed25519ph"; b"Ed25519ph")
        ]
    ),
    class!(
        names![b"NSec.Cryptography.MacAlgorithm"],
        &[],
        &[
            rule!("HMAC-SHA-256"; b"HmacSha256"),
            rule!("HMAC-SHA-512"; b"HmacSha512"),
            rule!("HMAC-SHA-256 (truncated to 128 bits)"; b"HmacSha256_128"),
            rule!("HMAC-SHA-512 (truncated to 256 bits)"; b"HmacSha512_256"),
            rule!("BLAKE2b-MAC"; b"Blake2b_128", b"Blake2b_256", b"Blake2b_512"),
        ]
    ),
    class!(
        names![b"NSec.Cryptography.PasswordBasedKeyDerivationAlgorithm"],
        &[rule!("scrypt"; b"Scrypt"), rule!("Argon2id"; b"Argon2id")]
    ),
    class!(
        names![b"NSec.Cryptography.AeadAlgorithm"],
        &[],
        &[
            jwa!("A256GCM"; b"Aes256Gcm"),
            rule!("AEGIS-128L"; b"Aegis128L"),
            rule!("AEGIS-256"; b"Aegis256"),
            rule!("ChaCha20-Poly1305"; b"ChaCha20Poly1305"),
            rule!("XChaCha20-Poly1305"; b"XChaCha20Poly1305")
        ]
    ),
    class!(
        names![b"NSec.Cryptography.KeyDerivationAlgorithm"],
        &[],
        &[
            rule!("HKDF-SHA-256"; b"HkdfSha256"),
            rule!("HKDF-SHA-512"; b"HkdfSha512")
        ]
    ),
    class!(
        names![b"NSec.Cryptography.Ed25519ph"],
        &[rule!("Ed25519ph"; b".ctor", b"Sign", b"Verify")]
    ),
    class!(
        names![b"NSec.Cryptography.Blake2bMac"],
        &[rule!("BLAKE2b-MAC"; b".ctor", b"Mac", b"Verify")]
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
            b"Org.BouncyCastle.Security.GeneratorUtilities",
            b"Org.BouncyCastle.Security.MacUtilities",
            b"Org.BouncyCastle.Security.SignerUtilities"
        ],
        &[rule!(
            ?;
            b"GetCipher",
            b"GetDigest",
            b"GetKeyGenerator",
            b"GetKeyPairGenerator",
            b"GetMac",
            b"GetSigner"
        ),]
    ),
    class!(
        names![b"Org.BouncyCastle.Math.EC.ECFieldElement"],
        &[],
        &[Rule::new(
            names![b"FieldName", b"FieldSize", b"IsOne", b"IsZero"],
            Meaning::Algorithms(&[])
        )]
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
    class!(
        names![b"Sodium.SealedPublicKeyBox"],
        &[Rule::new(
            names![b"Create", b"Open"],
            Meaning::Algorithms(&["X25519", "XSalsa20-Poly1305", "BLAKE2b"])
        )]
    ),
    class!(
        names![b"Sodium.PublicKeyBox"],
        &[
            Rule::new(
                names![b"Create", b"CreateDetached", b"Open", b"OpenDetached"],
                Meaning::Algorithms(&["X25519", "XSalsa20-Poly1305"])
            ),
            rule!("X25519"; b"GenerateKeyPair", b"GenerateSeededKeyPair")
        ]
    ),
    class!(
        names![b"Sodium.GenericHash"],
        &[rule!("BLAKE2b"; b"Hash", b"HashSaltPersonal")]
    ),
    class!(
        names![b"Sodium.SecretKeyAuth"],
        &[
            rule!("HMAC-SHA-512 (truncated to 256 bits)"; b"Sign", b"Verify"),
            rule!("HMAC-SHA-256"; b"SignHmacSha256", b"VerifyHmacSha256"),
            rule!("HMAC-SHA-512"; b"SignHmacSha512", b"VerifyHmacSha512")
        ]
    ),
    class!(
        names![b"Sodium.StreamEncryption"],
        &[
            rule!("XSalsa20"; b"Encrypt", b"Decrypt"),
            rule!("ChaCha20"; b"EncryptChaCha20", b"DecryptChaCha20", b"EncryptChaCha20Ietf", b"DecryptChaCha20Ietf"),
            rule!("XChaCha20"; b"EncryptXChaCha20", b"DecryptXChaCha20")
        ]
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

pub(super) fn checks_pre_hash(
    space: &str,
    kind: &str,
    name: &str,
    arguments: Option<usize>,
) -> bool {
    matches(names![b"BCrypt.Net"], space)
        && matches(names![b"BCrypt"], kind)
        && (matches(names![b"EnhancedHashPassword", b"EnhancedVerify"], name)
            || matches(names![b"HashPassword", b"Verify"], name)
                && arguments.is_none_or(|count| count >= 3))
}

const KEY_DERIVATION: &[&[u8]] = names![b"Microsoft.AspNetCore.Cryptography.KeyDerivation"];

pub(super) fn checks_prf(space: &str, kind: &str, name: &str) -> bool {
    matches(KEY_DERIVATION, space)
        && matches(names![b"KeyDerivation"], kind)
        && matches(names![b"Pbkdf2"], name)
}

pub(super) fn checks_variant(space: &str, kind: &str, name: &str) -> bool {
    matches(names![b"Sodium"], space)
        && matches(names![b"PasswordHash"], kind)
        && matches(
            names![
                b"ArgonHashBinary",
                b"ArgonHashString",
                b"ArgonHashStringVerify"
            ],
            name,
        )
        || matches(names![b"Isopoh.Cryptography.Argon2"], space)
            && matches(names![b"Argon2"], kind)
            && matches(names![b".ctor", b"Hash", b"Verify"], name)
}

pub(super) fn is_prf(space: &str, kind: &str) -> bool {
    matches(KEY_DERIVATION, space) && matches(names![b"KeyDerivationPrf"], kind)
}

pub(super) fn prf_value(space: &str, kind: &str, name: &str) -> Option<i64> {
    is_prf(space, kind).then_some(())?;
    match name {
        "HMACSHA1" => Some(0),
        "HMACSHA256" => Some(1),
        "HMACSHA512" => Some(2),
        _ => None,
    }
}

fn signing_id(id: &str) -> bool {
    matches!(
        id,
        "HS256"
            | "HS384"
            | "HS512"
            | "RS256"
            | "RS384"
            | "RS512"
            | "PS256"
            | "PS384"
            | "PS512"
            | "ES256"
            | "ES384"
            | "ES512"
    )
}

const IDENTITY: &[&[u8]] = names![b"Microsoft.IdentityModel.Tokens"];
const IDENTITY_ALGORITHMS: &[&[u8]] = names![b"SecurityAlgorithms"];

pub(super) fn signing_constants() -> impl Iterator<Item = &'static str> {
    owners()
        .filter(|owner| matches(IDENTITY, owner.space) && matches(IDENTITY_ALGORITHMS, owner.name))
        .flat_map(|owner| owner.class.constants)
        .filter_map(|rule| match rule.uses {
            Meaning::Token(id) if signing_id(id) => Some(id),
            _ => None,
        })
}

pub(super) fn signing_constant(space: &str, kind: &str, name: &str) -> Option<&'static str> {
    if !matches(IDENTITY, space)
        || !matches(IDENTITY_ALGORITHMS, kind)
        || name.ends_with("Signature")
    {
        return None;
    }
    match meaning(class(space, kind)?, name)? {
        Meaning::Token(id) if signing_id(id) => Some(id),
        _ => None,
    }
}

/// The text belongs to the last parameter. Other overloads and unrecognized names
/// still need a coverage reason.
pub(super) fn by_text(
    space: &str,
    kind: &str,
    member: &str,
    arguments: Option<usize>,
    text: &str,
) -> Option<Vec<Algorithm>> {
    if text.len() > 64 {
        return None;
    }
    if matches(IDENTITY, space) && matches(names![b"SigningCredentials"], kind) {
        return (member == ".ctor" && arguments == Some(2) && signing_id(text))
            .then(|| token(text));
    }
    if !matches(names![b"Org.BouncyCastle.Security"], space) || arguments != Some(1) {
        return None;
    }
    match kind {
        kind if matches(names![b"DigestUtilities"], kind)
            && matches(names![b"GetDigest"], member) =>
        {
            // The spellings registered in BouncyCastle.Cryptography 2.5.1.
            let name = text.to_ascii_uppercase();
            match name.as_str() {
                "SHA-1" | "SHA1" | "SHA-224" | "SHA224" | "SHA-256" | "SHA256" | "SHA-384"
                | "SHA384" | "SHA-512" | "SHA512" | "SHA-512/224" | "SHA-512/256" | "SHA3-224"
                | "SHA3-256" | "SHA3-384" | "SHA3-512" | "MD2" | "MD4" | "MD5" | "RIPEMD128"
                | "RIPEMD160" | "RIPEMD256" | "RIPEMD320" | "SM3" | "TIGER" | "WHIRLPOOL" => {
                    Some(vec![hash(&name)?])
                }
                _ => None,
            }
        }
        kind if matches(names![b"CipherUtilities"], kind)
            && matches(names![b"GetCipher"], member) =>
        {
            bouncy_cipher(text)
        }
        kind => {
            let on = ASKED
                .iter()
                .find(|(owner, name, _)| matches(owner, kind) && matches(name, member))?
                .2;
            let algorithms = names::meaning(on, text);
            // A signature names a hash as well, and that has to be known too.
            let upper = text.to_ascii_uppercase();
            let is_part = on == "Signature"
                && algorithms.len() < 2
                && upper.contains("WITH")
                && !upper.starts_with("NONEWITH");
            (!algorithms.is_empty() && !is_part).then_some(algorithms)
        }
    }
}

fn bouncy_cipher(text: &str) -> Option<Vec<Algorithm>> {
    let name = text.to_ascii_uppercase();
    let mut parts = name.split('/');
    let algorithm = parts.next()?;
    let mode = parts.next().unwrap_or_default();
    let padding = parts.next().unwrap_or_default();
    if parts.next().is_some() {
        return None;
    }
    if algorithm == "RSA" {
        if !matches!(mode, "" | "NONE" | "ECB") {
            return None;
        }
        let digest = match padding {
            "" | "RAW" | "NOPADDING" => return Some(vec![named("RSA")?]),
            "PKCS1" | "PKCS1PADDING" => return Some(vec![named("RSAES-PKCS1")?]),
            "OAEP" | "OAEPPADDING" => "SHA-1",
            "OAEPWITHMD5ANDMGF1PADDING" => "MD5",
            "OAEPWITHSHA1ANDMGF1PADDING" | "OAEPWITHSHA_1ANDMGF1PADDING" => "SHA-1",
            "OAEPWITHSHA224ANDMGF1PADDING" | "OAEPWITHSHA_224ANDMGF1PADDING" => "SHA-224",
            "OAEPWITHSHA256ANDMGF1PADDING" | "OAEPWITHSHA_256ANDMGF1PADDING" => "SHA-256",
            "OAEPWITHSHA384ANDMGF1PADDING" | "OAEPWITHSHA_384ANDMGF1PADDING" => "SHA-384",
            "OAEPWITHSHA512ANDMGF1PADDING" | "OAEPWITHSHA_512ANDMGF1PADDING" => "SHA-512",
            _ => return None,
        };
        return Some(vec![named("RSAES-OAEP")?, hash(digest)?]);
    }
    let algorithm = match algorithm {
        "AES" => "AES",
        "DES" => "DES",
        "DESEDE" => "3DES",
        "CAMELLIA" => "Camellia",
        "BLOWFISH" => "Blowfish",
        "CHACHA20-POLY1305" if mode.is_empty() && padding.is_empty() => {
            return Some(vec![named("ChaCha20-Poly1305")?]);
        }
        _ => return None,
    };
    let mode = match mode {
        "GCM" | "CCM" if algorithm == "AES" && matches!(padding, "" | "NOPADDING") => {
            return Some(vec![named(algorithm)?.in_mode(&mode.to_ascii_lowercase())]);
        }
        "" | "NONE" | "ECB" => "ecb",
        "CBC" => "cbc",
        "CFB" => "cfb",
        "OFB" => "ofb",
        "CTR" => "ctr",
        _ => return None,
    };
    matches!(
        padding,
        "" | "RAW" | "NOPADDING" | "PKCS5" | "PKCS5PADDING" | "PKCS7" | "PKCS7PADDING"
    )
    .then(|| named(algorithm).map(|algorithm| vec![algorithm.in_mode(mode)]))?
}

/// What is asked for by its name, and what the same is called in Java.
type Asked = (
    &'static [&'static [u8]],
    &'static [&'static [u8]],
    &'static str,
);
const ASKED: &[Asked] = &[
    (names![b"MacUtilities"], names![b"GetMac"], "Mac"),
    (
        names![b"SignerUtilities"],
        names![b"GetSigner"],
        "Signature",
    ),
    (
        names![b"GeneratorUtilities"],
        names![b"GetKeyPairGenerator", b"GetKeyGenerator"],
        "KeyGenerator",
    ),
];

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
