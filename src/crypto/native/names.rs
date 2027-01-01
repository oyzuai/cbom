//! What the functions of C libraries stand for, by their names, and the names
//! and numbers by which those libraries know algorithms.

use super::super::algorithms::{curve, hash, hmac, named, size, Algorithm};
use super::{apple, swift, system};
pub(super) mod parameters;

/// An algorithm, and what is done with it where that is known.
pub(in crate::crypto) type Known = (Algorithm, Option<&'static str>);

/// What it means that a program calls a function.
#[derive(Clone, PartialEq, Debug)]
pub(in crate::crypto) enum Meaning {
    Uses(Vec<Known>),
    /// The version of TLS, where the function is for one.
    Tls(Option<&'static str>),
    /// Which algorithm depends on this argument, the first being zero.
    Chooses(u8, By),
    /// A setting of TLS, chosen by the second argument.
    Control,
    /// The lowest or highest version of TLS, by this argument.
    Version(u8),
    /// Which algorithm depends on a key, or on what was set before.
    Later,
    /// It names cryptography in a way that isn't understood.
    Unread(&'static str),
}

/// How an argument names an algorithm.
#[derive(Clone, Copy, PartialEq, Debug)]
pub(in crate::crypto) enum By {
    Name,
    Parameter(&'static str),
    /// The same, and the next argument is the curve or the size.
    NameAndMore,
    /// In letters of two bytes, as Windows has them.
    WideName,
    /// A curve by its name.
    Curve,
    /// The size of a key for this algorithm.
    Bits(&'static str),
    Number(&'static [(i64, &'static str)]),
    Nss(system::Nss),
    BotanName,
    BotanCppName,
    CryptSetting,
    Descriptor(system::Registry),
    RegistryName(system::Registry),
    Index(system::Registry, Option<&'static str>),
    /// One of Apple's ciphers, with its mode in this argument.
    InMode(u8),
    /// The same, with the mode among the options in this argument.
    WithOptions(u8),
}

impl By {
    pub(super) fn is_system(self) -> bool {
        matches!(
            self,
            Self::Nss(_)
                | Self::Parameter(_)
                | Self::BotanName
                | Self::BotanCppName
                | Self::CryptSetting
                | Self::Descriptor(_)
                | Self::RegistryName(_)
                | Self::Index(..)
        )
    }
}

pub(in crate::crypto) const LATER: &str =
    "chooses an algorithm when it runs, or takes the one of a key, so not every one is told";
pub(super) const GROUPS: &str = "only some explicit TLS group names are read";
const SUITES: &str = "names the cipher suites or groups of TLS, which are not read yet";

/// One row: how names begin, the algorithms, and what the functions do.
type Row = (&'static str, &'static [&'static str], Option<&'static str>);

/// The start that is longest counts. One without algorithms names none.
const STARTS: &[Row] = &[
    // OpenSSL, and what came from it.
    ("AES_", &["AES"], None),
    ("AES_cbc_", &["AES-CBC"], None),
    ("AES_cfb", &["AES-CFB"], None),
    ("AES_ctr", &["AES-CTR"], None),
    ("AES_ecb_", &["AES-ECB"], None),
    ("AES_ofb", &["AES-OFB"], None),
    ("AES_options", &[], None),
    ("AES_unwrap_key", &["AES-KW"], Some("decrypt")),
    ("AES_wrap_key", &["AES-KW"], Some("encrypt")),
    ("BF_", &["Blowfish"], None),
    ("BF_options", &[], None),
    ("CAST_", &["CAST5"], None),
    ("CMAC_", &["CMAC"], None),
    ("CRYPTO_chacha_20", &["ChaCha20"], None),
    ("CRYPTO_poly1305", &["Poly1305"], None),
    ("Camellia_", &["Camellia"], None),
    ("Camellia_cbc_", &["Camellia-cbc"], None),
    ("DES_", &["DES"], None),
    ("DES_crypt", &["DES"], None),
    ("DES_ecb3_", &["3DES-ecb"], None),
    ("DES_ede3_cbc_", &["3DES-cbc"], None),
    ("DES_ede", &["3DES"], None),
    ("DES_options", &[], None),
    ("DH_compute_key", &["DH"], Some("keyderive")),
    ("DH_generate_key", &["DH"], Some("keygen")),
    ("DSA_do_sign", &["DSA"], Some("sign")),
    ("DSA_do_verify", &["DSA"], Some("verify")),
    ("DSA_generate_", &["DSA"], Some("keygen")),
    ("DSA_sign", &["DSA"], Some("sign")),
    ("DSA_verify", &["DSA"], Some("verify")),
    ("ECDH_compute_key", &["ECDH"], Some("keyderive")),
    ("ECDSA_do_sign", &["ECDSA"], Some("sign")),
    ("ECDSA_do_verify", &["ECDSA"], Some("verify")),
    ("ECDSA_sign", &["ECDSA"], Some("sign")),
    ("ECDSA_verify", &["ECDSA"], Some("verify")),
    ("EC_KEY_generate_key", &["EC"], Some("keygen")),
    ("ED25519_keypair", &["Ed25519"], Some("keygen")),
    ("ED25519_sign", &["Ed25519"], Some("sign")),
    ("ED25519_verify", &["Ed25519"], Some("verify")),
    ("EVP_PBE_scrypt", &["scrypt"], None),
    ("HKDF", &["HKDF"], None),
    ("HMAC", &["HMAC"], None),
    ("HMAC_CTX_", &[], None),
    ("IDEA_", &["IDEA"], None),
    ("MD2_", &["MD2"], None),
    ("MD4_", &["MD4"], None),
    ("MD5_", &["MD5"], None),
    ("MLDSA44_", &["ML-DSA-44"], None),
    ("MLDSA65_", &["ML-DSA-65"], None),
    ("MLDSA87_", &["ML-DSA-87"], None),
    ("MLKEM1024_", &["ML-KEM-1024"], None),
    ("MLKEM768_", &["ML-KEM-768"], None),
    ("PKCS5_PBKDF2_HMAC", &["PBKDF2"], None),
    ("PKCS5_PBKDF2_HMAC_SHA1", &["PBKDF2", "HMAC-SHA-1"], None),
    ("RC2_", &["RC2"], None),
    ("RC4", &["RC4"], None),
    ("RC4_options", &[], None),
    ("RIPEMD160", &["RIPEMD-160"], None),
    ("RSA_encrypt", &["RSA"], Some("encrypt")),
    ("RSA_decrypt", &["RSA"], Some("decrypt")),
    ("RSA_private_decrypt", &["RSA"], Some("decrypt")),
    ("RSA_private_encrypt", &["RSA"], Some("sign")),
    ("RSA_public_decrypt", &["RSA"], Some("verify")),
    ("RSA_public_encrypt", &["RSA"], Some("encrypt")),
    (
        "RSA_padding_add_PKCS1_OAEP",
        &["RSAES-OAEP"],
        Some("encrypt"),
    ),
    ("RSA_padding_add_PKCS1_PSS", &["RSASSA-PSS"], Some("sign")),
    (
        "RSA_padding_add_PKCS1_type_1",
        &["RSASSA-PKCS1"],
        Some("sign"),
    ),
    (
        "RSA_padding_add_PKCS1_type_2",
        &["RSAES-PKCS1"],
        Some("encrypt"),
    ),
    (
        "RSA_padding_check_PKCS1_OAEP",
        &["RSAES-OAEP"],
        Some("decrypt"),
    ),
    (
        "RSA_padding_check_PKCS1_type_1",
        &["RSASSA-PKCS1"],
        Some("verify"),
    ),
    (
        "RSA_padding_check_PKCS1_type_2",
        &["RSAES-PKCS1"],
        Some("decrypt"),
    ),
    ("RSA_sign", &["RSASSA-PKCS1"], Some("sign")),
    ("RSA_sign_pss", &["RSASSA-PSS"], Some("sign")),
    ("RSA_verify", &["RSASSA-PKCS1"], Some("verify")),
    ("RSA_verify_PKCS1_PSS", &["RSASSA-PSS"], Some("verify")),
    ("RSA_verify_pss", &["RSASSA-PSS"], Some("verify")),
    ("SEED_", &["SEED"], None),
    ("SHA1_", &["SHA-1"], None),
    ("SHA224_", &["SHA-224"], None),
    ("SHA256_", &["SHA-256"], None),
    ("SHA384_", &["SHA-384"], None),
    ("SHA512_", &["SHA-512"], None),
    ("SHA512_224", &["SHA-512/224"], None),
    ("SHA512_256", &["SHA-512/256"], None),
    ("WHIRLPOOL", &["Whirlpool"], None),
    ("X25519", &["X25519"], None),
    // libsodium. The plain names stand for what it takes by itself.
    ("crypto_aead_aes256gcm", &["AES-GCM-256"], None),
    ("crypto_aead_chacha20poly1305", &["ChaCha20-Poly1305"], None),
    (
        "crypto_aead_xchacha20poly1305",
        &["XChaCha20-Poly1305"],
        None,
    ),
    ("crypto_auth", &["HMAC-SHA-512"], None),
    ("crypto_auth_hmacsha256", &["HMAC-SHA-256"], None),
    ("crypto_auth_hmacsha512", &["HMAC-SHA-512"], None),
    ("crypto_box", &["X25519", "XSalsa20-Poly1305"], None),
    (
        "crypto_box_curve25519xchacha20poly1305",
        &["X25519", "XChaCha20-Poly1305"],
        None,
    ),
    ("crypto_core_hchacha20", &["ChaCha20"], None),
    ("crypto_core_hsalsa20", &["Salsa20"], None),
    ("crypto_core_salsa20", &["Salsa20"], None),
    ("crypto_generichash", &["BLAKE2b"], None),
    ("crypto_hash", &["SHA-512"], None),
    ("crypto_hash_sha256", &["SHA-256"], None),
    ("crypto_hash_sha512", &["SHA-512"], None),
    ("crypto_hashblocks_sha256", &["SHA-256"], None),
    ("crypto_hashblocks_sha512", &["SHA-512"], None),
    ("crypto_kdf_blake2b", &["BLAKE2b"], None),
    ("crypto_kdf_derive", &["BLAKE2b"], None),
    ("crypto_kdf_hkdf", &["HKDF"], None),
    ("crypto_kx_", &["X25519", "BLAKE2b"], None),
    ("crypto_onetimeauth", &["Poly1305"], None),
    ("crypto_pwhash", &["Argon2"], None),
    ("crypto_pwhash_scryptsalsa208sha256", &["scrypt"], None),
    ("crypto_scalarmult", &["X25519"], None),
    ("crypto_scalarmult_ed25519", &[], None),
    ("crypto_scalarmult_ristretto255", &[], None),
    ("crypto_secretbox", &["XSalsa20-Poly1305"], None),
    (
        "crypto_secretbox_xchacha20poly1305",
        &["XChaCha20-Poly1305"],
        None,
    ),
    (
        "crypto_secretstream_xchacha20poly1305",
        &["XChaCha20-Poly1305"],
        None,
    ),
    ("crypto_shorthash", &["SipHash"], None),
    ("crypto_sign", &["Ed25519"], None),
    ("crypto_sign_detached", &["Ed25519"], Some("sign")),
    ("crypto_sign_keypair", &["Ed25519"], Some("keygen")),
    ("crypto_sign_open", &["Ed25519"], Some("verify")),
    ("crypto_sign_seed_keypair", &["Ed25519"], Some("keygen")),
    ("crypto_sign_verify", &["Ed25519"], Some("verify")),
    ("crypto_stream", &["Salsa20"], None),
    ("crypto_stream_chacha20", &["ChaCha20"], None),
    ("crypto_stream_xchacha20", &["ChaCha20"], None),
    // Mbed TLS.
    ("mbedtls_aes_", &["AES"], None),
    ("mbedtls_aes_crypt_cbc", &["AES-CBC"], None),
    ("mbedtls_aes_crypt_cfb", &["AES-CFB"], None),
    ("mbedtls_aes_crypt_ctr", &["AES-CTR"], None),
    ("mbedtls_aes_crypt_ecb", &["AES-ECB"], None),
    ("mbedtls_aes_crypt_ofb", &["AES-OFB"], None),
    ("mbedtls_aes_crypt_xts", &["AES-XTS"], None),
    ("mbedtls_arc4_", &["RC4"], None),
    ("mbedtls_aria_", &["ARIA"], None),
    ("mbedtls_blowfish_", &["Blowfish"], None),
    ("mbedtls_camellia_", &["Camellia"], None),
    ("mbedtls_chacha20_", &["ChaCha20"], None),
    ("mbedtls_chachapoly_", &["ChaCha20-Poly1305"], None),
    ("mbedtls_cipher_cmac", &["CMAC"], None),
    ("mbedtls_des3_", &["3DES"], None),
    ("mbedtls_des3_crypt_cbc", &["3DES-cbc"], None),
    ("mbedtls_des_", &["DES"], None),
    ("mbedtls_dhm_", &["DH"], None),
    ("mbedtls_ecdh_", &["ECDH"], None),
    ("mbedtls_ecdsa_", &["ECDSA"], None),
    ("mbedtls_ecdsa_genkey", &["ECDSA"], Some("keygen")),
    ("mbedtls_ecdsa_sign", &["ECDSA"], Some("sign")),
    ("mbedtls_ecdsa_verify", &["ECDSA"], Some("verify")),
    ("mbedtls_hkdf", &["HKDF"], None),
    ("mbedtls_md2", &["MD2"], None),
    ("mbedtls_md4", &["MD4"], None),
    ("mbedtls_md5", &["MD5"], None),
    ("mbedtls_pkcs5_pbkdf2", &["PBKDF2"], None),
    ("mbedtls_poly1305_", &["Poly1305"], None),
    ("mbedtls_ripemd160", &["RIPEMD-160"], None),
    (
        "mbedtls_rsa_pkcs1_decrypt",
        &["RSAES-PKCS1"],
        Some("decrypt"),
    ),
    (
        "mbedtls_rsa_pkcs1_encrypt",
        &["RSAES-PKCS1"],
        Some("encrypt"),
    ),
    ("mbedtls_rsa_pkcs1_sign", &["RSASSA-PKCS1"], Some("sign")),
    (
        "mbedtls_rsa_pkcs1_verify",
        &["RSASSA-PKCS1"],
        Some("verify"),
    ),
    ("mbedtls_rsa_private", &["RSA"], None),
    ("mbedtls_rsa_public", &["RSA"], None),
    (
        "mbedtls_rsa_rsaes_oaep_decrypt",
        &["RSAES-OAEP"],
        Some("decrypt"),
    ),
    (
        "mbedtls_rsa_rsaes_oaep_encrypt",
        &["RSAES-OAEP"],
        Some("encrypt"),
    ),
    ("mbedtls_rsa_rsassa_pss_sign", &["RSASSA-PSS"], Some("sign")),
    (
        "mbedtls_rsa_rsassa_pss_verify",
        &["RSASSA-PSS"],
        Some("verify"),
    ),
    ("mbedtls_sha1", &["SHA-1"], None),
    // One function for both, and an argument says which.
    ("mbedtls_sha256", &["SHA-256"], None),
    ("mbedtls_sha3", &["SHA3-256"], None),
    ("mbedtls_sha512", &["SHA-512"], None),
    // wolfSSL.
    ("wc_AesCbc", &["AES-CBC"], None),
    ("wc_AesCcm", &["AES-CCM"], None),
    ("wc_AesCtr", &["AES-CTR"], None),
    ("wc_AesEcb", &["AES-ECB"], None),
    ("wc_AesGcm", &["AES-GCM"], None),
    ("wc_AesKeyWrap", &["AES-KW"], None),
    ("wc_AesSetKey", &["AES"], None),
    ("wc_Blake2b", &["BLAKE2b"], None),
    ("wc_Blake2s", &["BLAKE2s"], None),
    ("wc_Camellia", &["Camellia"], None),
    ("wc_ChaCha20Poly1305", &["ChaCha20-Poly1305"], None),
    ("wc_Chacha_", &["ChaCha20"], None),
    ("wc_Des3_", &["3DES"], None),
    ("wc_Des_", &["DES"], None),
    ("wc_HKDF", &["HKDF"], None),
    ("wc_Hmac", &["HMAC"], None),
    ("wc_InitMd5", &["MD5"], None),
    ("wc_InitSha", &["SHA-1"], None),
    ("wc_InitSha224", &["SHA-224"], None),
    ("wc_InitSha256", &["SHA-256"], None),
    ("wc_InitSha384", &["SHA-384"], None),
    ("wc_InitSha512_224", &["SHA-512/224"], None),
    ("wc_InitSha512_256", &["SHA-512/256"], None),
    ("wc_InitSha512", &["SHA-512"], None),
    ("wc_InitSha3_256", &["SHA3-256"], None),
    ("wc_InitSha3_384", &["SHA3-384"], None),
    ("wc_InitSha3_512", &["SHA3-512"], None),
    ("wc_Md5Hash", &["MD5"], None),
    ("wc_PBKDF2", &["PBKDF2"], None),
    ("wc_RsaPSS_Sign", &["RSASSA-PSS"], Some("sign")),
    ("wc_RsaPSS_Verify", &["RSASSA-PSS"], Some("verify")),
    ("wc_RsaPrivateDecrypt", &["RSA"], Some("decrypt")),
    ("wc_RsaPublicEncrypt", &["RSA"], Some("encrypt")),
    ("wc_RsaSSL_Sign", &["RSASSA-PKCS1"], Some("sign")),
    ("wc_RsaSSL_Verify", &["RSASSA-PKCS1"], Some("verify")),
    ("wc_ShaHash", &["SHA-1"], None),
    ("wc_Sha224Hash", &["SHA-224"], None),
    ("wc_Sha256Hash", &["SHA-256"], None),
    ("wc_Sha384Hash", &["SHA-384"], None),
    ("wc_Sha512Hash", &["SHA-512"], None),
    ("wc_curve25519_make_key", &["X25519"], Some("keygen")),
    (
        "wc_curve25519_shared_secret",
        &["X25519"],
        Some("keyderive"),
    ),
    ("wc_ecc_make_key", &["EC"], Some("keygen")),
    ("wc_ecc_shared_secret", &["ECDH"], Some("keyderive")),
    ("wc_ecc_sign_hash", &["ECDSA"], Some("sign")),
    ("wc_ecc_verify_hash", &["ECDSA"], Some("verify")),
    ("wc_ed25519_make_key", &["Ed25519"], Some("keygen")),
    ("wc_ed25519_sign_msg", &["Ed25519"], Some("sign")),
    ("wc_ed25519_verify_msg", &["Ed25519"], Some("verify")),
    ("wc_scrypt", &["scrypt"], None),
    // Nettle.
    ("nettle_aes", &["AES"], None),
    ("nettle_aes128_", &["AES-128"], None),
    ("nettle_aes192_", &["AES-192"], None),
    ("nettle_aes256_", &["AES-256"], None),
    ("nettle_arcfour", &["RC4"], None),
    ("nettle_arctwo", &["RC2"], None),
    ("nettle_blowfish", &["Blowfish"], None),
    ("nettle_camellia", &["Camellia"], None),
    ("nettle_cast", &["CAST5"], None),
    ("nettle_chacha_", &["ChaCha20"], None),
    ("nettle_chacha_poly1305", &["ChaCha20-Poly1305"], None),
    ("nettle_cmac", &["CMAC"], None),
    ("nettle_des3", &["3DES"], None),
    ("nettle_des_", &["DES"], None),
    ("nettle_dsa_sha1_sign", &["DSA"], Some("sign")),
    ("nettle_dsa_sha1_verify", &["DSA"], Some("verify")),
    ("nettle_dsa_sha256_sign", &["DSA"], Some("sign")),
    ("nettle_dsa_sha256_verify", &["DSA"], Some("verify")),
    ("nettle_dsa_sign", &["DSA"], Some("sign")),
    ("nettle_dsa_signature", &[], None),
    ("nettle_dsa_verify", &["DSA"], Some("verify")),
    ("nettle_ecdsa_sign", &["ECDSA"], Some("sign")),
    ("nettle_ecdsa_verify", &["ECDSA"], Some("verify")),
    ("nettle_ed25519_sha512_sign", &["Ed25519"], Some("sign")),
    ("nettle_ed25519_sha512_verify", &["Ed25519"], Some("verify")),
    ("nettle_gcm_aes", &["AES-GCM"], None),
    ("nettle_gcm_camellia", &["Camellia-gcm"], None),
    ("nettle_hkdf", &["HKDF"], None),
    ("nettle_hmac_", &["HMAC"], None),
    ("nettle_hmac_md5", &["HMAC-MD5"], None),
    ("nettle_hmac_sha1", &["HMAC-SHA-1"], None),
    ("nettle_hmac_sha256", &["HMAC-SHA-256"], None),
    ("nettle_hmac_sha384", &["HMAC-SHA-384"], None),
    ("nettle_hmac_sha512", &["HMAC-SHA-512"], None),
    ("nettle_md2", &["MD2"], None),
    ("nettle_md4", &["MD4"], None),
    ("nettle_md5", &["MD5"], None),
    ("nettle_pbkdf2", &["PBKDF2"], None),
    ("nettle_poly1305", &["Poly1305"], None),
    ("nettle_ripemd160", &["RIPEMD-160"], None),
    ("nettle_rsa_decrypt", &["RSAES-PKCS1"], Some("decrypt")),
    ("nettle_rsa_encrypt", &["RSAES-PKCS1"], Some("encrypt")),
    ("nettle_rsa_pkcs1_sign", &["RSASSA-PKCS1"], Some("sign")),
    ("nettle_rsa_pkcs1_verify", &["RSASSA-PKCS1"], Some("verify")),
    ("nettle_rsa_pss_", &["RSASSA-PSS"], None),
    ("nettle_salsa20", &["Salsa20"], None),
    ("nettle_salsa20r12", &["Salsa20"], None),
    ("nettle_serpent", &["Serpent"], None),
    ("nettle_sha1", &["SHA-1"], None),
    ("nettle_sha224", &["SHA-224"], None),
    ("nettle_sha256", &["SHA-256"], None),
    ("nettle_sha384", &["SHA-384"], None),
    ("nettle_sha3_224", &["SHA3-224"], None),
    ("nettle_sha3_256", &["SHA3-256"], None),
    ("nettle_sha3_384", &["SHA3-384"], None),
    ("nettle_sha3_512", &["SHA3-512"], None),
    ("nettle_sha512", &["SHA-512"], None),
    ("nettle_sha512_224", &["SHA-512/224"], None),
    ("nettle_sha512_256", &["SHA-512/256"], None),
    ("nettle_sm3", &["SM3"], None),
    ("nettle_sm4", &["SM4"], None),
    ("nettle_twofish", &["Twofish"], None),
    ("nettle_umac", &["UMAC"], None),
    // Apple's CommonCrypto.
    ("CC_MD2", &["MD2"], None),
    ("CC_MD4", &["MD4"], None),
    ("CC_MD5", &["MD5"], None),
    ("CC_SHA1", &["SHA-1"], None),
    ("CC_SHA224", &["SHA-224"], None),
    ("CC_SHA256", &["SHA-256"], None),
    ("CC_SHA384", &["SHA-384"], None),
    ("CC_SHA512", &["SHA-512"], None),
    ("CCKeyDerivationPBKDF", &["PBKDF2"], None),
    ("BCryptDeriveKeyPBKDF2", &["PBKDF2"], None),
    // The BSDs, and libmd elsewhere.
    ("MD5End", &["MD5"], None),
    ("MD5File", &["MD5"], None),
    ("MD5Final", &["MD5"], None),
    ("MD5Init", &["MD5"], None),
    ("SHA1Final", &["SHA-1"], None),
    ("SHA1Init", &["SHA-1"], None),
    ("SHA256Final", &["SHA-256"], None),
    ("SHA256Init", &["SHA-256"], None),
    ("SHA512Final", &["SHA-512"], None),
    ("SHA512Init", &["SHA-512"], None),
    ("bcrypt_pbkdf", &["bcrypt"], None),
    // Argon2's own library.
    ("argon2_hash", &["Argon2"], None),
    ("argon2_verify", &["Argon2"], None),
    ("argon2d_", &["Argon2"], None),
    ("argon2i_", &["Argon2"], None),
    ("argon2id_", &["Argon2"], None),
    // libsecp256k1.
    ("secp256k1_ecdh", &["ECDH-secp256k1"], Some("keyderive")),
    ("secp256k1_ecdsa_sign", &["ECDSA-secp256k1"], Some("sign")),
    (
        "secp256k1_ecdsa_verify",
        &["ECDSA-secp256k1"],
        Some("verify"),
    ),
];

/// Keys by the numbers OpenSSL has for them.
const KEYS: &[(i64, &str)] = &[
    (6, "RSA"),
    (28, "DH"),
    (116, "DSA"),
    (408, "EC"),
    (855, "HMAC"),
    (894, "CMAC"),
    (912, "RSASSA-PSS"),
    (973, "scrypt"),
    (1034, "X25519"),
    (1035, "X448"),
    (1036, "HKDF"),
    (1061, "Poly1305"),
    (1087, "Ed25519"),
    (1088, "Ed448"),
    (1172, "SM2"),
];
const CURVES: &[(i64, &str)] = &[
    (409, "EC-P-192"),
    (415, "EC-P-256"),
    (713, "EC-P-224"),
    (714, "EC-secp256k1"),
    (715, "EC-P-384"),
    (716, "EC-P-521"),
    (927, "EC-brainpoolP256r1"),
    (931, "EC-brainpoolP384r1"),
    (933, "EC-brainpoolP512r1"),
];
/// Libgcrypt's numbers.
const GCRY_HASHES: &[(i64, &str)] = &[
    (1, "MD5"),
    (2, "SHA-1"),
    (3, "RIPEMD-160"),
    (5, "MD2"),
    (8, "SHA-256"),
    (9, "SHA-384"),
    (10, "SHA-512"),
    (11, "SHA-224"),
    (301, "MD4"),
    (305, "Whirlpool"),
    (312, "SHA3-224"),
    (313, "SHA3-256"),
    (314, "SHA3-384"),
    (315, "SHA3-512"),
    (316, "SHAKE128"),
    (317, "SHAKE256"),
    (318, "BLAKE2b"),
    (326, "SM3"),
];
const GCRY_CIPHERS: &[(i64, &str)] = &[
    (1, "IDEA"),
    (2, "3DES"),
    (3, "CAST5"),
    (4, "Blowfish"),
    (7, "AES-128"),
    (8, "AES-192"),
    (9, "AES-256"),
    (10, "Twofish"),
    (301, "RC4"),
    (302, "DES"),
    (303, "Twofish"),
    (304, "Serpent-128"),
    (305, "Serpent-192"),
    (306, "Serpent-256"),
    (307, "RC2"),
    (308, "RC2"),
    (309, "SEED"),
    (310, "Camellia-128"),
    (311, "Camellia-192"),
    (312, "Camellia-256"),
    (313, "Salsa20"),
    (316, "ChaCha20"),
    (318, "SM4"),
];
/// GnuTLS's numbers, which are the same for hashes and for HMAC.
const GNUTLS_HASHES: &[(i64, &str)] = &[
    (2, "MD5"),
    (3, "SHA-1"),
    (4, "RIPEMD-160"),
    (5, "MD2"),
    (6, "SHA-256"),
    (7, "SHA-384"),
    (8, "SHA-512"),
    (9, "SHA-224"),
];
const GNUTLS_MACS: &[(i64, &str)] = &[
    (2, "HMAC-MD5"),
    (3, "HMAC-SHA-1"),
    (6, "HMAC-SHA-256"),
    (7, "HMAC-SHA-384"),
    (8, "HMAC-SHA-512"),
    (9, "HMAC-SHA-224"),
];
const GNUTLS_CIPHERS: &[(i64, &str)] = &[
    (2, "RC4"),
    (3, "3DES-cbc"),
    (4, "AES-CBC-128"),
    (5, "AES-CBC-256"),
    (6, "RC4"),
    (7, "Camellia-cbc-128"),
    (8, "Camellia-cbc-256"),
    (9, "AES-CBC-192"),
    (10, "AES-GCM-128"),
    (11, "AES-GCM-256"),
    (12, "Camellia-cbc-192"),
    (13, "Salsa20"),
    (15, "Camellia-gcm-128"),
    (16, "Camellia-gcm-256"),
    (17, "RC2-cbc"),
    (18, "DES-cbc"),
    (19, "AES-CCM-128"),
    (20, "AES-CCM-256"),
    (21, "AES-CCM-128"),
    (22, "AES-CCM-256"),
    (23, "ChaCha20-Poly1305"),
    (29, "AES-CFB-128"),
    (30, "AES-CFB-192"),
    (31, "AES-CFB-256"),
    (32, "AES-XTS-128"),
    (33, "AES-XTS-256"),
    (35, "ChaCha20"),
    (36, "ChaCha20"),
    (39, "AES-GCM-192"),
];
pub(super) const APPLE_CIPHERS: &[(i64, &str)] = &[
    (0, "AES"),
    (1, "DES"),
    (2, "3DES"),
    (3, "CAST5"),
    (4, "RC4"),
    (5, "RC2"),
    (6, "Blowfish"),
];
const APPLE_MACS: &[(i64, &str)] = &[
    (0, "HMAC-SHA-1"),
    (1, "HMAC-MD5"),
    (2, "HMAC-SHA-256"),
    (3, "HMAC-SHA-384"),
    (4, "HMAC-SHA-512"),
    (5, "HMAC-SHA-224"),
];
/// `ALG_ID` of the older of the two interfaces that Windows has.
const WINDOWS: &[(i64, &str)] = &[
    (1, "RSA"),
    (2, "RSA"),
    (0x2400, "RSA"),
    (0xa400, "RSA"),
    (0x6601, "DES"),
    (0x6602, "RC2"),
    (0x6603, "3DES"),
    (0x6609, "3DES"),
    (0x660e, "AES-128"),
    (0x660f, "AES-192"),
    (0x6610, "AES-256"),
    (0x6611, "AES"),
    (0x6801, "RC4"),
    (0x8001, "MD2"),
    (0x8002, "MD4"),
    (0x8003, "MD5"),
    (0x8004, "SHA-1"),
    (0x8009, "HMAC"),
    (0x800c, "SHA-256"),
    (0x800d, "SHA-384"),
    (0x800e, "SHA-512"),
];

/// What a function of a C library means, by its name. `None` for one that says
/// nothing, such as one that frees memory.
pub(in crate::crypto) fn function(name: &str) -> Option<Meaning> {
    if name.starts_with("OQS_") {
        return parameters::oqs_call(name);
    }
    system::function(name).or_else(|| exact(name)).or_else(|| {
        // The modes of OpenSSL, such as `CRYPTO_gcm128_encrypt`, take any cipher.
        if name.starts_with("CRYPTO_") && name.contains("128_") {
            Some(Meaning::Later)
        } else {
            start(name)
        }
    })
}

fn exact(name: &str) -> Option<Meaning> {
    use By::{Bits, Curve, InMode, Name, NameAndMore, Number, WideName, WithOptions};
    use Meaning::{Chooses, Control, Later, Tls, Unread};
    if name.starts_with("X25519_") {
        static KEYPAIR: [u8; 14] = crate::turned(b"X25519_keypair");
        static PUBLIC: [u8; 26] = crate::turned(b"X25519_public_from_private");
        if name.as_bytes() == crate::mark(&KEYPAIR) {
            return Some(Meaning::Uses(vec![(named("X25519")?, Some("keygen"))]));
        }
        if name.as_bytes() == crate::mark(&PUBLIC) {
            return Some(Meaning::Uses(vec![(named("X25519")?, None)]));
        }
    }
    if let Some(rest) = name.strip_prefix("EVP_") {
        if rest.starts_with(|first: char| first.is_ascii_lowercase()) {
            let all = spelled(rest.strip_prefix("aead_").unwrap_or(rest));
            if !all.is_empty() {
                return Some(Meaning::Uses(all));
            }
        }
    }
    if let Some((_, version)) = VERSIONS.iter().find(|(start, _)| {
        name.strip_prefix(start)
            .is_some_and(|rest| matches!(rest, "method" | "client_method" | "server_method"))
    }) {
        return Some(Tls(*version));
    }
    Some(match name {
        "EVP_get_cipherbyname"
        | "EVP_get_digestbyname"
        | "crypto_alloc_shash"
        | "crypto_alloc_ahash"
        | "crypto_alloc_skcipher"
        | "crypto_alloc_sync_skcipher"
        | "crypto_alloc_aead"
        | "crypto_alloc_akcipher"
        | "crypto_alloc_sig"
        | "crypto_alloc_kpp"
        | "crypto_alloc_cipher"
        | "crypto_alloc_base" => Chooses(0, Name),
        "EVP_CIPHER_fetch"
        | "EVP_MD_fetch"
        | "EVP_MAC_fetch"
        | "EVP_KDF_fetch"
        | "EVP_KEM_fetch"
        | "EVP_KEYEXCH_fetch"
        | "EVP_KEYMGMT_fetch"
        | "EVP_SIGNATURE_fetch"
        | "EVP_ASYM_CIPHER_fetch"
        | "EVP_PKEY_CTX_new_from_name"
        | "EVP_Q_digest"
        | "EVP_Q_mac" => Chooses(1, Name),
        "sec_protocol_options_set_min_tls_protocol_version"
        | "sec_protocol_options_set_max_tls_protocol_version"
        | "sec_protocol_options_set_tls_min_version"
        | "sec_protocol_options_set_tls_max_version"
        | "SSLSetProtocolVersionMin"
        | "SSLSetProtocolVersionMax" => Meaning::Version(1),
        // It can also turn a version off.
        "SSLSetProtocolVersionEnabled" => Unread(super::TLS_VERSION),
        name if apple::is_tls(name) => Tls(None),
        "EVP_PKEY_Q_keygen" => Chooses(2, NameAndMore),
        "EVP_EC_gen" => Chooses(0, Curve),
        "EVP_PKEY_CTX_new_id" | "EVP_PKEY_new_raw_private_key" | "EVP_PKEY_new_raw_public_key" => {
            Chooses(0, Number(KEYS))
        }
        "EC_KEY_new_by_curve_name" | "EC_GROUP_new_by_curve_name" => Chooses(0, Number(CURVES)),
        "EVP_PKEY_CTX_set_ec_paramgen_curve_nid" => Chooses(1, Number(CURVES)),
        "RSA_generate_key_ex" | "EVP_PKEY_CTX_set_rsa_keygen_bits" | "wc_MakeRsaKey" => {
            Chooses(1, Bits("RSA"))
        }
        "RSA_generate_key" => Chooses(0, Bits("RSA")),
        "mbedtls_rsa_gen_key" => Chooses(3, Bits("RSA")),
        "mbedtls_lms_verify" => Meaning::Uses(vec![(named("LMS")?, Some("verify"))]),
        "mbedtls_lms_sign" => Meaning::Uses(vec![(named("LMS")?, Some("sign"))]),
        "mbedtls_lms_generate_private_key" => Meaning::Uses(vec![(named("LMS")?, Some("keygen"))]),
        "gcry_md_open" | "gcry_md_enable" => Chooses(1, Number(GCRY_HASHES)),
        "gcry_md_hash_buffer" | "gcry_md_hash_buffers" => Chooses(0, Number(GCRY_HASHES)),
        "gcry_cipher_open" => Chooses(1, Number(GCRY_CIPHERS)),
        "gnutls_hash_init" => Chooses(1, Number(GNUTLS_HASHES)),
        "gnutls_hash_fast" => Chooses(0, Number(GNUTLS_HASHES)),
        "gnutls_hmac_init" => Chooses(1, Number(GNUTLS_MACS)),
        "gnutls_hmac_fast" => Chooses(0, Number(GNUTLS_MACS)),
        "gnutls_cipher_init" | "gnutls_aead_cipher_init" => Chooses(1, Number(GNUTLS_CIPHERS)),
        "CCCrypt" | "CCCryptorCreate" | "CCCryptorCreateWithMode" => match name {
            "CCCryptorCreateWithMode" => Chooses(2, InMode(1)),
            _ => Chooses(1, WithOptions(2)),
        },
        "CCHmac" => Chooses(0, Number(APPLE_MACS)),
        "CCHmacInit" => Chooses(1, Number(APPLE_MACS)),
        "BCryptOpenAlgorithmProvider" => Chooses(1, WideName),
        "NCryptCreatePersistedKey" => Chooses(2, WideName),
        "CryptCreateHash" | "CryptDeriveKey" | "CryptGenKey" => Chooses(1, Number(WINDOWS)),
        "SSL_CTX_ctrl" | "SSL_ctrl" => Control,
        "SSL_CTX_new" | "SSL_CTX_new_ex" | "SSL_new" | "SSL_connect" | "SSL_accept"
        | "SSL_do_handshake" | "SSLHandshake" | "gnutls_init" | "gnutls_handshake"
        | "mbedtls_ssl_setup" | "mbedtls_ssl_handshake" | "wolfSSL_CTX_new" | "wolfSSL_new"
        | "wolfSSL_connect" | "wolfSSL_accept" | "tls_connect" | "tls_handshake"
        | "s2n_negotiate" | "SSL_ImportFD" | "SSL_ForceHandshake" => Tls(None),
        "SSL_CTX_set_cipher_list"
        | "SSL_set_cipher_list"
        | "SSL_CTX_set_ciphersuites"
        | "SSL_set_ciphersuites"
        | "SSL_CTX_set1_groups"
        | "SSL_CTX_set1_curves"
        | "SSL_CTX_set1_groups_list"
        | "SSL_CTX_set1_curves_list"
        | "SSL_CipherPrefSet"
        | "SSL_CipherPrefSetDefault"
        | "gnutls_priority_init"
        | "gnutls_priority_init2"
        | "gnutls_priority_set_direct"
        | "mbedtls_ssl_conf_ciphersuites"
        | "wolfSSL_CTX_set_cipher_list"
        | "wolfSSL_set_cipher_list" => Unread(SUITES),
        "EVP_DigestSignInit" | "EVP_DigestSignInit_ex" | "EVP_DigestVerifyInit"
        | "EVP_DigestVerifyInit_ex" | "EVP_SignFinal" | "EVP_SignFinal_ex" | "EVP_VerifyFinal"
        | "EVP_VerifyFinal_ex" | "EVP_SealInit" | "EVP_OpenInit" | "EVP_PKEY_sign"
        | "EVP_PKEY_verify" | "EVP_PKEY_verify_recover" | "EVP_PKEY_encrypt"
        | "EVP_PKEY_decrypt" | "EVP_PKEY_derive" | "EVP_PKEY_encapsulate"
        | "EVP_PKEY_decapsulate" | "PKCS7_sign" | "PKCS7_encrypt" | "PKCS7_verify"
        | "PKCS7_decrypt" | "CMS_sign" | "CMS_encrypt" | "CMS_verify" | "CMS_decrypt"
        | "fcrypt"
        | "mbedtls_md_info_from_type" | "mbedtls_md_info_from_string"
        | "mbedtls_cipher_info_from_type" | "mbedtls_cipher_info_from_values"
        | "mbedtls_cipher_info_from_string" | "mbedtls_pk_sign" | "mbedtls_pk_verify"
        | "mbedtls_pk_encrypt" | "mbedtls_pk_decrypt" | "psa_generate_key" | "psa_import_key"
        | "psa_hash_compute" | "psa_hash_setup" | "psa_mac_compute" | "psa_mac_sign_setup"
        | "psa_aead_encrypt" | "psa_aead_decrypt" | "psa_cipher_encrypt" | "psa_cipher_decrypt"
        | "psa_sign_hash" | "psa_sign_message" | "psa_raw_key_agreement" | "psa_verify_hash"
        | "psa_verify_message" | "gcry_mac_open" | "gcry_kdf_derive" | "gcry_pk_sign"
        | "gcry_pk_verify" | "gcry_pk_encrypt" | "gcry_pk_decrypt" | "gcry_pk_genkey"
        | "gnutls_privkey_sign_data" | "gnutls_privkey_sign_data2" | "gnutls_privkey_sign_hash"
        | "gnutls_privkey_sign_hash2" | "gnutls_pubkey_verify_data2"
        | "gnutls_pubkey_verify_hash2" | "gnutls_pubkey_encrypt_data"
        | "gnutls_privkey_decrypt_data" | "gnutls_privkey_generate" | "gnutls_privkey_generate2"
        | "gnutls_x509_privkey_generate" | "gnutls_x509_privkey_generate2" | "gnutls_pbkdf2"
        | "wc_HashInit" | "wc_Hash" | "CryptEncrypt" | "CryptDecrypt" | "CryptSignHashA"
        | "CryptSignHashW" | "CryptVerifySignatureA" | "CryptVerifySignatureW"
        | "CryptProtectData" | "CryptUnprotectData" | "CryptSignMessage" | "BCryptHash"
        | "BCryptGenerateSymmetricKey" | "BCryptGenerateKeyPair" | "NCryptSignHash"
        // Windows 10 has fixed numbers for algorithms that these take.
        | "BCryptCreateHash" | "BCryptCreateMultiHash" | "BCryptImportKey"
        | "BCryptImportKeyPair" | "BCryptEncrypt" | "BCryptDecrypt" | "BCryptSignHash"
        | "BCryptVerifySignature" | "BCryptSecretAgreement" | "BCryptDeriveKey"
        | "BCryptDeriveKeyCapi" | "BCryptKeyDerivation"
        | "NCryptEncrypt" | "NCryptDecrypt" | "NCryptVerifySignature" | "SecKeyCreateSignature"
        | "SecKeyVerifySignature" | "SecKeyCreateEncryptedData" | "SecKeyCreateDecryptedData"
        | "SecKeyCreateRandomKey" | "SecKeyGeneratePair" | "SecKeyRawSign" | "SecKeyRawVerify"
        | "SecKeyCopyKeyExchangeResult" => Later,
        "SHA1" | "SHA224" | "SHA256" | "SHA384" | "SHA512" | "MD2" | "MD4" | "MD5" => {
            Meaning::Uses(vec![(hash(name)?, None)])
        }
        "AcquireCredentialsHandleA" | "AcquireCredentialsHandleW" => {
            Unread("uses TLS or another protocol of Windows, which is not read yet")
        }
        _ => return None,
    })
}

const VERSIONS: &[(&str, Option<&str>)] = &[
    ("SSLv23_", None),
    ("SSLv2_", Some("SSL 2.0")),
    ("SSLv3_", Some("SSL 3.0")),
    ("TLS_", None),
    ("TLSv1_", Some("1.0")),
    ("TLSv1_1_", Some("1.1")),
    ("TLSv1_2_", Some("1.2")),
    ("DTLS_", None),
    ("DTLSv1_", Some("DTLS 1.0")),
    ("DTLSv1_2_", Some("DTLS 1.2")),
    ("wolfSSLv23_", None),
    ("wolfTLS_", None),
    ("wolfTLSv1_2_", Some("1.2")),
    ("wolfTLSv1_3_", Some("1.3")),
];

/// The versions by the numbers they have on the wire.
pub(super) fn version(number: i64) -> Option<&'static str> {
    Some(match number {
        0x301 => "1.0",
        0x302 => "1.1",
        0x303 => "1.2",
        0x304 => "1.3",
        _ => return None,
    })
}

/// Whether a name is one that the tables here have, and not only the start of it.
pub(super) fn is_whole(name: &str) -> bool {
    STARTS.iter().any(|row| row.0 == name) || start(name).is_none() && function(name).is_some()
}

pub(super) fn has_exact_name(name: &str) -> bool {
    STARTS.iter().any(|row| row.0 == name) || system::exact(name).is_some() || exact(name).is_some()
}

/// Whether a name that is whole by itself is also what longer names begin with, and this
/// is how one of those goes on.
pub(super) fn goes_on(name: &str, rest: &str) -> bool {
    let digit = |letter: char| letter.is_ascii_digit();
    name.ends_with('_')
        || rest.starts_with('_')
        || name.trim_end_matches(digit).ends_with("_cfb") && rest.starts_with(digit)
        || name.ends_with("_Verify") && (rest.starts_with("Check") || rest.starts_with("Inline"))
}

fn start(name: &str) -> Option<Meaning> {
    if let Some(meaning) = swift::function(name).or_else(|| apple::constant(name)) {
        return Some(meaning);
    }
    // Functions that only tell a size.
    if name.starts_with("crypto_") && (name.ends_with("bytes") || name.ends_with("_primitive")) {
        return None;
    }
    let (_, algorithms, function) = row(name)?;
    let all: Vec<_> = algorithms
        .iter()
        .filter_map(|name| Some((sized(name)?, *function)))
        .collect();
    (!all.is_empty()).then_some(Meaning::Uses(all))
}

fn row(name: &str) -> Option<&'static Row> {
    let rows = STARTS.iter().filter(|row| name.starts_with(row.0));
    rows.max_by_key(|row| row.0.len())
}

/// Whether more letters follow right behind a name that ends in small letters or
/// digits. Rust and Go write texts without an end, so the next one follows, as in
/// `crypto_sign_openis_used`. A program that compares with `X25519DiffieHellman`
/// can hold its first 16 letters alone, and those run on, too.
pub(super) fn runs_on(name: &str) -> bool {
    row(name).is_some_and(|(start, ..)| {
        let rest = &name[start.len()..];
        rest.strip_prefix("DiffieHell")
            .is_some_and(|rest| !rest.starts_with("man"))
            || start.ends_with(|last: char| last.is_ascii_lowercase() || last.is_ascii_digit())
                && rest.starts_with(|next: char| next.is_ascii_lowercase())
    })
}

/// An algorithm of the tables here, which write a mode and a size behind it.
pub(super) fn sized(name: &str) -> Option<Algorithm> {
    if let Some(whole) = named(name) {
        return Some(whole);
    }
    let (first, last) = name.split_once('-')?;
    if let Some(curve) = curve(last) {
        return Some(named(first)?.with(Some(curve)));
    }
    let (rest, last) = name.rsplit_once('-')?;
    let bits = last.parse().ok().and_then(size);
    let rest = if bits.is_some() { rest } else { name };
    if let Some(known) = named(rest) {
        return Some(known.with(bits));
    }
    let (cipher, mode) = rest.split_once('-')?;
    Some(named(cipher)?.with(bits).in_mode(mode))
}

/// Algorithms by any of the names that C libraries take, such as `aes-256-gcm`,
/// `id-aes256-GCM`, `DES-EDE3-CBC`, `hmac(sha256)` or `RSA-SHA256`. None at all
/// unless every part of the name is known.
pub(super) fn spelled(text: &str) -> Vec<Known> {
    let known = |algorithm: Option<Algorithm>| -> Vec<Known> {
        algorithm.map(|one| (one, None)).into_iter().collect()
    };
    if text.len() < 3 || text.len() > 48 || !text.is_ascii() {
        return Vec::new();
    }
    if text
        .get(..8)
        .is_some_and(|start| start.eq_ignore_ascii_case("SLH-DSA-"))
    {
        return known(super::super::algorithms::newer_name(text));
    }
    let text = text.to_ascii_lowercase().replace('_', "-");
    let text = text.strip_prefix("id-").unwrap_or(&text);
    // The Linux kernel's way to put them together.
    if let Some((outer, inner)) = text.split_once('(') {
        let Some(inner) = inner.strip_suffix(')') else {
            return Vec::new();
        };
        return match outer {
            "hmac" => known(hmac(inner)),
            "cmac" => known(named("CMAC")),
            "cbc" | "ecb" | "ctr" | "gcm" | "ccm" | "cfb" | "ofb" | "xts" | "rfc4106" => spelled(
                &format!("{inner}-{}", if outer == "rfc4106" { "gcm" } else { outer }),
            ),
            "rfc7539" => known(named("ChaCha20-Poly1305")),
            _ => Vec::new(),
        };
    }
    // OpenSSL also says which SHA: `SHA2-256`.
    let plain = text.replacen("sha2-", "sha", 1);
    if let Some(hash) = hash(&plain) {
        return known(Some(hash));
    }
    let whole = match text {
        "md5-sha1" => {
            return ["MD5", "SHA-1"]
                .iter()
                .filter_map(|name| Some((named(name)?, None)))
                .collect()
        }
        "aes" => "AES",
        "argon2d" | "argon2i" | "argon2id" => "Argon2",
        "blake2bmac" => "BLAKE2b",
        "blake2smac" => "BLAKE2s",
        "chacha20-poly1305" => "ChaCha20-Poly1305",
        "xchacha20-poly1305" => "XChaCha20-Poly1305",
        "cmac" => "CMAC",
        "dh" => "DH",
        "dsa" => "DSA",
        "ecdh" => "ECDH",
        "ecdsa" => "ECDSA",
        "ed25519" => "Ed25519",
        "ed448" => "Ed448",
        "hkdf" => "HKDF",
        "hmac" => "HMAC",
        "ml-kem-512" | "mlkem512" => "ML-KEM-512",
        "ml-kem-768" | "mlkem768" => "ML-KEM-768",
        "ml-kem-1024" | "mlkem1024" => "ML-KEM-1024",
        "ml-dsa-44" | "mldsa44" => "ML-DSA-44",
        "ml-dsa-65" | "mldsa65" => "ML-DSA-65",
        "ml-dsa-87" | "mldsa87" => "ML-DSA-87",
        "pbkdf2" => "PBKDF2",
        "poly1305" => "Poly1305",
        "ripemd" => "RIPEMD-160",
        "rsa" => "RSA",
        "rsa-pss" | "rsassa-pss" => "RSASSA-PSS",
        "scrypt" => "scrypt",
        "siphash" => "SipHash",
        "sm2" => "SM2",
        "whirlpool" => "Whirlpool",
        "x25519" => "X25519",
        "x448" => "X448",
        _ => return cipher(text),
    };
    known(named(whole))
}

/// A cipher with its key size, its mode, and the hash some take with it.
fn cipher(text: &str) -> Vec<Known> {
    let mut parts = Vec::new();
    for part in text.split('-') {
        // `aes256` is two parts, and `des3` and `sha256` are one.
        let digits = part.find(|c: char| c.is_ascii_digit()).unwrap_or(0);
        let (word, number) = part.split_at(digits);
        if matches!(word, "aes" | "camellia" | "aria" | "serpent" | "twofish") {
            parts.extend([word, number]);
        } else {
            parts.push(part);
        }
    }
    let mut parts = parts.into_iter().filter(|part| !part.is_empty()).peekable();
    let name = match parts.next() {
        Some("aes") => "AES",
        Some("aria") => "ARIA",
        Some("bf" | "blowfish") => "Blowfish",
        Some("camellia") => "Camellia",
        Some("cast5") => "CAST5",
        Some("chacha20") => "ChaCha20",
        Some("3des" | "des3" | "tripledes") => "3DES",
        Some("des") => match parts.peek() {
            Some(&("ede" | "ede3")) => {
                parts.next();
                "3DES"
            }
            _ => "DES",
        },
        Some("idea") => "IDEA",
        Some("rc2") => "RC2",
        Some("rc4" | "arc4" | "arcfour") => "RC4",
        Some("salsa20") => "Salsa20",
        Some("seed") => "SEED",
        Some("serpent") => "Serpent",
        Some("sm4") => "SM4",
        Some("twofish") => "Twofish",
        _ => return Vec::new(),
    };
    let (mut found, mut bits, mut with_hash) = (name.to_owned(), None, None);
    while let Some(part) = parts.next() {
        match part {
            "128" | "192" | "256" => bits = part.parse().ok().and_then(size),
            // The size of a weak key, and variants of modes and padding.
            "40" | "64" | "pad" | "8" | "inv" => {}
            "cbc" | "ccm" | "ctr" | "ecb" => found = format!("{name}-{part}"),
            "gcm" if parts.peek() == Some(&"siv") => {
                parts.next();
                found = format!("{name}-GCM-SIV");
            }
            "gcm" => found = format!("{name}-gcm"),
            "cfb" | "cfb1" | "cfb8" | "cfb64" | "cfb128" => found = format!("{name}-cfb"),
            "ofb" | "ofb64" | "ofb128" => found = format!("{name}-ofb"),
            "ocb" | "siv" | "xts" => found = format!("{name}-{}", part.to_ascii_uppercase()),
            "wrap" | "wrap3" | "kw" | "kwp" => found = format!("{name}-KW"),
            "hmac" => {
                let Some(hash) = parts.next().and_then(hmac) else {
                    return Vec::new();
                };
                with_hash = Some((hash, None));
            }
            _ => return Vec::new(),
        }
    }
    // `des` alone is a word of several languages, and `seed` one of English.
    if found == name && bits.is_none() && matches!(text, "des" | "seed" | "idea" | "aria") {
        return Vec::new();
    }
    let algorithm = named(&found).or_else(|| {
        let mode = found.split_once('-').map(|(_, mode)| mode);
        let cipher = named(name)?;
        // A mode that has no name of its own there is still that cipher.
        Some(mode.map_or(cipher, |mode| cipher.in_mode(mode)))
    });
    let first = algorithm.map(|one| (one.with(bits), None));
    first.into_iter().chain(with_hash).collect()
}

/// What Windows calls them.
pub(super) const WINDOWS_NAMES: &[(&str, &str)] = &[
    ("3DES", "3DES"),
    ("3DES_112", "3DES"),
    ("AES", "AES"),
    ("AES-CMAC", "CMAC"),
    ("AES-GMAC", "AES-GCM"),
    ("DES", "DES"),
    ("DESX", "DES"),
    ("DH", "DH"),
    ("DSA", "DSA"),
    ("ECDH", "ECDH"),
    ("ECDH_P256", "ECDH-P-256"),
    ("ECDH_P384", "ECDH-P-384"),
    ("ECDH_P521", "ECDH-P-521"),
    ("ECDSA", "ECDSA"),
    ("ECDSA_P256", "ECDSA-P-256"),
    ("ECDSA_P384", "ECDSA-P-384"),
    ("ECDSA_P521", "ECDSA-P-521"),
    ("ML-DSA", "ML-DSA"),
    ("ML-KEM", "ML-KEM"),
    ("PBKDF2", "PBKDF2"),
    ("RC2", "RC2"),
    ("RC4", "RC4"),
    ("RSA", "RSA"),
    ("RSA_SIGN", "RSA"),
    ("MD2", "MD2"),
    ("MD4", "MD4"),
    ("MD5", "MD5"),
    ("SHA1", "SHA-1"),
    ("SHA256", "SHA-256"),
    ("SHA384", "SHA-384"),
    ("SHA512", "SHA-512"),
    ("SHA3-256", "SHA3-256"),
    ("SHA3-384", "SHA3-384"),
    ("SHA3-512", "SHA3-512"),
];

pub(super) fn windows(text: &str) -> Vec<Known> {
    WINDOWS_NAMES
        .iter()
        .find(|(name, _)| *name == text)
        .and_then(|(_, algorithm)| sized(algorithm))
        .map(|one| (one, None))
        .into_iter()
        .collect()
}

/// A function of C++ as its source has it: `app::Auth::login` instead of
/// `_ZN3app4Auth5loginEv`. Those with templates stay as they are.
pub(super) fn readable(name: &str) -> String {
    let parts = || {
        let rest = name.strip_prefix("_Z")?;
        let (mut rest, nested) = match rest.strip_prefix('N') {
            Some(rest) => (rest.trim_start_matches(['K', 'V', 'r', 'R', 'O']), true),
            None => (rest.strip_prefix('L').unwrap_or(rest), false),
        };
        let mut parts: Vec<&str> = Vec::new();
        loop {
            if !rest.as_bytes().first().is_some_and(u8::is_ascii_digit) {
                break;
            }
            let (part, behind) = system::identifier(rest)?;
            parts.push(match part {
                "_GLOBAL__N_1" => "(anonymous namespace)",
                _ => part,
            });
            rest = behind.strip_prefix('L').unwrap_or(behind);
            if !nested {
                break;
            }
        }
        let class = *parts.last()?;
        let destroys = format!("~{class}");
        let ends = match rest.as_bytes() {
            // What makes and what destroys an object.
            [b'C', _, b'E', ..] if nested => [class].to_vec(),
            [b'D', _, b'E', ..] if nested => [&*destroys].to_vec(),
            [b'E', ..] if nested => Vec::new(),
            [b'I' | b'S', ..] => return None,
            _ if nested => return None,
            _ => Vec::new(),
        };
        parts.extend(ends);
        Some(parts.join("::"))
    };
    parts().unwrap_or_else(|| name.to_owned())
}

/// A program's own functions, by names like `sha256_transform`, `MD5Update` or
/// `aes_encrypt_block`: an algorithm, and what a part of one does.
pub(super) fn implementation(name: &str) -> Option<Algorithm> {
    const DOES: &[&str] = &[
        "block",
        "blocks",
        "compress",
        "crypt",
        "decrypt",
        "digest",
        "do",
        "encrypt",
        "expand",
        "final",
        "finalize",
        "finish",
        "hash",
        "init",
        "key",
        "process",
        "schedule",
        "set",
        "setkey",
        "setup",
        "stream",
        "sum",
        "transform",
        "update",
    ];
    let name = name.trim_start_matches('_');
    if name.len() > 64 || !name.is_ascii() {
        return None;
    }
    let lower = name.to_ascii_lowercase();
    let (start, algorithm) = IMPLEMENTED
        .iter()
        .find(|(start, _)| lower.starts_with(start))?;
    // One called `rc4` or `sha256` does all of it. A word such as `serpent` can
    // be anything.
    if lower == *start && start.contains(|c: char| c.is_ascii_digit() || lower == "arcfour") {
        return named(algorithm);
    }
    // Where the next word starts: behind a line, or at a capital letter.
    let rest = &name[start.len()..];
    let rest = rest.strip_prefix('_').or_else(|| {
        let small = name.starts_with(|c: char| c.is_ascii_lowercase());
        let capital = rest.starts_with(|c: char| c.is_ascii_uppercase());
        (capital || !small).then_some(rest)
    })?;
    let rest = rest.to_ascii_lowercase();
    let word = rest.split('_').next()?;
    DOES.contains(&word).then(|| named(algorithm)).flatten()
}

const IMPLEMENTED: &[(&str, &str)] = &[
    ("aes128", "AES"),
    ("aes192", "AES"),
    ("aes256", "AES"),
    ("aes", "AES"),
    ("arcfour", "RC4"),
    ("blake2b", "BLAKE2b"),
    ("blake2s", "BLAKE2s"),
    ("blake3", "BLAKE3"),
    ("blowfish", "Blowfish"),
    ("camellia", "Camellia"),
    ("chacha20", "ChaCha20"),
    ("chacha", "ChaCha20"),
    ("curve25519", "X25519"),
    ("des3", "3DES"),
    ("ed25519", "Ed25519"),
    ("hmac_md5", "HMAC-MD5"),
    ("hmac_sha1", "HMAC-SHA-1"),
    ("hmac_sha256", "HMAC-SHA-256"),
    ("hmac_sha512", "HMAC-SHA-512"),
    ("md4", "MD4"),
    ("md5", "MD5"),
    ("poly1305", "Poly1305"),
    ("rc4", "RC4"),
    ("rijndael", "AES"),
    ("ripemd160", "RIPEMD-160"),
    ("rmd160", "RIPEMD-160"),
    ("salsa20", "Salsa20"),
    ("serpent", "Serpent"),
    ("sha1", "SHA-1"),
    ("sha224", "SHA-224"),
    ("sha256", "SHA-256"),
    ("sha384", "SHA-384"),
    ("sha512", "SHA-512"),
    ("twofish", "Twofish"),
    ("whirlpool", "Whirlpool"),
    ("x25519", "X25519"),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_algorithm_names_are_not_split() {
        let mut names: std::collections::BTreeSet<_> =
            [include_str!("names.rs"), include_str!("system.rs")]
                .into_iter()
                .flat_map(|source| source.split('"'))
                .filter(|word| {
                    !word.is_empty()
                        && word
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                })
                .map(str::to_owned)
                .collect();
        for (start, _) in VERSIONS {
            for ending in ["method", "client_method", "server_method"] {
                names.insert(format!("{start}{ending}"));
            }
        }
        let mut checked = 0;
        for name in names {
            let reports_algorithm = match function(&name) {
                Some(Meaning::Tls(_)) => true,
                Some(Meaning::Uses(all)) => !all.is_empty(),
                _ => false,
            };
            if !reports_algorithm || !has_exact_name(&name) {
                continue;
            }
            checked += 1;
            for at in 0_u64..64 {
                let len = name.len() as u64;
                if matches!(len, 8 | 16 | 32) && at.is_multiple_of(len) {
                    continue;
                }
                assert!(!super::super::is_joined(&name, at), "{name} at {at}");
            }
        }
        assert!(checked > 0);
    }

    fn names(all: &[Known]) -> Vec<String> {
        all.iter().map(|(one, _)| one.full_name()).collect()
    }

    #[test]
    fn every_row_names_a_known_algorithm() {
        for (start, algorithms, _) in STARTS {
            for name in *algorithms {
                assert!(sized(name).is_some(), "{start}: {name}");
            }
        }
        let numbers = [
            KEYS,
            CURVES,
            GCRY_HASHES,
            GCRY_CIPHERS,
            GNUTLS_HASHES,
            GNUTLS_MACS,
            GNUTLS_CIPHERS,
            APPLE_CIPHERS,
            APPLE_MACS,
            WINDOWS,
        ];
        for (number, name) in numbers.into_iter().flatten() {
            assert!(sized(name).is_some(), "{number}: {name}");
        }
        for (start, name) in IMPLEMENTED {
            assert!(named(name).is_some(), "{start}: {name}");
        }
    }

    #[test]
    fn functions_name_algorithms() {
        for (function_name, expected) in [
            ("EVP_md5", &["MD5"][..]),
            ("EVP_sha3_256", &["SHA3-256"]),
            ("EVP_sha512_256", &["SHA-512/256"]),
            ("EVP_blake2b512", &["BLAKE2b-512"]),
            ("EVP_md5_sha1", &["MD5", "SHA-1"]),
            ("EVP_aes_256_gcm", &["AES-GCM-256"]),
            ("EVP_aes_128_cfb8", &["AES-CFB-128"]),
            ("EVP_aes_256_wrap_pad", &["AES-KW-256"]),
            (
                "EVP_aes_128_cbc_hmac_sha256",
                &["AES-CBC-128", "HMAC-SHA-256"],
            ),
            ("EVP_aes_256_xts", &["AES-XTS-256"]),
            ("EVP_des_ede3_cbc", &["3DES-CBC"]),
            ("EVP_des_cbc", &["DES-CBC"]),
            ("EVP_rc2_40_cbc", &["RC2-CBC"]),
            ("EVP_chacha20_poly1305", &["ChaCha20-Poly1305"]),
            ("EVP_aead_aes_128_gcm_siv", &["AES-GCM-SIV-128"]),
            ("EVP_camellia_256_ctr", &["Camellia-CTR-256"]),
            ("RSA_verify_PKCS1_PSS_mgf1", &["RSASSA-PSS"]),
            ("SHA256_Init", &["SHA-256"]),
            ("SHA256", &["SHA-256"]),
            ("DES_ede3_cbc_encrypt", &["3DES-CBC"]),
            ("crypto_box_easy", &["X25519", "XSalsa20-Poly1305"]),
            ("crypto_sign_verify_detached", &["Ed25519"]),
            ("nettle_sha512_256_digest", &["SHA-512/256"]),
        ] {
            let Some(Meaning::Uses(all)) = function(function_name) else {
                panic!("{function_name}");
            };
            assert_eq!(names(&all), expected, "{function_name}");
        }
        for silent in [
            "EVP_enc_null",
            "EVP_read_pw_string",
            "RSA_free",
            "crypto_box_seedbytes",
            "AES_options",
            "EVP_MD_CTX_new",
            "MD5",
            "printf",
        ] {
            assert!(silent == "MD5" || function(silent).is_none(), "{silent}");
        }
        assert_eq!(
            function("TLSv1_1_client_method"),
            Some(Meaning::Tls(Some("1.1")))
        );
    }

    #[test]
    fn names_are_read_whole_or_not_at_all() {
        for (text, expected) in [
            ("AES-256-GCM", &["AES-GCM-256"][..]),
            ("id-aes256-GCM", &["AES-GCM-256"]),
            ("aes256", &["AES-256"]),
            ("DES-EDE3-CBC", &["3DES-CBC"]),
            ("SHA2-256", &["SHA-256"]),
            ("SHA2-512/256", &["SHA-512/256"]),
            ("hmac(sha256)", &["HMAC-SHA-256"]),
            ("cbc(aes)", &["AES-CBC"]),
            ("ML-KEM-768", &["ML-KEM-768"]),
            ("des", &[]),
            ("des moines", &[]),
            ("aes-256-gcm is off", &[]),
            ("aes-fish", &[]),
            ("hash", &[]),
        ] {
            assert_eq!(names(&spelled(text)), expected, "{text}");
        }
    }

    #[test]
    fn a_name_that_runs_into_the_next_text_is_seen() {
        for (name, expected) in [
            ("crypto_sign_openis_used_elsewhere", true),
            ("crypto_sign_open", false),
            ("X25519", false),
            ("X25519_keypair", false),
            ("X25519Kyber768Draft00", false),
            ("X25519DiffieHellman", false),
            ("X25519DiffieHellgnutls_hmac_init", true),
            ("crypto_sign_open_detached", false),
            ("crypto_auth_hmacsha512256", false),
            ("AES_cbc_encrypt", false),
            ("SHA256_Init", false),
            ("wc_AesGcmEncrypt", false),
            ("printf", false),
        ] {
            assert_eq!(runs_on(name), expected, "{name}");
        }
    }

    #[test]
    fn functions_of_cpp_are_told_as_written() {
        for (name, expected) in [
            ("main", "main"),
            ("_Z5loginPKc", "login"),
            ("_ZL5loginv", "login"),
            ("_ZN3app4Auth5loginEv", "app::Auth::login"),
            ("_ZNK3app4AuthC2Ev", "app::Auth::Auth"),
            ("_ZN3app4AuthD1Ev", "app::Auth::~Auth"),
            ("_ZN12_GLOBAL__N_15loginEv", "(anonymous namespace)::login"),
            ("_Z5loginIiEvT_", "_Z5loginIiEvT_"),
            ("_ZN99x", "_ZN99x"),
            ("_ZN3\u{e9}\u{e9}", "_ZN3\u{e9}\u{e9}"),
        ] {
            assert_eq!(readable(name), expected);
        }
    }

    #[test]
    fn own_implementations_are_known_by_what_they_do() {
        for (name, expected) in [
            ("sha256_transform", Some("SHA-256")),
            ("MD5Update", Some("MD5")),
            ("aes_encrypt_block", Some("AES")),
            ("AES_CBC_encrypt_buffer", None),
            ("sha256sum", None),
            ("description_init", None),
            ("aesthetic_init", None),
        ] {
            let found = implementation(name).map(|one| one.full_name());
            assert_eq!(found.as_deref(), expected, "{name}");
        }
    }
}
