use super::Call;

/// Calls that introduce or name an algorithm. Checked against crypto.erl in
/// OTP 21.3, 23.3, 25.3.2.8 and 28.5.0.11, and the older wrappers in OTP 17.5.
pub(super) fn operation(function: &str, arity: usize) -> Option<Call> {
    Some(match arity {
        1 if at!(function, b"hash_init") => Call::Hash(0),
        2 if at!(function, b"hash") => Call::Hash(0),
        3 if at!(function, b"hash_xof") => Call::Hash(0),
        3 | 4 if at!(function, b"mac") => Call::Mac,
        2 | 3 if at!(function, b"mac_init") => Call::Mac,
        4 | 5 if at!(function, b"macN") => Call::Mac,
        3 | 4 if at!(function, b"crypto_init") => Call::Cipher(None),
        4 | 5 if at!(function, b"crypto_one_time") => Call::Cipher(None),
        4 if at!(function, b"crypto_one_time_aead_init") => Call::Cipher(None),
        6 | 7 if at!(function, b"crypto_one_time_aead") => Call::Cipher(None),
        4 if at!(function, b"crypto_one_time_aead") => Call::Runtime,
        4 | 5 if at!(function, b"sign") => Call::Sign("sign"),
        5 | 6 if at!(function, b"verify") => Call::Sign("verify"),
        2 | 3 if at!(function, b"generate_key") => Call::Key(1),
        4 if at!(function, b"compute_key") => Call::Key(3),
        5 if at!(function, b"pbkdf2_hmac") => Call::Pbkdf2(0),
        2 if at!(function, b"hmac_init") => Call::Hmac(0),
        3 | 4 if at!(function, b"hmac") => Call::Hmac(0),
        4 if at!(function, b"hmac_n") => Call::Hmac(0),
        3 | 4 if at!(function, b"block_encrypt") => Call::Cipher(Some("encrypt")),
        3 | 4 if at!(function, b"block_decrypt") => Call::Cipher(Some("decrypt")),
        2 | 3 if at!(function, b"stream_init") => Call::Cipher(None),
        2 if at!(function, b"stream_encrypt", b"stream_decrypt") => Call::Runtime,
        3 | 4 if at!(function, b"cmac") => Call::Plain("CMAC", "tag"),
        2 if at!(function, b"poly1305") => Call::Plain("Poly1305", "tag"),
        0 if at!(function, b"md4_init") => Call::Plain("MD4", "digest"),
        1 if at!(function, b"md4", b"md4_final") => Call::Plain("MD4", "digest"),
        2 if at!(function, b"md4_update") => Call::Plain("MD4", "digest"),
        0 if at!(function, b"md5_init") => Call::Plain("MD5", "digest"),
        1 if at!(function, b"md5", b"md5_final") => Call::Plain("MD5", "digest"),
        2 if at!(function, b"md5_update") => Call::Plain("MD5", "digest"),
        0 if at!(function, b"sha_init") => Call::Plain("SHA-1", "digest"),
        1 if at!(function, b"sha", b"sha_final") => Call::Plain("SHA-1", "digest"),
        2 if at!(function, b"sha_update") => Call::Plain("SHA-1", "digest"),
        1 if at!(function, b"sha224") => Call::Plain("SHA-224", "digest"),
        1 if at!(function, b"sha256") => Call::Plain("SHA-256", "digest"),
        1 if at!(function, b"sha384") => Call::Plain("SHA-384", "digest"),
        1 if at!(function, b"sha512") => Call::Plain("SHA-512", "digest"),
        2 | 3 if at!(function, b"sha_mac", b"sha_mac_96") => Call::Plain("HMAC-SHA-1", "tag"),
        2 if at!(function, b"md5_mac", b"md5_mac_96") => Call::Plain("HMAC-MD5", "tag"),
        2 | 3 if at!(function, b"rsa_sign") => Call::LegacySign("RSASSA-PKCS1", "sign", arity == 3),
        3 | 4 if at!(function, b"rsa_verify") => {
            Call::LegacySign("RSASSA-PKCS1", "verify", arity == 4)
        }
        2 | 3 if at!(function, b"dss_sign") => Call::LegacySign("DSA", "sign", arity == 3),
        3 | 4 if at!(function, b"dss_verify") => Call::LegacySign("DSA", "verify", arity == 4),
        2 if at!(function, b"rsa_generate_key") => Call::Plain("RSA", "keygen"),
        3 if at!(function, b"rsa_public_encrypt", b"rsa_private_encrypt") => {
            Call::Rsa("encrypt", 2)
        }
        3 if at!(function, b"rsa_private_decrypt", b"rsa_public_decrypt") => {
            Call::Rsa("decrypt", 2)
        }
        4 if at!(function, b"public_encrypt", b"private_encrypt") => Call::Rsa("encrypt", 3),
        4 if at!(function, b"private_decrypt", b"public_decrypt") => Call::Rsa("decrypt", 3),
        1 | 2 if at!(function, b"dh_generate_key") => Call::Plain("DH", "keygen"),
        2 if at!(function, b"dh_generate_parameters") => Call::Plain("DH", "generate"),
        1 if at!(function, b"dh_check") => Call::Plain("DH", "other"),
        3 if at!(function, b"dh_compute_key") => Call::Plain("DH", "keyderive"),
        1 | 2 if at!(function, b"ecdh_generate_key") => Call::Plain("ECDH", "keygen"),
        3 if at!(function, b"ecdh_compute_key") => Call::Plain("ECDH", "keyderive"),
        2 if at!(function, b"encapsulate_key") => Call::Runtime,
        3 if at!(function, b"decapsulate_key") => Call::Runtime,
        _ => return None,
    })
}

/// Queries, helpers, and continuations whose algorithm was selected when the
/// context was made. Any other unclassified crypto import is reported.
pub(super) fn no_algorithm(function: &str, arity: usize) -> bool {
    match arity {
        0 => at!(
            function,
            b"start",
            b"stop",
            b"info",
            b"info_lib",
            b"info_fips",
            b"supports",
            b"version",
            b"module_info",
            b"rand_seed",
            b"rand_seed_s",
            b"ec_curves"
        ),
        1 => at!(
            function,
            b"supports",
            b"hash_info",
            b"cipher_info",
            b"bytes_to_integer",
            b"hash_final",
            b"mac_final",
            b"hmac_final",
            b"crypto_final",
            b"crypto_get_data",
            b"strong_rand_bytes",
            b"strong_rand_range",
            b"rand_seed",
            b"module_info",
            b"ec_curve"
        ),
        2 => at!(
            function,
            b"exor",
            b"hash_equals",
            b"equal_const_time",
            b"rand_uniform",
            b"hash_update",
            b"hash_final_xof",
            b"mac_update",
            b"mac_finalN",
            b"crypto_update",
            b"hmac_update",
            b"hmac_final_n",
            b"format_error",
            b"next_iv"
        ),
        3 => at!(function, b"mod_pow", b"next_iv"),
        4 => at!(function, b"packed_openssl_version"),
        _ => false,
    }
}
