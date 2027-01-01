//! Public names of system libraries. Short LibTomCrypt names need a header or
//! linked library before they can be used.

use super::super::algorithms::hmac;
use super::names::{sized, spelled, By, Known, Meaning};
use crate::{mark, turned};

pub(super) const CRYPTOPP: &str = "uses Crypto++, with types or calls that are not read";
pub(super) const BOTAN: &str = "uses Botan, with types or calls that are not read";
pub(super) const TOMCRYPT: &str =
    "uses LibTomCrypt, with functions or descriptors that are not read";
const NSS: &str = "uses NSS, with functions that are not read";
const SOFTOKEN: &str = "uses NSS softoken, with mechanisms or calls that are not read";
const XCRYPT: &str = "uses libxcrypt, with functions that are not read";
pub(super) const CRYPT_SETTING: &str =
    "hashes a password with crypt, and the start of its setting, which chooses how, is not read";
const SSH: &str = "uses libssh, whose algorithms are not listed yet";
const GSS: &str = "uses GSS-API, whose mechanisms are not read";
const SSH2: &str = "uses libssh2, whose algorithms are not listed yet";
const S2N: &str = "uses s2n, whose algorithms are not listed yet";
const KERBEROS: &str = "uses Kerberos, whose algorithms are not listed yet";

pub(super) const DEFERRED: &[(&[&str], &str)] = &[
    (&["libssh", "ssh"], SSH),
    (&["libssh2", "ssh2"], SSH2),
    (&["libs2n", "s2n"], S2N),
    (
        &["libkrb5", "libgssapi_krb5", "libk5crypto", "krb5"],
        KERBEROS,
    ),
];

const TOMCRYPT_STARTS: &[&str] = &[
    "aes_",
    "rijndael_",
    "sha1_",
    "sha224_",
    "sha256_",
    "sha384_",
    "sha512_",
    "sha3_",
    "md2_",
    "md4_",
    "md5_",
    "rmd128_",
    "rmd160_",
    "rmd256_",
    "rmd320_",
    "ecc_",
    "rsa_",
    "dsa_",
    "chacha_",
    "poly1305_",
    "hmac_",
    "ctr_",
    "cbc_",
    "ecb_",
    "cfb_",
    "ofb_",
    "gcm_",
    "ccm_",
    "ltc_",
    "register_",
    "unregister_",
    "find_hash",
    "find_cipher",
    "find_prng",
    "hash_memory",
    "blake2b_",
    "blake2bmac_",
    "blake2smac_",
    "chacha20_prng_",
    "chc_",
    "blake2s_",
    "chacha20poly1305_",
    "salsa20_",
    "xsalsa20_",
    "sosemanuk_",
    "rabbit_",
    "rc4_",
    "sober128_",
    "eax_",
    "ocb_",
    "ocb3_",
    "omac_",
    "pmac_",
    "xcbc_",
    "f8_",
    "f9_",
    "pelican_",
    "lrw_",
    "xts_",
    "dh_",
    "ed25519_",
    "x25519_",
    "hkdf_",
    "pkcs_1_",
    "pkcs_5_",
    "katja_",
    "yarrow_",
    "fortuna_",
    "sprng_",
    "rng_",
    "anubis_",
    "khazad_",
    "kasumi_",
    "noekeon_",
    "skipjack_",
    "xtea_",
    "multi2_",
    "rc5_",
    "rc6_",
    "safer_",
    "saferp_",
    "blowfish_",
    "camellia_",
    "des_",
    "des3_",
    "cast5_",
    "kseed_",
    "rc2_",
    "twofish_",
];

#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) enum Library {
    TomCrypt,
    CryptoPP,
    Botan,
    Nss,
    Softoken,
    Xcrypt,
    Ssh,
    Gss,
}

impl Library {
    pub(super) fn of(name: &str) -> Option<Self> {
        use Library::{Botan, CryptoPP, Gss, Nss, Softoken, Ssh, TomCrypt, Xcrypt};
        let name = name.rsplit(['/', '\\']).next().unwrap_or(name);
        [
            (TomCrypt, super::TOMCRYPT_LIBRARIES),
            (CryptoPP, &["libcrypto++", "libcryptopp", "cryptopp"][..]),
            (Botan, &["libbotan", "botan"][..]),
            (Nss, &["libnss3", "libnssutil3", "libssl3", "nss3"][..]),
            (Softoken, &["libsoftokn3", "softokn3"][..]),
            (Xcrypt, &["libcrypt", "libxcrypt"][..]),
            (Ssh, &["libssh", "ssh"][..]),
            (Gss, &["libgssapi_krb5", "libgssapi"][..]),
        ]
        .into_iter()
        .find_map(|(library, names)| super::is_one_of(name, names).then_some(library))
    }

    pub(super) fn unread(self) -> &'static str {
        match self {
            Self::TomCrypt => TOMCRYPT,
            Self::CryptoPP => CRYPTOPP,
            Self::Botan => BOTAN,
            Self::Nss => NSS,
            Self::Softoken => SOFTOKEN,
            Self::Xcrypt => XCRYPT,
            Self::Ssh => SSH,
            Self::Gss => GSS,
        }
    }

    /// Public declaration names from the LibTomCrypt 1.18.2, libssh 0.10.6
    /// and MIT Kerberos 1.21.3 GSS-API headers.
    pub(super) fn exported(self, word: &str) -> bool {
        use std::{collections::HashSet, sync::LazyLock};
        if word.len() > 128 {
            return false;
        }
        static EXPORTS: LazyLock<[HashSet<&str>; 3]> = LazyLock::new(|| {
            let mut groups = include_str!("system-exports.txt").split("\n\n");
            std::array::from_fn(|_| groups.next().unwrap_or_default().lines().collect())
        });
        let index = match self {
            Self::TomCrypt => 0,
            Self::Ssh => 1,
            Self::Gss => 2,
            _ => return false,
        };
        EXPORTS[index].contains(word)
    }

    pub(super) fn project_names(self) -> bool {
        matches!(self, Self::TomCrypt | Self::Ssh | Self::Gss)
    }

    pub(super) fn resembles(self, word: &str) -> bool {
        match self {
            Self::TomCrypt => has_prefix(word, TOMCRYPT_STARTS) || self.exported(word),
            Self::Nss => has_prefix(
                word,
                &[
                    "NSS_", "PK11_", "PK11SDR_", "SECOID_", "SEC_", "SECITEM_", "SGN_", "VFY_",
                    "SECKEY_", "PBE_", "HASH_", "SSL_", "DTLS_", "CERT_", "CRL_", "PKIX_", "PKCS",
                    "PORT_", "ATOB_", "BTOA_", "PL_", "PR_",
                ],
            ),
            Self::Botan => {
                word.starts_with("botan_")
                    || word.starts_with("_Z")
                        && matches!(cpp_unread(word), Some(Meaning::Unread(BOTAN)))
            }
            Self::CryptoPP => {
                word.starts_with("_Z")
                    && matches!(cpp_unread(word), Some(Meaning::Unread(CRYPTOPP)))
            }
            Self::Softoken => has_prefix(word, &["C_", "FC_", "NSC_"]),
            Self::Xcrypt => word.starts_with("crypt_") || self.harmless(word),
            Self::Ssh => has_prefix(word, &["ssh_", "sftp_", "sftpx_"]),
            Self::Gss => word.starts_with("gss_"),
        }
    }

    pub(super) fn harmless(self, word: &str) -> bool {
        match self {
            Self::TomCrypt => {
                let starts = ["der_", "base64_", "base64url_", "adler32_", "crc32_"];
                starts.iter().any(|start| word.starts_with(start))
                    || word.ends_with("_test")
                    || word.ends_with("_keysize")
                    || matches!(
                        word,
                        "error_to_string"
                            | "zeromem"
                            | "burn_stack"
                            | "mem_neq"
                            | "compare_testvector"
                            | "crypt_argchk"
                            | "crypt_build_settings"
                            | "crypt_get_constant"
                            | "crypt_list_all_constants"
                            | "crypt_get_size"
                            | "crypt_list_all_sizes"
                            | "cipher_is_valid"
                            | "hash_is_valid"
                            | "prng_is_valid"
                            | "ltm_desc"
                            | "ltc_mp"
                            | "ltc_ecc_sets"
                    )
            }
            Self::Botan => matches!(
                word,
                "botan_version_string"
                    | "botan_version_major"
                    | "botan_version_minor"
                    | "botan_version_patch"
                    | "botan_version_datestamp"
                    | "botan_ffi_api_version"
                    | "botan_ffi_supports_api"
                    | "botan_error_description"
                    | "botan_scrub_mem"
                    | "botan_constant_time_compare"
                    | "botan_hex_encode"
                    | "botan_hex_decode"
                    | "botan_base64_encode"
                    | "botan_base64_decode"
            ),
            Self::Nss => {
                has_prefix(word, &["ATOB_", "BTOA_", "PL_", "PR_", "PORT_"])
                    || has_prefix(
                        word,
                        &["CERT_List", "CERT_AddCertToList", "CERT_FindCertBy"],
                    )
                    || matches!(
                        word.strip_suffix("_Util").unwrap_or(word),
                        "NSS_Init"
                            | "NSS_NoDB_Init"
                            | "NSS_Initialize"
                            | "NSS_Shutdown"
                            | "NSS_InitContext"
                            | "NSS_ShutdownContext"
                            | "NSS_VersionCheck"
                            | "NSS_GetVersion"
                            | "SECITEM_AllocItem"
                            | "SECITEM_FreeItem"
                            | "SECITEM_ZfreeItem"
                            | "SECITEM_DupItem"
                            | "PK11_FreeSlot"
                            | "PK11_FreeSymKey"
                            | "PK11_DestroyContext"
                            | "PK11_Authenticate"
                            | "CERT_AsciiToName"
                            | "CERT_NameToAscii"
                            | "CERT_NameToAsciiInvertible"
                            | "CERT_CopyName"
                            | "CERT_CompareName"
                            | "CERT_DestroyName"
                            | "CERT_DupCertificate"
                            | "CERT_DestroyCertificate"
                            | "CERT_DestroyCertificateRequest"
                            | "CERT_GetDefaultCertDB"
                            | "CERT_GetCertChainFromCert"
                            | "CERT_GetCertNicknames"
                            | "CERT_GetCommonName"
                            | "CERT_GetCountryName"
                            | "CERT_GetLocalityName"
                            | "CERT_GetStateName"
                            | "CERT_GetOrgName"
                            | "CERT_GetOrgUnitName"
                            | "CERT_NewCertList"
                            | "CERT_DupCertList"
                            | "CERT_DestroyCertList"
                            | "CERT_DestroyCertificateList"
                            | "CERT_RemoveCertListNode"
                    )
            }
            Self::Xcrypt => matches!(word, "crypt_checksalt" | "crypt_preferred_method"),
            Self::Softoken => matches!(
                word.strip_prefix("NS")
                    .or_else(|| word.strip_prefix('F'))
                    .unwrap_or(word),
                "C_Initialize"
                    | "C_Finalize"
                    | "C_GetInfo"
                    | "C_GetSlotInfo"
                    | "C_GetSlotList"
                    | "C_GetTokenInfo"
                    | "C_OpenSession"
                    | "C_CloseSession"
                    | "C_CloseAllSessions"
                    | "C_GetSessionInfo"
                    | "C_Login"
                    | "C_Logout"
            ),
            Self::CryptoPP | Self::Ssh | Self::Gss => false,
        }
    }
}

pub(super) fn has_prefix(word: &str, prefixes: &[&str]) -> bool {
    prefixes.iter().any(|prefix| word.starts_with(prefix))
}

fn uses(algorithm: &str, action: Option<&'static str>) -> Option<Meaning> {
    Some(Meaning::Uses(vec![(sized(algorithm)?, action)]))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::crypto) enum Registry {
    Hash,
    Cipher,
    Prng,
}

impl Registry {
    pub(super) fn register(self) -> &'static str {
        match self {
            Self::Hash => "register_hash",
            Self::Cipher => "register_cipher",
            Self::Prng => "register_prng",
        }
    }

    pub(super) fn find(self) -> &'static str {
        match self {
            Self::Hash => "find_hash",
            Self::Cipher => "find_cipher",
            Self::Prng => "find_prng",
        }
    }

    pub(super) fn descriptor(self, name: &str) -> Vec<Known> {
        self.algorithm(name.strip_suffix("_desc").unwrap_or(""))
    }

    pub(super) fn algorithm(self, name: &str) -> Vec<Known> {
        let canonical = match (self, name) {
            (Self::Hash, "md2") => "MD2",
            (Self::Hash, "md4") => "MD4",
            (Self::Hash, "md5") => "MD5",
            (Self::Hash, "sha1") => "SHA-1",
            (Self::Hash, "sha224") => "SHA-224",
            (Self::Hash, "sha256") => "SHA-256",
            (Self::Hash, "sha384") => "SHA-384",
            (Self::Hash, "sha512") => "SHA-512",
            (Self::Hash, "sha512_224" | "sha512-224") => "SHA-512/224",
            (Self::Hash, "sha512_256" | "sha512-256") => "SHA-512/256",
            (Self::Hash, "sha3_224" | "sha3-224") => "SHA3-224",
            (Self::Hash, "sha3_256" | "sha3-256") => "SHA3-256",
            (Self::Hash, "sha3_384" | "sha3-384") => "SHA3-384",
            (Self::Hash, "sha3_512" | "sha3-512") => "SHA3-512",
            (Self::Hash, "rmd160") => "RIPEMD-160",
            (Self::Hash, "tiger") => "Tiger",
            (Self::Hash, "whirlpool") => "Whirlpool",
            (Self::Cipher, "aes" | "aes_enc" | "rijndael" | "rijndael_enc") => "AES",
            (Self::Cipher, "des") => "DES",
            (Self::Cipher, "3des" | "des3") => "3DES",
            (Self::Cipher, "blowfish") => "Blowfish",
            (Self::Cipher, "camellia") => "Camellia",
            (Self::Cipher, "cast5") => "CAST5",
            (Self::Cipher, "kseed") => "SEED",
            (Self::Cipher, "rc2") => "RC2",
            (Self::Cipher, "twofish") => "Twofish",
            (Self::Prng, "rc4") => "RC4",
            _ => return Vec::new(),
        };
        sized(canonical)
            .map(|one| (one, None))
            .into_iter()
            .collect()
    }
}

pub(super) fn index_mode(all: Vec<Known>, mode: Option<&str>) -> Vec<Known> {
    all.into_iter()
        .filter_map(|(algorithm, action)| {
            let algorithm = match mode {
                Some("HMAC") => hmac(algorithm.name)?,
                Some(mode) => algorithm.in_mode(&mode.to_ascii_lowercase()),
                None => algorithm,
            };
            Some((algorithm, action))
        })
        .collect()
}

pub(super) fn tomcrypt(name: &str) -> Option<Meaning> {
    use Registry::{Cipher, Hash, Prng};
    if Library::TomCrypt.harmless(name) {
        return Some(Meaning::Uses(Vec::new()));
    }
    for registry in [Hash, Cipher, Prng] {
        if name == registry.register() {
            return Some(Meaning::Chooses(0, By::Descriptor(registry)));
        }
        if name == registry.find() {
            return Some(Meaning::Chooses(0, By::RegistryName(registry)));
        }
        if name.ends_with("_desc") {
            let all = registry.descriptor(name);
            if !all.is_empty() {
                return Some(Meaning::Uses(all));
            }
        }
    }
    let index =
        |argument, registry, mode| Some(Meaning::Chooses(argument, By::Index(registry, mode)));
    match name {
        "find_hash_any" => Some(Meaning::Chooses(0, By::RegistryName(Hash))),
        "find_cipher_any" => Some(Meaning::Chooses(0, By::RegistryName(Cipher))),
        "hash_memory" | "hash_memory_multi" | "hash_file" | "hash_filehandle" => {
            index(0, Hash, None)
        }
        "hmac_init" => index(1, Hash, Some("HMAC")),
        "hmac_memory" | "hmac_memory_multi" | "hmac_file" => index(0, Hash, Some("HMAC")),
        "ecb_start" => index(0, Cipher, Some("ECB")),
        "cbc_start" => index(0, Cipher, Some("CBC")),
        "cfb_start" => index(0, Cipher, Some("CFB")),
        "ofb_start" => index(0, Cipher, Some("OFB")),
        "ctr_start" => index(0, Cipher, Some("CTR")),
        "gcm_init" => index(1, Cipher, Some("GCM")),
        "gcm_memory" => index(0, Cipher, Some("GCM")),
        "ccm_memory" => index(0, Cipher, Some("CCM")),
        "dh_make_key" => uses("DH", Some("keygen")),
        "dh_shared_secret" => uses("DH", Some("keyderive")),
        "salsa20_setup" | "salsa20_crypt" | "salsa20_keystream" => uses("Salsa20", None),
        "hkdf" | "hkdf_extract" | "hkdf_expand" => uses("HKDF", None),
        "ecc_make_key" | "ecc_make_key_ex" => uses("EC", Some("keygen")),
        "ecc_shared_secret" => uses("ECDH", Some("keyderive")),
        "ecc_sign_hash" | "ecc_sign_hash_rfc7518" => uses("ECDSA", Some("sign")),
        "ecc_verify_hash" | "ecc_verify_hash_rfc7518" => uses("ECDSA", Some("verify")),
        "rsa_make_key" => uses("RSA", Some("keygen")),
        "rsa_sign_hash" | "rsa_sign_hash_ex" => uses("RSA", Some("sign")),
        "rsa_verify_hash" | "rsa_verify_hash_ex" => uses("RSA", Some("verify")),
        "rsa_encrypt_key" | "rsa_encrypt_key_ex" => uses("RSA", Some("encrypt")),
        "rsa_decrypt_key" | "rsa_decrypt_key_ex" => uses("RSA", Some("decrypt")),
        "dsa_make_key" | "dsa_generate_key" => uses("DSA", Some("keygen")),
        "dsa_sign_hash" | "dsa_sign_hash_raw" => uses("DSA", Some("sign")),
        "dsa_verify_hash" | "dsa_verify_hash_raw" => uses("DSA", Some("verify")),
        "chacha_setup" | "chacha_crypt" | "chacha_keystream" | "chacha_ivctr32"
        | "chacha_ivctr64" => uses("ChaCha", None),
        "poly1305_init" | "poly1305_process" | "poly1305_done" | "poly1305_memory" => {
            uses("Poly1305", None)
        }
        "hmac_process" | "hmac_done" => uses("HMAC", None),
        "ctr_encrypt" | "ctr_decrypt" | "ctr_done" | "cbc_encrypt" | "cbc_decrypt" => {
            Some(Meaning::Later)
        }
        "ecc_ansi_x963_export" | "ecc_ansi_x963_import" => uses("EC", None),
        "crypt_argchk" | "ecc_free" | "rsa_free" | "dsa_free" | "ltc_ecc_new_point"
        | "ltc_ecc_del_point" => Some(Meaning::Uses(Vec::new())),
        _ => {
            if let Some((algorithm, "init" | "process" | "done")) = name.rsplit_once('_') {
                let all = Hash.algorithm(algorithm);
                if !all.is_empty() {
                    return Some(Meaning::Uses(all));
                }
            }
            if let Some((algorithm, operation)) = name.split_once('_') {
                if matches!(operation, "setup" | "ecb_encrypt" | "ecb_decrypt" | "done") {
                    let all = Cipher.algorithm(algorithm);
                    if !all.is_empty() {
                        let mode = operation.starts_with("ecb_").then_some("ECB");
                        return Some(Meaning::Uses(index_mode(all, mode)));
                    }
                }
            }
            has_prefix(name, TOMCRYPT_STARTS).then_some(Meaning::Unread(TOMCRYPT))
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::crypto) enum Nss {
    Mechanism,
    Oid,
    Signature,
    Hash,
}

impl Nss {
    fn table(self) -> &'static [(i64, &'static str, &'static str)] {
        match self {
            Self::Mechanism => MECHANISMS,
            Self::Oid => OIDS,
            Self::Signature => OIDS,
            Self::Hash => HASHES,
        }
    }
}

pub(super) fn nss_number(table: Nss, number: i64) -> Vec<Known> {
    nss_value(table, |row| row.0 == number)
}

pub(super) fn nss_name(table: Nss, name: &str) -> Vec<Known> {
    nss_value(table, |row| row.1 == name)
}

fn nss_value(table: Nss, matches: impl Fn(&(i64, &str, &str)) -> bool) -> Vec<Known> {
    if matches!(table, Nss::Oid | Nss::Signature) {
        for &(number, name, algorithm, digest) in SIGNATURES {
            if matches(&(number, name, algorithm)) {
                let action = (table == Nss::Signature).then_some("sign");
                return [
                    sized(algorithm).map(|one| (one, action)),
                    sized(digest).map(|one| (one, None)),
                ]
                .into_iter()
                .flatten()
                .collect();
            }
        }
        if table == Nss::Signature {
            return Vec::new();
        }
    }
    table
        .table()
        .iter()
        .find(|row| matches(row))
        .and_then(|row| match row.2 {
            "3DES-CBC" => Some(sized("3DES")?.in_mode("cbc")),
            "3DES-ECB" => Some(sized("3DES")?.in_mode("ecb")),
            name => sized(name),
        })
        .map(|one| (one, None))
        .into_iter()
        .collect()
}

const SIGNATURES: &[(i64, &str, &str, &str)] = &[
    (
        17,
        "SEC_OID_PKCS1_MD2_WITH_RSA_ENCRYPTION",
        "RSASSA-PKCS1",
        "MD2",
    ),
    (
        18,
        "SEC_OID_PKCS1_MD4_WITH_RSA_ENCRYPTION",
        "RSASSA-PKCS1",
        "MD4",
    ),
    (
        19,
        "SEC_OID_PKCS1_MD5_WITH_RSA_ENCRYPTION",
        "RSASSA-PKCS1",
        "MD5",
    ),
    (
        20,
        "SEC_OID_PKCS1_SHA1_WITH_RSA_ENCRYPTION",
        "RSASSA-PKCS1",
        "SHA-1",
    ),
    (
        194,
        "SEC_OID_PKCS1_SHA256_WITH_RSA_ENCRYPTION",
        "RSASSA-PKCS1",
        "SHA-256",
    ),
    (
        195,
        "SEC_OID_PKCS1_SHA384_WITH_RSA_ENCRYPTION",
        "RSASSA-PKCS1",
        "SHA-384",
    ),
    (
        196,
        "SEC_OID_PKCS1_SHA512_WITH_RSA_ENCRYPTION",
        "RSASSA-PKCS1",
        "SHA-512",
    ),
    (
        308,
        "SEC_OID_PKCS1_SHA224_WITH_RSA_ENCRYPTION",
        "RSASSA-PKCS1",
        "SHA-224",
    ),
    (
        201,
        "SEC_OID_ANSIX962_ECDSA_SHA1_SIGNATURE",
        "ECDSA",
        "SHA-1",
    ),
    (
        277,
        "SEC_OID_ANSIX962_ECDSA_SHA224_SIGNATURE",
        "ECDSA",
        "SHA-224",
    ),
    (
        278,
        "SEC_OID_ANSIX962_ECDSA_SHA256_SIGNATURE",
        "ECDSA",
        "SHA-256",
    ),
    (
        279,
        "SEC_OID_ANSIX962_ECDSA_SHA384_SIGNATURE",
        "ECDSA",
        "SHA-384",
    ),
    (
        280,
        "SEC_OID_ANSIX962_ECDSA_SHA512_SIGNATURE",
        "ECDSA",
        "SHA-512",
    ),
    (
        125,
        "SEC_OID_ANSIX9_DSA_SIGNATURE_WITH_SHA1_DIGEST",
        "DSA",
        "SHA-1",
    ),
    (
        314,
        "SEC_OID_NIST_DSA_SIGNATURE_WITH_SHA224_DIGEST",
        "DSA",
        "SHA-224",
    ),
    (
        315,
        "SEC_OID_NIST_DSA_SIGNATURE_WITH_SHA256_DIGEST",
        "DSA",
        "SHA-256",
    ),
];

// NSS 3.98: pkcs11t.h, secoidt.h and hasht.h use independent numbers.
const MECHANISMS: &[(i64, &str, &str)] = &[
    (0x0000, "CKM_RSA_PKCS_KEY_PAIR_GEN", "RSA"),
    (0x0001, "CKM_RSA_PKCS", "RSA"),
    (0x0009, "CKM_RSA_PKCS_OAEP", "RSAES-OAEP"),
    (0x000d, "CKM_RSA_PKCS_PSS", "RSASSA-PSS"),
    (0x0010, "CKM_DSA_KEY_PAIR_GEN", "DSA"),
    (0x0011, "CKM_DSA", "DSA"),
    (0x0020, "CKM_DH_PKCS_KEY_PAIR_GEN", "DH"),
    (0x0021, "CKM_DH_PKCS_DERIVE", "DH"),
    (0x0111, "CKM_RC4", "RC4"),
    (0x0131, "CKM_DES3_KEY_GEN", "3DES"),
    (0x0132, "CKM_DES3_ECB", "3DES-ECB"),
    (0x0133, "CKM_DES3_CBC", "3DES-CBC"),
    (0x0210, "CKM_MD5", "MD5"),
    (0x0220, "CKM_SHA_1", "SHA-1"),
    (0x0221, "CKM_SHA_1_HMAC", "HMAC-SHA-1"),
    (0x0250, "CKM_SHA256", "SHA-256"),
    (0x0251, "CKM_SHA256_HMAC", "HMAC-SHA-256"),
    (0x0255, "CKM_SHA224", "SHA-224"),
    (0x0256, "CKM_SHA224_HMAC", "HMAC-SHA-224"),
    (0x0260, "CKM_SHA384", "SHA-384"),
    (0x0261, "CKM_SHA384_HMAC", "HMAC-SHA-384"),
    (0x0270, "CKM_SHA512", "SHA-512"),
    (0x0271, "CKM_SHA512_HMAC", "HMAC-SHA-512"),
    (0x02b0, "CKM_SHA3_256", "SHA3-256"),
    (0x02b5, "CKM_SHA3_224", "SHA3-224"),
    (0x02c0, "CKM_SHA3_384", "SHA3-384"),
    (0x02d0, "CKM_SHA3_512", "SHA3-512"),
    (0x03b0, "CKM_PKCS5_PBKD2", "PBKDF2"),
    (0x1040, "CKM_EC_KEY_PAIR_GEN", "EC"),
    (0x1041, "CKM_ECDSA", "ECDSA"),
    (0x1050, "CKM_ECDH1_DERIVE", "ECDH"),
    (0x1080, "CKM_AES_KEY_GEN", "AES"),
    (0x1081, "CKM_AES_ECB", "AES-ECB"),
    (0x1082, "CKM_AES_CBC", "AES-CBC"),
    (0x1085, "CKM_AES_CBC_PAD", "AES-CBC"),
    (0x1086, "CKM_AES_CTR", "AES-CTR"),
    (0x1087, "CKM_AES_GCM", "AES-GCM"),
    (0x1088, "CKM_AES_CCM", "AES-CCM"),
    (0x2109, "CKM_AES_KEY_WRAP", "AES-KW"),
    (0x4021, "CKM_CHACHA20_POLY1305", "ChaCha20-Poly1305"),
];

const OIDS: &[(i64, &str, &str)] = &[
    (1, "SEC_OID_MD2", "MD2"),
    (2, "SEC_OID_MD4", "MD4"),
    (3, "SEC_OID_MD5", "MD5"),
    (4, "SEC_OID_SHA1", "SHA-1"),
    (7, "SEC_OID_DES_EDE3_CBC", "3DES-CBC"),
    (16, "SEC_OID_PKCS1_RSA_ENCRYPTION", "RSA"),
    (183, "SEC_OID_AES_128_ECB", "AES-ECB-128"),
    (184, "SEC_OID_AES_128_CBC", "AES-CBC-128"),
    (185, "SEC_OID_AES_192_ECB", "AES-ECB-192"),
    (186, "SEC_OID_AES_192_CBC", "AES-CBC-192"),
    (187, "SEC_OID_AES_256_ECB", "AES-ECB-256"),
    (188, "SEC_OID_AES_256_CBC", "AES-CBC-256"),
    (191, "SEC_OID_SHA256", "SHA-256"),
    (192, "SEC_OID_SHA384", "SHA-384"),
    (193, "SEC_OID_SHA512", "SHA-512"),
    (291, "SEC_OID_PKCS5_PBKDF2", "PBKDF2"),
    (309, "SEC_OID_SHA224", "SHA-224"),
    (318, "SEC_OID_AES_128_GCM", "AES-GCM-128"),
    (319, "SEC_OID_AES_192_GCM", "AES-GCM-192"),
    (320, "SEC_OID_AES_256_GCM", "AES-GCM-256"),
    (364, "SEC_OID_SHA3_224", "SHA3-224"),
    (365, "SEC_OID_SHA3_256", "SHA3-256"),
    (366, "SEC_OID_SHA3_384", "SHA3-384"),
    (367, "SEC_OID_SHA3_512", "SHA3-512"),
];

const HASHES: &[(i64, &str, &str)] = &[
    (1, "HASH_AlgMD2", "MD2"),
    (2, "HASH_AlgMD5", "MD5"),
    (3, "HASH_AlgSHA1", "SHA-1"),
    (4, "HASH_AlgSHA256", "SHA-256"),
    (5, "HASH_AlgSHA384", "SHA-384"),
    (6, "HASH_AlgSHA512", "SHA-512"),
    (7, "HASH_AlgSHA224", "SHA-224"),
    (8, "HASH_AlgSHA3_224", "SHA3-224"),
    (9, "HASH_AlgSHA3_256", "SHA3-256"),
    (10, "HASH_AlgSHA3_384", "SHA3-384"),
    (11, "HASH_AlgSHA3_512", "SHA3-512"),
];

fn nss(name: &str) -> Option<Meaning> {
    use Meaning::{Chooses, Later, Unread};
    use Nss::{Hash, Mechanism, Oid, Signature};
    Some(match name.strip_suffix("_Util").unwrap_or(name) {
        "SEC_PKCS7CreateEnvelopedData" | "SEC_PKCS7CreateSignedData" => Chooses(3, By::Nss(Oid)),
        "SEC_SignData" => Chooses(4, By::Nss(Signature)),
        "SEC_DerSignData" => Chooses(5, By::Nss(Signature)),
        "SECKEY_CreateRSAPrivateKey" => Chooses(0, By::Bits("RSA")),
        "SECKEY_CreateECPrivateKey" => return uses("EC", Some("keygen")),
        "SECKEY_CreateDHPrivateKey" => return uses("DH", Some("keygen")),
        "PK11_HashBuf" | "PK11_CreateDigestContext" | "SECOID_FindOIDByTag" => {
            Chooses(0, By::Nss(Oid))
        }
        "SECOID_SetAlgorithmID" => Chooses(2, By::Nss(Oid)),
        "HASH_Create" | "HASH_HashBuf" | "HASH_GetHashObject" => Chooses(0, By::Nss(Hash)),
        "HASH_GetHashObjectByOidTag" => Chooses(0, By::Nss(Oid)),
        "PK11_CreateContextBySymKey"
        | "PK11_CreateContextByPubKey"
        | "PK11_CreateContextByPrivKey" => Chooses(0, By::Nss(Mechanism)),
        "PK11_Encrypt"
        | "PK11_Decrypt"
        | "PK11_PubEncrypt"
        | "PK11_PrivDecrypt"
        | "PK11_SignWithMechanism"
        | "PK11_VerifyWithMechanism"
        | "PK11_KeyGen"
        | "PK11_KeyGenWithTemplate"
        | "PK11_GenerateKeyPair"
        | "PK11_GenerateKeyPairWithFlags"
        | "PK11_GenerateKeyPairWithOpFlags"
        | "PK11_Derive"
        | "PK11_DeriveWithFlags"
        | "PK11_DeriveWithFlagsPerm"
        | "PK11_DeriveWithTemplate" => Chooses(1, By::Nss(Mechanism)),
        "PK11_GetBestSlot" | "PK11_GetBestSlotWithAttributes" | "PK11_ParamFromIV" => {
            Chooses(0, By::Nss(Mechanism))
        }
        "PK11_Sign" | "PK11_Verify" | "PK11_GetMechanism" | "SECOID_GetAlgorithmTag" => Later,
        "PK11_FreeSlot" | "PK11_FreeSymKey" | "PK11_DestroyContext" | "PK11_Authenticate" => {
            Meaning::Uses(Vec::new())
        }
        // Hash tables have macros such as `HASH_ADD`, so only the names that NSS has.
        "HASH_Begin"
        | "HASH_Clone"
        | "HASH_Destroy"
        | "HASH_End"
        | "HASH_GetHMACOidTagByHashOidTag"
        | "HASH_GetHashOidTagByHMACOidTag"
        | "HASH_GetHashOidTagByHashType"
        | "HASH_GetHashTypeByOidTag"
        | "HASH_GetType"
        | "HASH_ResultLen"
        | "HASH_ResultLenByOidTag"
        | "HASH_ResultLenContext"
        | "HASH_Update"
        | "DTLS_ImportFD"
        | "SSL_BadCertHook"
        | "SSL_AuthCertificateHook"
        | "SSL_VersionRangeSet"
        | "SSL_VersionRangeSetDefault" => Unread(NSS),
        _ => return None,
    })
}

fn nss_family(name: &str) -> Option<Meaning> {
    let name = name.strip_suffix("_Util").unwrap_or(name);
    if Library::Nss.harmless(name) {
        Some(Meaning::Uses(Vec::new()))
    } else {
        has_prefix(
            name,
            &[
                "PK11_",
                "SECOID_",
                "SGN_",
                "VFY_",
                "SECKEY_",
                "PBE_",
                "SEC_Sign",
                "SEC_DerSign",
                "SEC_PKCS5",
                "SEC_PKCS12",
                "NSS_CMS",
            ],
        )
        .then_some(Meaning::Unread(NSS))
    }
}

pub(super) fn softoken(name: &str) -> Option<Meaning> {
    if Library::Softoken.harmless(name) {
        return Some(Meaning::Uses(Vec::new()));
    }
    if name.starts_with("NSC_") || name.starts_with("FC_") {
        return Some(Meaning::Unread(SOFTOKEN));
    }
    Some(match name {
        "C_EncryptInit"
        | "C_DecryptInit"
        | "C_DigestInit"
        | "C_SignInit"
        | "C_VerifyInit"
        | "C_SignRecoverInit"
        | "C_VerifyRecoverInit"
        | "C_GenerateKey"
        | "C_GenerateKeyPair"
        | "C_DeriveKey"
        | "C_WrapKey"
        | "C_UnwrapKey"
        | "C_GetFunctionList" => Meaning::Unread(SOFTOKEN),
        _ => return None,
    })
}

pub(super) fn botan_name(name: &str) -> Vec<Known> {
    if name == "ChaCha20Poly1305" {
        return spelled("chacha20-poly1305");
    }
    if name.len() > 48 {
        return Vec::new();
    }
    let (name, padding) = name.split_once('/').unwrap_or((name, ""));
    let text = if matches!(padding, "" | "PKCS7" | "NoPadding" | "OneAndZeros" | "CTS") {
        name.replace('/', "-")
    } else {
        // A mode can follow the slash, with optional padding after it.
        let (mode, end) = padding.split_once('/').unwrap_or((padding, ""));
        if !matches!(end, "" | "PKCS7" | "NoPadding" | "OneAndZeros" | "CTS") {
            return Vec::new();
        }
        format!("{name}-{mode}")
    };
    spelled(&text)
}

pub(super) fn exact(name: &str) -> Option<Meaning> {
    use Meaning::{Chooses, Later};
    Some(match name {
        "botan_hash_init"
        | "botan_mac_init"
        | "botan_cipher_init"
        | "botan_block_cipher_init"
        | "botan_privkey_create" => Chooses(1, By::BotanName),
        "botan_kdf"
        | "botan_pwdhash"
        | "botan_pwdhash_timed"
        | "botan_pbkdf"
        | "botan_pbkdf_timed" => Chooses(0, By::BotanName),
        "botan_pk_op_encrypt_create"
        | "botan_pk_op_decrypt_create"
        | "botan_pk_op_sign_create"
        | "botan_pk_op_verify_create"
        | "botan_pk_op_key_agreement_create" => Later,
        "botan_hash_update"
        | "botan_hash_final"
        | "botan_hash_destroy"
        | "botan_cipher_set_key"
        | "botan_cipher_destroy"
        | "botan_mac_destroy" => Meaning::Uses(Vec::new()),
        "crypt" | "crypt_r" | "crypt_rn" | "crypt_ra" | "xcrypt" | "fcrypt" => {
            Chooses(1, By::CryptSetting)
        }
        "crypt_gensalt" | "crypt_gensalt_rn" | "crypt_gensalt_ra" | "crypt_gensalt_r" => {
            Chooses(0, By::CryptSetting)
        }
        name if Library::Xcrypt.harmless(name) || Library::Botan.harmless(name) => {
            Meaning::Uses(Vec::new())
        }
        _ => return nss(name),
    })
}

pub(super) fn function(name: &str) -> Option<Meaning> {
    exact(name).or_else(|| family(name))
}

fn family(name: &str) -> Option<Meaning> {
    use Meaning::Unread;
    Some(match name {
        name if name.starts_with("crypt_gensalt") => Unread(XCRYPT),
        "s2n_negotiate" => return None, // TLS is already reported by the shared table.
        name if name.starts_with("botan_") => Unread(BOTAN),
        name if name.starts_with("libssh2_") => Unread(SSH2),
        name if name.starts_with("s2n_") => Unread(S2N),
        name if name.starts_with("krb5_") => Unread(KERBEROS),
        _ => return nss_family(name).or_else(|| mangled(name)),
    })
}

pub(super) fn cpp_class(namespace: &str, class: &str) -> bool {
    class.as_bytes().first().is_some_and(u8::is_ascii_uppercase)
        && matches!(
            cpp(namespace, class, Some("create"), None),
            Some(Meaning::Uses(_) | Meaning::Chooses(..))
        )
}

pub(super) fn crypt_setting(text: &str) -> Vec<Known> {
    let mut fields = text.split('$');
    let name = match (fields.next(), fields.next(), fields.next()) {
        (Some(""), Some("1"), Some(_)) => "md5crypt",
        (Some(""), Some("2a" | "2b" | "2x" | "2y"), Some(_)) => "bcrypt",
        (Some(""), Some("5"), Some(_)) => "sha256crypt",
        (Some(""), Some("6"), Some(_)) => "sha512crypt",
        (Some(""), Some("7"), Some(_)) => "scrypt",
        (Some(""), Some("y"), Some(_)) => "yescrypt",
        _ => return Vec::new(),
    };
    sized(name)
        .map(|one| (one, Some("keyderive")))
        .into_iter()
        .collect()
}

pub(super) fn selection_unread(by: By) -> &'static str {
    match by {
        By::CryptSetting => CRYPT_SETTING,
        _ => super::names::LATER,
    }
}

pub(super) fn botan_parameter(key: &str, mode: Option<&str>, set: Option<&str>) -> Option<Meaning> {
    let algorithm = match (key, mode?, set?) {
        ("ML_DSA_PrivateKey", "ML_DSA_Mode" | "DilithiumMode", "ML_DSA_4x4") => "ML-DSA-44",
        ("ML_DSA_PrivateKey", "ML_DSA_Mode" | "DilithiumMode", "ML_DSA_6x5") => "ML-DSA-65",
        ("ML_DSA_PrivateKey", "ML_DSA_Mode" | "DilithiumMode", "ML_DSA_8x7") => "ML-DSA-87",
        ("ML_KEM_PrivateKey", "ML_KEM_Mode" | "KyberMode", "ML_KEM_512") => "ML-KEM-512",
        ("ML_KEM_PrivateKey", "ML_KEM_Mode" | "KyberMode", "ML_KEM_768") => "ML-KEM-768",
        ("ML_KEM_PrivateKey", "ML_KEM_Mode" | "KyberMode", "ML_KEM_1024") => "ML-KEM-1024",
        _ => return None,
    };
    uses(algorithm, None)
}

pub(super) fn cpp(
    namespace: &str,
    class: &str,
    method: Option<&str>,
    inner: Option<&str>,
) -> Option<Meaning> {
    let algorithm = match (namespace, class) {
        ("CryptoPP", "SHA1") => "SHA-1",
        ("CryptoPP", "SHA224") | ("Botan", "SHA_224") => "SHA-224",
        ("CryptoPP", "SHA256") | ("Botan", "SHA_256") => "SHA-256",
        ("CryptoPP", "SHA384") | ("Botan", "SHA_384") => "SHA-384",
        ("CryptoPP", "SHA512") | ("Botan", "SHA_512") => "SHA-512",
        ("CryptoPP", "SHA3_224") | ("Botan", "SHA_3_224") => "SHA3-224",
        ("CryptoPP", "SHA3_256") | ("Botan", "SHA_3_256") => "SHA3-256",
        ("CryptoPP", "SHA3_384") | ("Botan", "SHA_3_384") => "SHA3-384",
        ("CryptoPP", "SHA3_512") | ("Botan", "SHA_3_512") => "SHA3-512",
        ("CryptoPP", "MD4") => "MD4",
        ("CryptoPP" | "Botan", "MD5") => "MD5",
        ("CryptoPP", "AES" | "Rijndael") => "AES",
        ("CryptoPP", "DES_EDE2" | "DES_EDE3") => "3DES",
        ("CryptoPP", "RSA" | "RSAFunction" | "InvertibleRSAFunction") => "RSA",
        ("CryptoPP", "DL_Algorithm_ECDSA" | "ECDSA") => "ECDSA",
        ("CryptoPP", "ChaCha20Poly1305_Base" | "ChaCha20Poly1305") => "ChaCha20-Poly1305",
        (
            "CryptoPP",
            "RSASSA_PKCS1v15_SHA_Signer"
            | "RSASSA_PKCS1v15_SHA_Verifier"
            | "RSAES_OAEP_SHA_Encryptor"
            | "RSAES_OAEP_SHA_Decryptor",
        ) => {
            let (algorithm, action) = match class {
                "RSASSA_PKCS1v15_SHA_Signer" => ("RSASSA-PKCS1", "sign"),
                "RSASSA_PKCS1v15_SHA_Verifier" => ("RSASSA-PKCS1", "verify"),
                "RSAES_OAEP_SHA_Encryptor" => ("RSAES-OAEP", "encrypt"),
                _ => ("RSAES-OAEP", "decrypt"),
            };
            return Some(Meaning::Uses(vec![
                (sized(algorithm)?, Some(action)),
                (sized("SHA-1")?, None),
            ]));
        }
        ("CryptoPP", "HMAC" | "HMAC_Base") if inner.is_none() => "HMAC",
        ("Botan", "AES_128") => "AES-128",
        ("Botan", "AES_192") => "AES-192",
        ("Botan", "AES_256") => "AES-256",
        ("Botan", "RSA_PrivateKey" | "RSA_PublicKey") => "RSA",
        ("Botan", "DH_PrivateKey" | "DH_PublicKey") => "DH",
        ("Botan", "Ed25519_PrivateKey" | "Ed25519_PublicKey") => "Ed25519",
        ("Botan", "XMSS_PrivateKey" | "XMSS_PublicKey") => "XMSS",
        ("Botan", "get_cipher_mode") => return Some(Meaning::Chooses(0, By::BotanCppName)),
        ("Botan", "Sodium") if method.is_some_and(|method| method.starts_with("crypto_")) => {
            return method
                .and_then(super::names::function)
                .or(Some(Meaning::Unread(BOTAN)))
        }
        (
            "Botan",
            "HashFunction"
            | "BlockCipher"
            | "Cipher_Mode"
            | "AEAD_Mode"
            | "MessageAuthenticationCode"
            | "PasswordHashFamily"
            | "KDF",
        ) if matches!(method, Some("create" | "create_or_throw")) => {
            return Some(Meaning::Chooses(0, By::BotanCppName));
        }
        ("CryptoPP", _) => {
            let mode = match class {
                "CBC_Mode" | "CBC_Mode_ExternalCipher" | "CBC_Mode_ExternalCipherBase" => "CBC",
                "CTR_Mode" | "CTR_Mode_ExternalCipher" => "CTR",
                "ECB_Mode" | "ECB_Mode_ExternalCipher" => "ECB",
                "CFB_Mode" | "CFB_Mode_ExternalCipher" => "CFB",
                "OFB_Mode" | "OFB_Mode_ExternalCipher" => "OFB",
                "GCM" => "GCM",
                "HMAC" => "HMAC",
                _ => return Some(Meaning::Unread(CRYPTOPP)),
            };
            if let Some(Meaning::Uses(all)) =
                inner.and_then(|inner| cpp(namespace, inner, None, None))
            {
                let all = index_mode(all, Some(mode));
                if !all.is_empty() {
                    return Some(Meaning::Uses(all));
                }
            }
            return Some(Meaning::Unread(CRYPTOPP));
        }
        ("Botan", _) => return Some(Meaning::Unread(BOTAN)),
        _ => return None,
    };
    uses(algorithm, None)
}

// Itanium identifier lengths, as used by the existing C++ name reader.
pub(super) fn identifier(text: &str) -> Option<(&str, &str)> {
    let digits = text.bytes().take_while(u8::is_ascii_digit).count();
    let length = text.get(..digits)?.parse::<usize>().ok()?;
    text.get(digits..)?.split_at_checked(length)
}

fn mangled(name: &str) -> Option<Meaning> {
    let encoded = name.strip_prefix("_Z")?;
    let nested = encoded.strip_prefix('N').or_else(|| {
        ["TVN", "TIN", "TSN", "TTN"]
            .iter()
            .find_map(|start| encoded.strip_prefix(start))
    });
    let Some(nested) = nested else {
        return cpp_unread(encoded);
    };
    let nested = nested.trim_start_matches(['K', 'V', 'r', 'R', 'O']);
    let Some((namespace, rest)) = identifier(nested) else {
        return cpp_unread(encoded);
    };
    let (class, rest) = identifier(rest)?;
    let (class, rest) = if namespace == "CryptoPP" && class == "Weak1" {
        identifier(rest)?
    } else {
        (class, rest)
    };
    let template = rest
        .strip_prefix("INS_")
        .or_else(|| rest.strip_prefix("IN8CryptoPP"))
        .and_then(identifier);
    if namespace == "CryptoPP" && class == "CipherModeFinalTemplate_CipherHolder" {
        if let Some((cipher, tail)) = template {
            let tail = identifier(tail).map(|(_, tail)| tail).unwrap_or(tail);
            let mode = tail
                .strip_prefix('E')
                .and_then(|tail| identifier(tail.strip_prefix("NS_").unwrap_or(tail)));
            if matches!(mode, Some(("CBC_Encryption" | "CBC_Decryption", _))) {
                return cpp(namespace, "CBC_Mode", None, Some(cipher));
            }
        }
    }
    let inner = template.map(|(inner, _)| inner);
    cpp(
        namespace,
        class,
        identifier(rest).map(|(method, _)| method),
        inner,
    )
    .or_else(|| cpp_unread(encoded))
}

fn cpp_unread(encoded: &str) -> Option<Meaning> {
    // These are length-prefixed namespace names, not arbitrary text matches.
    static CRYPTOPP_PART: [u8; 9] = turned(b"8CryptoPP");
    static BOTAN_PART: [u8; 6] = turned(b"5Botan");
    if crate::contains(encoded.as_bytes(), &mark(&CRYPTOPP_PART)) {
        Some(Meaning::Unread(CRYPTOPP))
    } else if crate::contains(encoded.as_bytes(), &mark(&BOTAN_PART)) {
        Some(Meaning::Unread(BOTAN))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_symbols_from_ubuntu_imports() {
        for (symbol, expected) in [
            ("_ZN8CryptoPP6SHA2569TransformEPjPKj", "SHA-256"),
            ("_ZN8CryptoPP5Weak13MD49TransformEPjPKj", "MD4"),
            ("_ZN8CryptoPP8DES_EDE34Base15UncheckedSetKeyEPKhjRKNS_14NameValuePairsE", "3DES"),
            ("_ZN5Botan13DH_PrivateKeyC1ERNS_21RandomNumberGeneratorERKNS_8DL_GroupERKNS_6BigIntE", "DH"),
        ] {
            let Some(Meaning::Uses(all)) = function(symbol) else {
                panic!("{symbol} has no algorithm");
            };
            assert_eq!(all[0].0.full_name(), expected);
        }
        assert_eq!(function("aes_desc"), None);
        assert_eq!(
            Registry::Cipher.descriptor("aes_desc")[0].0.full_name(),
            "AES"
        );
    }
}
