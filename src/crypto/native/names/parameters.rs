//! Parameter selectors in liboqs 0.14.0, wolfSSL 5.8.2 and OpenSSL 3.5.
//! See docs/native-parameters.md for the header inventory.
use super::{named, Algorithm, By, Known, Meaning};
use std::{collections::HashMap, sync::LazyLock};

const OQS: &[(&str, &str)] = &[
    ("OQS_KEM_alg_bike_l1", "BIKE-L1"),
    ("OQS_KEM_alg_bike_l3", "BIKE-L3"),
    ("OQS_KEM_alg_bike_l5", "BIKE-L5"),
    (
        "OQS_KEM_alg_classic_mceliece_348864",
        "Classic-McEliece-348864",
    ),
    (
        "OQS_KEM_alg_classic_mceliece_348864f",
        "Classic-McEliece-348864f",
    ),
    (
        "OQS_KEM_alg_classic_mceliece_460896",
        "Classic-McEliece-460896",
    ),
    (
        "OQS_KEM_alg_classic_mceliece_460896f",
        "Classic-McEliece-460896f",
    ),
    (
        "OQS_KEM_alg_classic_mceliece_6688128",
        "Classic-McEliece-6688128",
    ),
    (
        "OQS_KEM_alg_classic_mceliece_6688128f",
        "Classic-McEliece-6688128f",
    ),
    (
        "OQS_KEM_alg_classic_mceliece_6960119",
        "Classic-McEliece-6960119",
    ),
    (
        "OQS_KEM_alg_classic_mceliece_6960119f",
        "Classic-McEliece-6960119f",
    ),
    (
        "OQS_KEM_alg_classic_mceliece_8192128",
        "Classic-McEliece-8192128",
    ),
    (
        "OQS_KEM_alg_classic_mceliece_8192128f",
        "Classic-McEliece-8192128f",
    ),
    ("OQS_KEM_alg_hqc_128", "HQC-128"),
    ("OQS_KEM_alg_hqc_192", "HQC-192"),
    ("OQS_KEM_alg_hqc_256", "HQC-256"),
    ("OQS_KEM_alg_kyber_512", "Kyber512"),
    ("OQS_KEM_alg_kyber_768", "Kyber768"),
    ("OQS_KEM_alg_kyber_1024", "Kyber1024"),
    ("OQS_KEM_alg_ml_kem_512", "ML-KEM-512"),
    ("OQS_KEM_alg_ml_kem_768", "ML-KEM-768"),
    ("OQS_KEM_alg_ml_kem_1024", "ML-KEM-1024"),
    ("OQS_KEM_alg_ntruprime_sntrup761", "sntrup761"),
    ("OQS_KEM_alg_frodokem_640_aes", "FrodoKEM-640-AES"),
    ("OQS_KEM_alg_frodokem_640_shake", "FrodoKEM-640-SHAKE"),
    ("OQS_KEM_alg_frodokem_976_aes", "FrodoKEM-976-AES"),
    ("OQS_KEM_alg_frodokem_976_shake", "FrodoKEM-976-SHAKE"),
    ("OQS_KEM_alg_frodokem_1344_aes", "FrodoKEM-1344-AES"),
    ("OQS_KEM_alg_frodokem_1344_shake", "FrodoKEM-1344-SHAKE"),
    ("OQS_SIG_alg_dilithium_2", "Dilithium2"),
    ("OQS_SIG_alg_dilithium_3", "Dilithium3"),
    ("OQS_SIG_alg_dilithium_5", "Dilithium5"),
    ("OQS_SIG_alg_ml_dsa_44", "ML-DSA-44"),
    ("OQS_SIG_alg_ml_dsa_65", "ML-DSA-65"),
    ("OQS_SIG_alg_ml_dsa_87", "ML-DSA-87"),
    ("OQS_SIG_alg_falcon_512", "Falcon-512"),
    ("OQS_SIG_alg_falcon_1024", "Falcon-1024"),
    ("OQS_SIG_alg_falcon_padded_512", "Falcon-padded-512"),
    ("OQS_SIG_alg_falcon_padded_1024", "Falcon-padded-1024"),
    (
        "OQS_SIG_alg_sphincs_sha2_128f_simple",
        "SPHINCS+-SHA2-128f-simple",
    ),
    (
        "OQS_SIG_alg_sphincs_sha2_128s_simple",
        "SPHINCS+-SHA2-128s-simple",
    ),
    (
        "OQS_SIG_alg_sphincs_sha2_192f_simple",
        "SPHINCS+-SHA2-192f-simple",
    ),
    (
        "OQS_SIG_alg_sphincs_sha2_192s_simple",
        "SPHINCS+-SHA2-192s-simple",
    ),
    (
        "OQS_SIG_alg_sphincs_sha2_256f_simple",
        "SPHINCS+-SHA2-256f-simple",
    ),
    (
        "OQS_SIG_alg_sphincs_sha2_256s_simple",
        "SPHINCS+-SHA2-256s-simple",
    ),
    (
        "OQS_SIG_alg_sphincs_shake_128f_simple",
        "SPHINCS+-SHAKE-128f-simple",
    ),
    (
        "OQS_SIG_alg_sphincs_shake_128s_simple",
        "SPHINCS+-SHAKE-128s-simple",
    ),
    (
        "OQS_SIG_alg_sphincs_shake_192f_simple",
        "SPHINCS+-SHAKE-192f-simple",
    ),
    (
        "OQS_SIG_alg_sphincs_shake_192s_simple",
        "SPHINCS+-SHAKE-192s-simple",
    ),
    (
        "OQS_SIG_alg_sphincs_shake_256f_simple",
        "SPHINCS+-SHAKE-256f-simple",
    ),
    (
        "OQS_SIG_alg_sphincs_shake_256s_simple",
        "SPHINCS+-SHAKE-256s-simple",
    ),
    ("OQS_SIG_alg_mayo_1", "MAYO-1"),
    ("OQS_SIG_alg_mayo_2", "MAYO-2"),
    ("OQS_SIG_alg_mayo_3", "MAYO-3"),
    ("OQS_SIG_alg_mayo_5", "MAYO-5"),
    (
        "OQS_SIG_alg_cross_rsdp_128_balanced",
        "cross-rsdp-128-balanced",
    ),
    ("OQS_SIG_alg_cross_rsdp_128_fast", "cross-rsdp-128-fast"),
    ("OQS_SIG_alg_cross_rsdp_128_small", "cross-rsdp-128-small"),
    (
        "OQS_SIG_alg_cross_rsdp_192_balanced",
        "cross-rsdp-192-balanced",
    ),
    ("OQS_SIG_alg_cross_rsdp_192_fast", "cross-rsdp-192-fast"),
    ("OQS_SIG_alg_cross_rsdp_192_small", "cross-rsdp-192-small"),
    (
        "OQS_SIG_alg_cross_rsdp_256_balanced",
        "cross-rsdp-256-balanced",
    ),
    ("OQS_SIG_alg_cross_rsdp_256_fast", "cross-rsdp-256-fast"),
    ("OQS_SIG_alg_cross_rsdp_256_small", "cross-rsdp-256-small"),
    (
        "OQS_SIG_alg_cross_rsdpg_128_balanced",
        "cross-rsdpg-128-balanced",
    ),
    ("OQS_SIG_alg_cross_rsdpg_128_fast", "cross-rsdpg-128-fast"),
    ("OQS_SIG_alg_cross_rsdpg_128_small", "cross-rsdpg-128-small"),
    (
        "OQS_SIG_alg_cross_rsdpg_192_balanced",
        "cross-rsdpg-192-balanced",
    ),
    ("OQS_SIG_alg_cross_rsdpg_192_fast", "cross-rsdpg-192-fast"),
    ("OQS_SIG_alg_cross_rsdpg_192_small", "cross-rsdpg-192-small"),
    (
        "OQS_SIG_alg_cross_rsdpg_256_balanced",
        "cross-rsdpg-256-balanced",
    ),
    ("OQS_SIG_alg_cross_rsdpg_256_fast", "cross-rsdpg-256-fast"),
    ("OQS_SIG_alg_cross_rsdpg_256_small", "cross-rsdpg-256-small"),
    ("OQS_SIG_alg_uov_ov_Is", "OV-Is"),
    ("OQS_SIG_alg_uov_ov_Ip", "OV-Ip"),
    ("OQS_SIG_alg_uov_ov_III", "OV-III"),
    ("OQS_SIG_alg_uov_ov_V", "OV-V"),
    ("OQS_SIG_alg_uov_ov_Is_pkc", "OV-Is-pkc"),
    ("OQS_SIG_alg_uov_ov_Ip_pkc", "OV-Ip-pkc"),
    ("OQS_SIG_alg_uov_ov_III_pkc", "OV-III-pkc"),
    ("OQS_SIG_alg_uov_ov_V_pkc", "OV-V-pkc"),
    ("OQS_SIG_alg_uov_ov_Is_pkc_skc", "OV-Is-pkc-skc"),
    ("OQS_SIG_alg_uov_ov_Ip_pkc_skc", "OV-Ip-pkc-skc"),
    ("OQS_SIG_alg_uov_ov_III_pkc_skc", "OV-III-pkc-skc"),
    ("OQS_SIG_alg_uov_ov_V_pkc_skc", "OV-V-pkc-skc"),
    ("OQS_SIG_alg_snova_SNOVA_24_5_4", "SNOVA_24_5_4"),
    ("OQS_SIG_alg_snova_SNOVA_24_5_4_SHAKE", "SNOVA_24_5_4_SHAKE"),
    ("OQS_SIG_alg_snova_SNOVA_24_5_4_esk", "SNOVA_24_5_4_esk"),
    (
        "OQS_SIG_alg_snova_SNOVA_24_5_4_SHAKE_esk",
        "SNOVA_24_5_4_SHAKE_esk",
    ),
    ("OQS_SIG_alg_snova_SNOVA_37_17_2", "SNOVA_37_17_2"),
    ("OQS_SIG_alg_snova_SNOVA_25_8_3", "SNOVA_25_8_3"),
    ("OQS_SIG_alg_snova_SNOVA_56_25_2", "SNOVA_56_25_2"),
    ("OQS_SIG_alg_snova_SNOVA_49_11_3", "SNOVA_49_11_3"),
    ("OQS_SIG_alg_snova_SNOVA_37_8_4", "SNOVA_37_8_4"),
    ("OQS_SIG_alg_snova_SNOVA_24_5_5", "SNOVA_24_5_5"),
    ("OQS_SIG_alg_snova_SNOVA_60_10_4", "SNOVA_60_10_4"),
    ("OQS_SIG_alg_snova_SNOVA_29_6_5", "SNOVA_29_6_5"),
    ("OQS_SIG_STFL_alg_xmss_sha256_h10", "XMSS-SHA2_10_256"),
    ("OQS_SIG_STFL_alg_xmss_sha256_h16", "XMSS-SHA2_16_256"),
    ("OQS_SIG_STFL_alg_xmss_sha256_h20", "XMSS-SHA2_20_256"),
    ("OQS_SIG_STFL_alg_xmss_shake128_h10", "XMSS-SHAKE_10_256"),
    ("OQS_SIG_STFL_alg_xmss_shake128_h16", "XMSS-SHAKE_16_256"),
    ("OQS_SIG_STFL_alg_xmss_shake128_h20", "XMSS-SHAKE_20_256"),
    ("OQS_SIG_STFL_alg_xmss_sha512_h10", "XMSS-SHA2_10_512"),
    ("OQS_SIG_STFL_alg_xmss_sha512_h16", "XMSS-SHA2_16_512"),
    ("OQS_SIG_STFL_alg_xmss_sha512_h20", "XMSS-SHA2_20_512"),
    ("OQS_SIG_STFL_alg_xmss_shake256_h10", "XMSS-SHAKE_10_512"),
    ("OQS_SIG_STFL_alg_xmss_shake256_h16", "XMSS-SHAKE_16_512"),
    ("OQS_SIG_STFL_alg_xmss_shake256_h20", "XMSS-SHAKE_20_512"),
    ("OQS_SIG_STFL_alg_xmss_sha256_h10_192", "XMSS-SHA2_10_192"),
    ("OQS_SIG_STFL_alg_xmss_sha256_h16_192", "XMSS-SHA2_16_192"),
    ("OQS_SIG_STFL_alg_xmss_sha256_h20_192", "XMSS-SHA2_20_192"),
    (
        "OQS_SIG_STFL_alg_xmss_shake256_h10_192",
        "XMSS-SHAKE256_10_192",
    ),
    (
        "OQS_SIG_STFL_alg_xmss_shake256_h16_192",
        "XMSS-SHAKE256_16_192",
    ),
    (
        "OQS_SIG_STFL_alg_xmss_shake256_h20_192",
        "XMSS-SHAKE256_20_192",
    ),
    (
        "OQS_SIG_STFL_alg_xmss_shake256_h10_256",
        "XMSS-SHAKE256_10_256",
    ),
    (
        "OQS_SIG_STFL_alg_xmss_shake256_h16_256",
        "XMSS-SHAKE256_16_256",
    ),
    (
        "OQS_SIG_STFL_alg_xmss_shake256_h20_256",
        "XMSS-SHAKE256_20_256",
    ),
    (
        "OQS_SIG_STFL_alg_xmssmt_sha256_h20_2",
        "XMSSMT-SHA2_20/2_256",
    ),
    (
        "OQS_SIG_STFL_alg_xmssmt_sha256_h20_4",
        "XMSSMT-SHA2_20/4_256",
    ),
    (
        "OQS_SIG_STFL_alg_xmssmt_sha256_h40_2",
        "XMSSMT-SHA2_40/2_256",
    ),
    (
        "OQS_SIG_STFL_alg_xmssmt_sha256_h40_4",
        "XMSSMT-SHA2_40/4_256",
    ),
    (
        "OQS_SIG_STFL_alg_xmssmt_sha256_h40_8",
        "XMSSMT-SHA2_40/8_256",
    ),
    (
        "OQS_SIG_STFL_alg_xmssmt_sha256_h60_3",
        "XMSSMT-SHA2_60/3_256",
    ),
    (
        "OQS_SIG_STFL_alg_xmssmt_sha256_h60_6",
        "XMSSMT-SHA2_60/6_256",
    ),
    (
        "OQS_SIG_STFL_alg_xmssmt_sha256_h60_12",
        "XMSSMT-SHA2_60/12_256",
    ),
    (
        "OQS_SIG_STFL_alg_xmssmt_shake128_h20_2",
        "XMSSMT-SHAKE_20/2_256",
    ),
    (
        "OQS_SIG_STFL_alg_xmssmt_shake128_h20_4",
        "XMSSMT-SHAKE_20/4_256",
    ),
    (
        "OQS_SIG_STFL_alg_xmssmt_shake128_h40_2",
        "XMSSMT-SHAKE_40/2_256",
    ),
    (
        "OQS_SIG_STFL_alg_xmssmt_shake128_h40_4",
        "XMSSMT-SHAKE_40/4_256",
    ),
    (
        "OQS_SIG_STFL_alg_xmssmt_shake128_h40_8",
        "XMSSMT-SHAKE_40/8_256",
    ),
    (
        "OQS_SIG_STFL_alg_xmssmt_shake128_h60_3",
        "XMSSMT-SHAKE_60/3_256",
    ),
    (
        "OQS_SIG_STFL_alg_xmssmt_shake128_h60_6",
        "XMSSMT-SHAKE_60/6_256",
    ),
    (
        "OQS_SIG_STFL_alg_xmssmt_shake128_h60_12",
        "XMSSMT-SHAKE_60/12_256",
    ),
    ("OQS_SIG_STFL_alg_lms_sha256_h5_w1", "LMS_SHA256_H5_W1"),
    ("OQS_SIG_STFL_alg_lms_sha256_h5_w2", "LMS_SHA256_H5_W2"),
    ("OQS_SIG_STFL_alg_lms_sha256_h5_w4", "LMS_SHA256_H5_W4"),
    ("OQS_SIG_STFL_alg_lms_sha256_h5_w8", "LMS_SHA256_H5_W8"),
    ("OQS_SIG_STFL_alg_lms_sha256_h10_w1", "LMS_SHA256_H10_W1"),
    ("OQS_SIG_STFL_alg_lms_sha256_h10_w2", "LMS_SHA256_H10_W2"),
    ("OQS_SIG_STFL_alg_lms_sha256_h10_w4", "LMS_SHA256_H10_W4"),
    ("OQS_SIG_STFL_alg_lms_sha256_h10_w8", "LMS_SHA256_H10_W8"),
    ("OQS_SIG_STFL_alg_lms_sha256_h15_w1", "LMS_SHA256_H15_W1"),
    ("OQS_SIG_STFL_alg_lms_sha256_h15_w2", "LMS_SHA256_H15_W2"),
    ("OQS_SIG_STFL_alg_lms_sha256_h15_w4", "LMS_SHA256_H15_W4"),
    ("OQS_SIG_STFL_alg_lms_sha256_h15_w8", "LMS_SHA256_H15_W8"),
    ("OQS_SIG_STFL_alg_lms_sha256_h20_w1", "LMS_SHA256_H20_W1"),
    ("OQS_SIG_STFL_alg_lms_sha256_h20_w2", "LMS_SHA256_H20_W2"),
    ("OQS_SIG_STFL_alg_lms_sha256_h20_w4", "LMS_SHA256_H20_W4"),
    ("OQS_SIG_STFL_alg_lms_sha256_h20_w8", "LMS_SHA256_H20_W8"),
    ("OQS_SIG_STFL_alg_lms_sha256_h25_w1", "LMS_SHA256_H25_W1"),
    ("OQS_SIG_STFL_alg_lms_sha256_h25_w2", "LMS_SHA256_H25_W2"),
    ("OQS_SIG_STFL_alg_lms_sha256_h25_w4", "LMS_SHA256_H25_W4"),
    ("OQS_SIG_STFL_alg_lms_sha256_h25_w8", "LMS_SHA256_H25_W8"),
    (
        "OQS_SIG_STFL_alg_lms_sha256_h5_w8_h5_w8",
        "LMS_SHA256_H5_W8_H5_W8",
    ),
    (
        "OQS_SIG_STFL_alg_lms_sha256_h10_w4_h5_w8",
        "LMS_SHA256_H10_W4_H5_W8",
    ),
    (
        "OQS_SIG_STFL_alg_lms_sha256_h10_w8_h5_w8",
        "LMS_SHA256_H10_W8_H5_W8",
    ),
    (
        "OQS_SIG_STFL_alg_lms_sha256_h10_w2_h10_w2",
        "LMS_SHA256_H10_W2_H10_W2",
    ),
    (
        "OQS_SIG_STFL_alg_lms_sha256_h10_w4_h10_w4",
        "LMS_SHA256_H10_W4_H10_W4",
    ),
    (
        "OQS_SIG_STFL_alg_lms_sha256_h10_w8_h10_w8",
        "LMS_SHA256_H10_W8_H10_W8",
    ),
    (
        "OQS_SIG_STFL_alg_lms_sha256_h15_w8_h5_w8",
        "LMS_SHA256_H15_W8_H5_W8",
    ),
    (
        "OQS_SIG_STFL_alg_lms_sha256_h15_w8_h10_w8",
        "LMS_SHA256_H15_W8_H10_W8",
    ),
    (
        "OQS_SIG_STFL_alg_lms_sha256_h15_w8_h15_w8",
        "LMS_SHA256_H15_W8_H15_W8",
    ),
    (
        "OQS_SIG_STFL_alg_lms_sha256_h20_w8_h5_w8",
        "LMS_SHA256_H20_W8_H5_W8",
    ),
    (
        "OQS_SIG_STFL_alg_lms_sha256_h20_w8_h10_w8",
        "LMS_SHA256_H20_W8_H10_W8",
    ),
    (
        "OQS_SIG_STFL_alg_lms_sha256_h20_w8_h15_w8",
        "LMS_SHA256_H20_W8_H15_W8",
    ),
    (
        "OQS_SIG_STFL_alg_lms_sha256_h20_w8_h20_w8",
        "LMS_SHA256_H20_W8_H20_W8",
    ),
];

// Index the fixed catalog once, never the program's input.
static OQS_NAMES: LazyLock<HashMap<String, &'static str>> = LazyLock::new(|| {
    let mut names = HashMap::new();
    for &(constant, name) in OQS {
        let family = constant.split_once("_alg_").unwrap().0;
        names.insert(constant.to_owned(), name);
        names.insert(format!("{family}_alg_{name}"), name);
        if family != "OQS_SIG_STFL" {
            names.insert(constant.replace("_alg_", "_"), name);
        }
    }
    names
});

fn algorithm(name: &'static str) -> Option<Algorithm> {
    if let Some(known) = named(name) {
        return Some(known);
    }
    // Parameter sets which are only named in liboqs.
    let (family, param) = name.split_once(['-', '_'])?;
    let family = match family {
        "XMSSMT" => "XMSS",
        other => other,
    };
    Some(Algorithm {
        name,
        primitive: Some(if family == "BIKE" { "kem" } else { "signature" }),
        // Only the family identifiers admitted by CycloneDX 1.7.
        family: matches!(family, "BIKE" | "Falcon" | "LMS" | "XMSS").then_some(family),
        parameter: Some(param),
        mode: None,
        in_signature: false,
    })
}

pub(in crate::crypto::native) fn oqs_call(word: &str) -> Option<Meaning> {
    let family = match word {
        "OQS_KEM_new" => "OQS_KEM",
        "OQS_SIG_new" => "OQS_SIG",
        "OQS_SIG_STFL_new" | "OQS_SIG_STFL_SECRET_KEY_new" => "OQS_SIG_STFL",
        _ => {
            let kem = word.starts_with("OQS_KEM_");
            let endings: &[&str] = if kem {
                &["_new", "_keypair", "_keypair_derand", "_encaps", "_decaps"]
            } else {
                &[
                    "_new",
                    "_keypair",
                    "_sign",
                    "_verify",
                    "_sign_with_ctx_str",
                    "_verify_with_ctx_str",
                ]
            };
            let stem = endings.iter().find_map(|end| word.strip_suffix(end))?;
            if stem.contains("_alg_") {
                return None;
            }
            let name = OQS_NAMES.get(stem)?;
            return Some(Meaning::Uses(vec![(algorithm(name)?, None)]));
        }
    };
    Some(Meaning::Chooses(0, By::Parameter(family)))
}

pub(in crate::crypto::native) fn wolf_call(word: &str) -> Option<Meaning> {
    Some(match word {
        "wc_MlKemKey_Init" => Meaning::Chooses(1, By::Parameter("ML-KEM")),
        "wc_MlDsaKey_SetParams" | "wc_dilithium_set_level" => {
            Meaning::Chooses(1, By::Parameter("ML-DSA"))
        }
        "wc_LmsKey_SetLmsParm" => Meaning::Chooses(1, By::Parameter("LMS")),
        "wc_LmsKey_SetParameters" => Meaning::Later,
        "wc_XmssKey_SetParamStr" => Meaning::Chooses(1, By::Parameter("XMSS")),
        "wc_MlKemKey_MakeKey"
        | "wc_MlKemKey_MakeKeyWithRandom"
        | "wc_MlKemKey_Encapsulate"
        | "wc_MlKemKey_EncapsulateWithRandom"
        | "wc_MlKemKey_Decapsulate" => Meaning::Uses(vec![(named("ML-KEM")?, None)]),
        "wc_MlDsaKey_MakeKey" | "wc_MlDsaKey_Sign" | "wc_MlDsaKey_Verify" => {
            Meaning::Uses(vec![(named("ML-DSA")?, None)])
        }
        "wc_LmsKey_MakeKey" | "wc_LmsKey_Sign" | "wc_LmsKey_Verify" => {
            Meaning::Uses(vec![(named("LMS")?, None)])
        }
        "wc_XmssKey_MakeKey" | "wc_XmssKey_Sign" | "wc_XmssKey_Verify" => {
            Meaning::Uses(vec![(named("XMSS")?, None)])
        }
        _ => return None,
    })
}

fn select(family: &str, text: &str, number: Option<i64>) -> Option<Algorithm> {
    if text.len() > 96 {
        return None;
    }
    if family.starts_with("OQS_") {
        let key = format!("{family}_alg_");
        let name = if text.starts_with(&key) {
            OQS_NAMES.get(text)
        } else {
            OQS_NAMES.get(&format!("{key}{text}"))
        }?;
        return algorithm(name);
    }
    let name = match (family, text, number) {
        ("ML-KEM", "WC_ML_KEM_512", _) | ("ML-KEM", _, Some(0)) => "ML-KEM-512",
        ("ML-KEM", "WC_ML_KEM_768", _) | ("ML-KEM", _, Some(1)) => "ML-KEM-768",
        ("ML-KEM", "WC_ML_KEM_1024", _) | ("ML-KEM", _, Some(2)) => "ML-KEM-1024",
        ("ML-DSA", "WC_ML_DSA_44", _) | ("ML-DSA", _, Some(2)) => "ML-DSA-44",
        ("ML-DSA", "WC_ML_DSA_65", _) | ("ML-DSA", _, Some(3)) => "ML-DSA-65",
        ("ML-DSA", "WC_ML_DSA_87", _) | ("ML-DSA", _, Some(5)) => "ML-DSA-87",
        ("LMS", "WC_LMS_PARM_L1_H5_W1", _) | ("LMS", _, Some(1)) => {
            return Some(named("LMS")?.with(Some("L1_H5_W1")))
        }
        ("LMS", "WC_LMS_PARM_L1_H5_W2", _) | ("LMS", _, Some(2)) => {
            return Some(named("LMS")?.with(Some("L1_H5_W2")))
        }
        ("LMS", "WC_LMS_PARM_L1_H5_W4", _) | ("LMS", _, Some(3)) => {
            return Some(named("LMS")?.with(Some("L1_H5_W4")))
        }
        ("LMS", "WC_LMS_PARM_L1_H5_W8", _) | ("LMS", _, Some(4)) => {
            return Some(named("LMS")?.with(Some("L1_H5_W8")))
        }
        ("LMS", "WC_LMS_PARM_L1_H10_W2", _) | ("LMS", _, Some(5)) => {
            return Some(named("LMS")?.with(Some("L1_H10_W2")))
        }
        ("LMS", "WC_LMS_PARM_L1_H10_W4", _) | ("LMS", _, Some(6)) => {
            return Some(named("LMS")?.with(Some("L1_H10_W4")))
        }
        ("LMS", "WC_LMS_PARM_L1_H10_W8", _) | ("LMS", _, Some(7)) => {
            return Some(named("LMS")?.with(Some("L1_H10_W8")))
        }
        ("LMS", "WC_LMS_PARM_L1_H15_W2", _) | ("LMS", _, Some(8)) => {
            return Some(named("LMS")?.with(Some("L1_H15_W2")))
        }
        ("LMS", "WC_LMS_PARM_L1_H15_W4", _) | ("LMS", _, Some(9)) => {
            return Some(named("LMS")?.with(Some("L1_H15_W4")))
        }
        ("LMS", "WC_LMS_PARM_L1_H15_W8", _) | ("LMS", _, Some(10)) => {
            return Some(named("LMS")?.with(Some("L1_H15_W8")))
        }
        ("LMS", "WC_LMS_PARM_L1_H20_W2", _) | ("LMS", _, Some(11)) => {
            return Some(named("LMS")?.with(Some("L1_H20_W2")))
        }
        ("LMS", "WC_LMS_PARM_L1_H20_W4", _) | ("LMS", _, Some(12)) => {
            return Some(named("LMS")?.with(Some("L1_H20_W4")))
        }
        ("LMS", "WC_LMS_PARM_L1_H20_W8", _) | ("LMS", _, Some(13)) => {
            return Some(named("LMS")?.with(Some("L1_H20_W8")))
        }
        ("LMS", "WC_LMS_PARM_L2_H5_W2", _) | ("LMS", _, Some(14)) => {
            return Some(named("LMS")?.with(Some("L2_H5_W2")))
        }
        ("LMS", "WC_LMS_PARM_L2_H5_W4", _) | ("LMS", _, Some(15)) => {
            return Some(named("LMS")?.with(Some("L2_H5_W4")))
        }
        ("LMS", "WC_LMS_PARM_L2_H5_W8", _) | ("LMS", _, Some(16)) => {
            return Some(named("LMS")?.with(Some("L2_H5_W8")))
        }
        ("LMS", "WC_LMS_PARM_L2_H10_W2", _) | ("LMS", _, Some(17)) => {
            return Some(named("LMS")?.with(Some("L2_H10_W2")))
        }
        ("LMS", "WC_LMS_PARM_L2_H10_W4", _) | ("LMS", _, Some(18)) => {
            return Some(named("LMS")?.with(Some("L2_H10_W4")))
        }
        ("LMS", "WC_LMS_PARM_L2_H10_W8", _) | ("LMS", _, Some(19)) => {
            return Some(named("LMS")?.with(Some("L2_H10_W8")))
        }
        ("LMS", "WC_LMS_PARM_L2_H15_W2", _) | ("LMS", _, Some(20)) => {
            return Some(named("LMS")?.with(Some("L2_H15_W2")))
        }
        ("LMS", "WC_LMS_PARM_L2_H15_W4", _) | ("LMS", _, Some(21)) => {
            return Some(named("LMS")?.with(Some("L2_H15_W4")))
        }
        ("LMS", "WC_LMS_PARM_L2_H15_W8", _) | ("LMS", _, Some(22)) => {
            return Some(named("LMS")?.with(Some("L2_H15_W8")))
        }
        ("LMS", "WC_LMS_PARM_L2_H20_W2", _) | ("LMS", _, Some(23)) => {
            return Some(named("LMS")?.with(Some("L2_H20_W2")))
        }
        ("LMS", "WC_LMS_PARM_L2_H20_W4", _) | ("LMS", _, Some(24)) => {
            return Some(named("LMS")?.with(Some("L2_H20_W4")))
        }
        ("LMS", "WC_LMS_PARM_L2_H20_W8", _) | ("LMS", _, Some(25)) => {
            return Some(named("LMS")?.with(Some("L2_H20_W8")))
        }
        ("LMS", "WC_LMS_PARM_L3_H5_W2", _) | ("LMS", _, Some(26)) => {
            return Some(named("LMS")?.with(Some("L3_H5_W2")))
        }
        ("LMS", "WC_LMS_PARM_L3_H5_W4", _) | ("LMS", _, Some(27)) => {
            return Some(named("LMS")?.with(Some("L3_H5_W4")))
        }
        ("LMS", "WC_LMS_PARM_L3_H5_W8", _) | ("LMS", _, Some(28)) => {
            return Some(named("LMS")?.with(Some("L3_H5_W8")))
        }
        ("LMS", "WC_LMS_PARM_L3_H10_W4", _) | ("LMS", _, Some(29)) => {
            return Some(named("LMS")?.with(Some("L3_H10_W4")))
        }
        ("LMS", "WC_LMS_PARM_L3_H10_W8", _) | ("LMS", _, Some(30)) => {
            return Some(named("LMS")?.with(Some("L3_H10_W8")))
        }
        ("LMS", "WC_LMS_PARM_L4_H5_W2", _) | ("LMS", _, Some(31)) => {
            return Some(named("LMS")?.with(Some("L4_H5_W2")))
        }
        ("LMS", "WC_LMS_PARM_L4_H5_W4", _) | ("LMS", _, Some(32)) => {
            return Some(named("LMS")?.with(Some("L4_H5_W4")))
        }
        ("LMS", "WC_LMS_PARM_L4_H5_W8", _) | ("LMS", _, Some(33)) => {
            return Some(named("LMS")?.with(Some("L4_H5_W8")))
        }
        ("LMS", "WC_LMS_PARM_L4_H10_W4", _) | ("LMS", _, Some(34)) => {
            return Some(named("LMS")?.with(Some("L4_H10_W4")))
        }
        ("LMS", "WC_LMS_PARM_L4_H10_W8", _) | ("LMS", _, Some(35)) => {
            return Some(named("LMS")?.with(Some("L4_H10_W8")))
        }
        ("XMSS", name, _) if name.starts_with("XMSS") => {
            return named(name).or_else(|| select("OQS_SIG_STFL", name, None))
        }
        ("groups", name, _) => match name.to_ascii_lowercase().as_str() {
            "x25519mlkem768" => "X25519 + ML-KEM-768",
            "secp256r1mlkem768" => "secp256r1 + ML-KEM-768",
            "secp384r1mlkem1024" => "secp384r1 + ML-KEM-1024",
            "mlkem512" => "ML-KEM-512",
            "mlkem768" => "ML-KEM-768",
            "mlkem1024" => "ML-KEM-1024",
            _ => return None,
        },
        _ => return None,
    };
    named(name)
}

pub(in crate::crypto::native) fn chosen(
    family: &str,
    text: &str,
    number: Option<i64>,
) -> Vec<Known> {
    if family == "groups" && text.len() <= 512 {
        return text
            .split(':')
            .take(32)
            .filter_map(|name| select(family, name, None).map(|a| (a, None)))
            .collect();
    }
    select(family, text, number)
        .map(|a| (a, None))
        .into_iter()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oqs_parameter_names_and_families_match_the_catalog() {
        let schema: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../tests/schemas/cryptography-defs.schema.json"
        ))
        .unwrap();
        let families = schema["definitions"]["algorithmFamiliesEnum"]["enum"]
            .as_array()
            .unwrap();
        assert_eq!(OQS.len(), 167);
        for &(constant, name) in OQS {
            let family = constant.split_once("_alg_").unwrap().0;
            let entry = select(family, constant, None).unwrap();
            assert_eq!(entry.name, name);
            assert_eq!(select(family, name, None), Some(entry));
            if let Some(family) = entry.family {
                assert!(
                    families.iter().any(|known| known == family),
                    "{name}: {family}"
                );
            }
        }
    }
}
