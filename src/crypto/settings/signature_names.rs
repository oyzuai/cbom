//! Parameter names used by signature standards, registries and providers.

use super::super::algorithms::Algorithm;
use super::meaning::low;
use crate::turned;

const SLH: &str = "SLH-DSA";
const SPHINCS: &str = "SPHINCS+";

// The canonical names and their parameters agree with the Java reader.
const ALIASES: &[(&[u8], &str)] = &[
    (&turned(b"hash-slh-dsa"), "HashSLH-DSA"),
    (&turned(b"hash_slh_dsa"), "HashSLH-DSA"),
    (&turned(b"hashslh-dsa"), "HashSLH-DSA"),
    (&turned(b"hashslh_dsa"), "HashSLH-DSA"),
    (&turned(b"slh-dsa"), SLH),
    (&turned(b"slh_dsa"), SLH),
    (&turned(b"slhdsa"), SLH),
    (&turned(b"sphincsplus"), SPHINCS),
    (&turned(b"sphincs+"), SPHINCS),
    (&turned(b"sphincs"), SPHINCS),
    (&turned(b"xmss^mt"), "XMSSMT"),
    (&turned(b"xmssmt"), "XMSSMT"),
    (&turned(b"xmss"), "XMSS"),
    (&turned(b"lms"), "LMS"),
    (&turned(b"hss"), "HSS"),
    (&turned(b"falcon"), "Falcon"),
    (&turned(b"fn-dsa"), "FN-DSA"),
    (&turned(b"fn_dsa"), "FN-DSA"),
    (&turned(b"fndsa"), "FN-DSA"),
];

fn prefixed(value: &str) -> Option<(&'static str, &str)> {
    let bytes = value.as_bytes();
    for &(mark, name) in ALIASES {
        let Some(start) = bytes.get(..mark.len()) else {
            continue;
        };
        let mark = std::hint::black_box(mark);
        if start
            .iter()
            .zip(mark)
            .all(|(&a, &b)| a.to_ascii_lowercase() == !b)
        {
            let rest = &value[mark.len()..];
            if rest.is_empty() || rest.starts_with(['-', '_', ' ']) {
                return Some((name, rest.strip_prefix(['-', '_', ' ']).unwrap_or(rest)));
            }
        }
    }
    None
}

fn ambiguous(name: &str) -> bool {
    matches!(name, "Falcon" | "HSS" | "LMS")
}

pub(super) fn in_signature_context(shown: &str) -> bool {
    shown.split(['.', '/', ':']).any(|part| {
        let part = low(part);
        part.contains("signature")
            || part.contains("signing")
            || part.starts_with("sigalg")
            || matches!(
                part.as_str(),
                "key" | "keys" | "keyalg" | "keytype" | "keyalgorithm"
            )
            || part.starts_with("publickey")
            || part.starts_with("privatekey")
    })
}

fn is_parameter(name: &str, rest: &str) -> bool {
    match name {
        "Falcon" => rest.starts_with(|c: char| c.is_ascii_digit()) || has_prefix(rest, "padded"),
        "HSS" => has_prefix(rest, "lms"),
        "LMS" => has_prefix(rest, "sha"),
        _ => true,
    }
}

fn has_prefix(value: &str, head: &str) -> bool {
    value
        .get(..head.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(head))
}

/// A scalar with an unambiguous algorithm prefix needs interpretation even
/// when its setting does not describe its purpose.
pub(super) fn mentions(value: &str) -> bool {
    prefixed(value).is_some_and(|(name, rest)| !ambiguous(name) || is_parameter(name, rest))
}

pub(super) fn lookup(value: &str, shown: &str) -> Option<Result<Algorithm, ()>> {
    let (name, rest) = prefixed(value).or_else(|| {
        // Bouncy Castle also spells these parameters without the family name.
        if !["sha2-", "sha2_", "shake-", "shake_", "haraka-", "haraka_"]
            .iter()
            .any(|prefix| has_prefix(value, prefix))
        {
            return None;
        }
        let shown = low(shown);
        if shown.contains("slhdsa") {
            Some((SLH, value))
        } else if shown.contains("sphincs") {
            Some((SPHINCS, value))
        } else {
            None
        }
    })?;
    if ambiguous(name) && !is_parameter(name, rest) && !in_signature_context(shown) {
        return None;
    }
    let complete = !value.ends_with(['-', '_', ' ']);
    Some(if rest.is_empty() && complete {
        Ok(algorithm(name, None))
    } else {
        named_parameter(name, rest).ok_or(())
    })
}

fn algorithm(name: &'static str, parameter: Option<&'static str>) -> Algorithm {
    let family = match name {
        "HashSLH-DSA" => Some(SLH),
        "XMSSMT" => Some("XMSS"),
        "HSS" => Some("LMS"),
        SPHINCS | "FN-DSA" => None,
        _ => Some(name),
    };
    Algorithm {
        name,
        primitive: Some("signature"),
        family,
        parameter,
        mode: None,
    }
}

// Match case-insensitively and let hyphens and underscores mark the same
// boundary. XMSSMT's slash has a meaning and must stay in place.
fn parameter(value: &str, choices: &[&'static str]) -> Option<&'static str> {
    let normal = |b: u8| {
        if b == b'_' {
            b'-'
        } else {
            b.to_ascii_lowercase()
        }
    };
    choices.iter().copied().find(|name| {
        name.len() == value.len() && name.bytes().map(normal).eq(value.bytes().map(normal))
    })
}

fn named_parameter(name: &'static str, value: &str) -> Option<Algorithm> {
    const SLH_SETS: &[&str] = &[
        "SHA2-128s",
        "SHA2-128f",
        "SHA2-192s",
        "SHA2-192f",
        "SHA2-256s",
        "SHA2-256f",
        "SHAKE-128s",
        "SHAKE-128f",
        "SHAKE-192s",
        "SHAKE-192f",
        "SHAKE-256s",
        "SHAKE-256f",
    ];
    let set = match name {
        SLH | "HashSLH-DSA" => {
            if value.len() > 40 {
                return None;
            }
            let prehash_value = value.to_ascii_uppercase().replace('_', "-");
            if let Some((base, digest)) = prehash_value.split_once("-WITH-") {
                let base = parameter(base, SLH_SETS)?;
                let prehash = match (base.starts_with("SHA2"), base.contains("128")) {
                    (true, true) => "SHA256",
                    (true, false) => "SHA512",
                    (false, true) => "SHAKE128",
                    (false, false) => "SHAKE256",
                };
                return (digest == prehash).then(|| algorithm("HashSLH-DSA", Some(base)));
            }
            parameter(value, SLH_SETS)?
        }
        SPHINCS => sphincs(value)?,
        "XMSS" => parameter(value, XMSS)?,
        "XMSSMT" => parameter(value, XMSSMT)?,
        "LMS" => parameter(value, LMS)?,
        "HSS" if value.eq_ignore_ascii_case("LMS") => return Some(algorithm("HSS", None)),
        "Falcon" => parameter(value, &["512", "1024", "padded-512", "padded-1024"])?,
        "FN-DSA" => parameter(value, &["512", "1024"])?,
        _ => return None,
    };
    Some(algorithm(name, Some(set)))
}

const XMSS: &[&str] = &[
    "SHA2_10_256",
    "SHA2_16_256",
    "SHA2_20_256",
    "SHAKE_10_256",
    "SHAKE_16_256",
    "SHAKE_20_256",
    "SHA2_10_512",
    "SHA2_16_512",
    "SHA2_20_512",
    "SHAKE_10_512",
    "SHAKE_16_512",
    "SHAKE_20_512",
    "SHA2_10_192",
    "SHA2_16_192",
    "SHA2_20_192",
    "SHAKE256_10_192",
    "SHAKE256_16_192",
    "SHAKE256_20_192",
    "SHAKE256_10_256",
    "SHAKE256_16_256",
    "SHAKE256_20_256",
];

const XMSSMT: &[&str] = &[
    "SHA2_20/2_256",
    "SHA2_20/4_256",
    "SHA2_40/2_256",
    "SHA2_40/4_256",
    "SHA2_40/8_256",
    "SHA2_60/3_256",
    "SHA2_60/6_256",
    "SHA2_60/12_256",
    "SHAKE_20/2_256",
    "SHAKE_20/4_256",
    "SHAKE_40/2_256",
    "SHAKE_40/4_256",
    "SHAKE_40/8_256",
    "SHAKE_60/3_256",
    "SHAKE_60/6_256",
    "SHAKE_60/12_256",
    "SHA2_20/2_512",
    "SHA2_20/4_512",
    "SHA2_40/2_512",
    "SHA2_40/4_512",
    "SHA2_40/8_512",
    "SHA2_60/3_512",
    "SHA2_60/6_512",
    "SHA2_60/12_512",
    "SHAKE_20/2_512",
    "SHAKE_20/4_512",
    "SHAKE_40/2_512",
    "SHAKE_40/4_512",
    "SHAKE_40/8_512",
    "SHAKE_60/3_512",
    "SHAKE_60/6_512",
    "SHAKE_60/12_512",
];

const LMS: &[&str] = &[
    "SHA256_M32_H5",
    "SHA256_M32_H10",
    "SHA256_M32_H15",
    "SHA256_M32_H20",
    "SHA256_M32_H25",
    "SHA256_M24_H5",
    "SHA256_M24_H10",
    "SHA256_M24_H15",
    "SHA256_M24_H20",
    "SHA256_M24_H25",
    "SHAKE_M32_H5",
    "SHAKE_M32_H10",
    "SHAKE_M32_H15",
    "SHAKE_M32_H20",
    "SHAKE_M32_H25",
    "SHAKE_M24_H5",
    "SHAKE_M24_H10",
    "SHAKE_M24_H15",
    "SHAKE_M24_H20",
    "SHAKE_M24_H25",
    "SHA256_H5_W1",
    "SHA256_H5_W2",
    "SHA256_H5_W4",
    "SHA256_H5_W8",
    "SHA256_H10_W1",
    "SHA256_H10_W2",
    "SHA256_H10_W4",
    "SHA256_H10_W8",
    "SHA256_H15_W1",
    "SHA256_H15_W2",
    "SHA256_H15_W4",
    "SHA256_H15_W8",
    "SHA256_H20_W1",
    "SHA256_H20_W2",
    "SHA256_H20_W4",
    "SHA256_H20_W8",
    "SHA256_H25_W1",
    "SHA256_H25_W2",
    "SHA256_H25_W4",
    "SHA256_H25_W8",
    "SHA256_H5_W8_H5_W8",
    "SHA256_H10_W4_H5_W8",
    "SHA256_H10_W8_H5_W8",
    "SHA256_H10_W2_H10_W2",
    "SHA256_H10_W4_H10_W4",
    "SHA256_H10_W8_H10_W8",
    "SHA256_H15_W8_H5_W8",
    "SHA256_H15_W8_H10_W8",
    "SHA256_H15_W8_H15_W8",
    "SHA256_H20_W8_H5_W8",
    "SHA256_H20_W8_H10_W8",
    "SHA256_H20_W8_H15_W8",
    "SHA256_H20_W8_H20_W8",
];

const SPHINCS_SETS: &[&str] = &[
    "SHA2-128s-simple",
    "SHA2-128s-robust",
    "SHA2-128f-simple",
    "SHA2-128f-robust",
    "SHA2-192s-simple",
    "SHA2-192s-robust",
    "SHA2-192f-simple",
    "SHA2-192f-robust",
    "SHA2-256s-simple",
    "SHA2-256s-robust",
    "SHA2-256f-simple",
    "SHA2-256f-robust",
    "SHAKE-128s-simple",
    "SHAKE-128s-robust",
    "SHAKE-128f-simple",
    "SHAKE-128f-robust",
    "SHAKE-192s-simple",
    "SHAKE-192s-robust",
    "SHAKE-192f-simple",
    "SHAKE-192f-robust",
    "SHAKE-256s-simple",
    "SHAKE-256s-robust",
    "SHAKE-256f-simple",
    "SHAKE-256f-robust",
    "Haraka-128s-simple",
    "Haraka-128s-robust",
    "Haraka-128f-simple",
    "Haraka-128f-robust",
    "Haraka-192s-simple",
    "Haraka-192s-robust",
    "Haraka-192f-simple",
    "Haraka-192f-robust",
    "Haraka-256s-simple",
    "Haraka-256s-robust",
    "Haraka-256f-simple",
    "Haraka-256f-robust",
];

fn sphincs(value: &str) -> Option<&'static str> {
    parameter(value, SPHINCS_SETS).or_else(|| {
        // Provider parameter names may omit the default simple variant.
        SPHINCS_SETS.iter().copied().find(|name| {
            name.strip_suffix("-simple")
                .is_some_and(|base| parameter(value, &[base]).is_some())
        })
    })
}
