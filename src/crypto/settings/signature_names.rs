//! Parameter names used by signature standards, registries and providers.

use super::super::algorithms::Algorithm;
use super::meaning::low;
use crate::turned;

const SLH: &str = "SLH-DSA";
const SPHINCS: &str = "SPHINCS+";

// The canonical names and their parameters agree with the Java reader.
const ALIASES: &[(&[u8], &str)] = &[
    (&turned(b"id-hash-slh-dsa"), "HashSLH-DSA"),
    (&turned(b"id-slh-dsa"), SLH),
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
            if rest.is_empty() || rest.starts_with(['-', '_', ' ', ':', ',', ';', '\t', '\n', '\r'])
            {
                return Some((name, rest.strip_prefix(['-', '_', ' ']).unwrap_or(rest)));
            }
        }
    }
    None
}

fn ambiguous(name: &str) -> bool {
    matches!(name, "Falcon" | "HSS" | "LMS")
}

pub(super) fn words(name: &str) -> impl Iterator<Item = &str> {
    name.split(|c: char| !c.is_ascii_alphanumeric())
        .flat_map(|mut part| {
            std::iter::from_fn(move || {
                if part.is_empty() {
                    return None;
                }
                let bytes = part.as_bytes();
                let at = (1..bytes.len())
                    .find(|&at| {
                        bytes[at].is_ascii_uppercase()
                            && (bytes[at - 1].is_ascii_lowercase()
                                || bytes.get(at + 1).is_some_and(u8::is_ascii_lowercase))
                    })
                    .unwrap_or(part.len());
                let (word, rest) = part.split_at(at);
                part = rest;
                Some(word)
            })
        })
}

fn role(word: &str) -> bool {
    [
        "signature",
        "signatures",
        "signing",
        "signer",
        "sigalg",
        "sigalgs",
    ]
    .iter()
    .any(|role| word.eq_ignore_ascii_case(role))
}

fn choice(word: &str) -> bool {
    [
        "algorithm",
        "algorithms",
        "alg",
        "algo",
        "kind",
        "type",
        "scheme",
        "schemes",
        "parameter",
        "parameters",
        "parameterset",
        "variant",
        "spec",
    ]
    .iter()
    .any(|choice| word.eq_ignore_ascii_case(choice))
}

pub(super) fn in_signature_context(shown: &str) -> bool {
    super::meaning::signature_list(shown) || explicit_signature_context(shown)
}

fn explicit_signature_context(shown: &str) -> bool {
    let mut parts = shown.rsplit(['.', '/', ':']);
    let leaf = parts.next().unwrap_or(shown);
    let name = low(leaf);
    if matches!(
        name.as_str(),
        "signaturealgorithm"
            | "signaturealgorithms"
            | "sigalgs"
            | "signaturescheme"
            | "signatureschemes"
            | "signingalgorithm"
            | "signingalgorithms"
            | "signingkey"
            | "keyalg"
            | "keytype"
            | "keyalgorithm"
            | "keyspec"
            | "kty"
            | "publickey"
            | "privatekey"
            | "publickeytype"
            | "privatekeytype"
            | "publickeyalgorithm"
            | "privatekeyalgorithm"
    ) {
        return true;
    }
    let tail = words(leaf).last().unwrap_or(leaf);
    role(tail)
        || choice(tail)
            && (words(leaf).any(role)
                || parts.any(|part| {
                    words(part).last().is_some_and(role)
                        || matches!(
                            low(part).as_str(),
                            "key" | "keys" | "publickey" | "privatekey"
                        )
                }))
}

fn is_parameter(name: &str, rest: &str) -> bool {
    match name {
        "Falcon" => ["512", "1024", "padded"]
            .iter()
            .any(|head| has_prefix(rest, head)),
        "HSS" => has_prefix(rest, "lms"),
        "LMS" => has_prefix(rest, "sha256") || has_prefix(rest, "shake"),
        _ => true,
    }
}

fn has_prefix(value: &str, head: &str) -> bool {
    value
        .get(..head.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(head))
}

fn bare_parameter(value: &str) -> bool {
    ["sha2-", "sha2_", "shake-", "shake_", "haraka-", "haraka_"]
        .iter()
        .any(|prefix| has_prefix(value, prefix))
}

fn compact_falcon(value: &str) -> Option<&str> {
    let (family, size) = value.split_at_checked("Falcon".len())?;
    (family.eq_ignore_ascii_case("Falcon") && matches!(size, "512" | "1024")).then_some(size)
}

/// A compact spelling can be a model name. Require a whole signature or key value.
pub(super) fn lookup_compact(value: &str, shown: &str) -> Option<Algorithm> {
    let size = compact_falcon(value)?;
    if !explicit_signature_context(shown) {
        return None;
    }
    named_parameter("Falcon", size)
}

/// A scalar with an unambiguous algorithm prefix needs interpretation even
/// when its setting does not describe its purpose.
pub(super) fn mentions(value: &str, context: impl FnOnce() -> String) -> bool {
    if let Some((name, rest)) = prefixed(value) {
        return !ambiguous(name) || is_parameter(name, rest) || in_signature_context(&context());
    }
    if compact_falcon(value).is_some() {
        return lookup_compact(value, &context()).is_some();
    }
    bare_parameter(value) && lookup(value, &context()).is_some()
}

pub(super) fn lookup(value: &str, shown: &str) -> Option<Result<Algorithm, ()>> {
    let (name, rest) = prefixed(value).or_else(|| {
        // Bouncy Castle also spells these parameters without the family name.
        if !bare_parameter(value) {
            return None;
        }
        let mut parts = shown.rsplit(['.', '/', ':']);
        let leaf = low(parts.next()?);
        let family = |name: &str| match name {
            "slhdsa" => Some(SLH),
            "sphincs" | "sphincsplus" => Some(SPHINCS),
            _ => None,
        };
        family(&leaf)
            .or_else(|| {
                choice(&leaf)
                    .then(|| parts.find_map(|part| family(&low(part))))
                    .flatten()
            })
            .map(|family| (family, value))
    })?;
    if ambiguous(name) && !is_parameter(name, rest) && !in_signature_context(shown) {
        return None;
    }
    // Providers shorten SPHINCS+ in parameter names. SPHINCS alone can
    // refer to the original scheme, which has no entry in the catalog.
    if value.eq_ignore_ascii_case("sphincs") {
        return Some(Err(()));
    }
    let complete = !value.ends_with(['-', '_', ' ']);
    Some(if rest.is_empty() && complete {
        Ok(algorithm(name, name, None))
    } else {
        named_parameter(name, rest).ok_or(())
    })
}

fn algorithm(kind: &'static str, name: &'static str, parameter: Option<&'static str>) -> Algorithm {
    let family = match kind {
        "HashSLH-DSA" => Some(SLH),
        "XMSSMT" => Some("XMSS"),
        "HSS" => Some("LMS"),
        SPHINCS | "FN-DSA" => None,
        _ => Some(kind),
    };
    Algorithm {
        name,
        primitive: Some("signature"),
        family,
        parameter,
        mode: None,
        in_signature: false,
    }
}

// Match case-insensitively and let hyphens and underscores mark the same
// boundary. XMSSMT's slash has a meaning and must stay in place.
type Parameter = (&'static str, &'static str);

macro_rules! parameters {
    ($family:literal; $($set:literal),+ $(,)?) => {
        &[$((concat!($family, "-", $set), $set)),+]
    };
}

fn matches_parameter(value: &str, name: &str) -> bool {
    let normal = |b: u8| {
        if b == b'_' {
            b'-'
        } else {
            b.to_ascii_lowercase()
        }
    };
    name.len() == value.len() && name.bytes().map(normal).eq(value.bytes().map(normal))
}

fn parameter(value: &str, choices: &[Parameter]) -> Option<Parameter> {
    choices
        .iter()
        .copied()
        .find(|&(_, set)| matches_parameter(value, set))
}

fn named_parameter(name: &'static str, value: &str) -> Option<Algorithm> {
    const SLH_SETS: &[Parameter] = parameters!["SLH-DSA";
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
    const PREHASH_SETS: &[Parameter] = parameters!["HashSLH-DSA";
        "SHA2-128s", "SHA2-128f", "SHA2-192s", "SHA2-192f", "SHA2-256s", "SHA2-256f",
        "SHAKE-128s", "SHAKE-128f", "SHAKE-192s", "SHAKE-192f", "SHAKE-256s", "SHAKE-256f",
    ];
    let (full, set) = match name {
        SLH | "HashSLH-DSA" => {
            if value.len() > 40 {
                return None;
            }
            let normalized = value.to_ascii_uppercase().replace('_', "-");
            if let Some((base, digest)) = normalized.split_once("-WITH-") {
                let (full, set) = parameter(base, PREHASH_SETS)?;
                let prehash = match (set.starts_with("SHA2"), set.contains("128")) {
                    (true, true) => "SHA256",
                    (true, false) => "SHA512",
                    (false, true) => "SHAKE128",
                    (false, false) => "SHAKE256",
                };
                return (digest == prehash).then(|| algorithm("HashSLH-DSA", full, Some(set)));
            }
            parameter(value, if name == SLH { SLH_SETS } else { PREHASH_SETS })?
        }
        SPHINCS => sphincs(value)?,
        "XMSS" => parameter(value, XMSS)?,
        "XMSSMT" => parameter(value, XMSSMT)?,
        "LMS" => parameter(value, LMS)?,
        "HSS" if value.eq_ignore_ascii_case("LMS") => return Some(algorithm("HSS", "HSS", None)),
        "Falcon" => parameter(
            value,
            parameters!["Falcon"; "512", "1024", "padded-512", "padded-1024"],
        )?,
        "FN-DSA" => parameter(value, parameters!["FN-DSA"; "512", "1024"])?,
        _ => return None,
    };
    Some(algorithm(name, full, Some(set)))
}

const XMSS: &[Parameter] = parameters!["XMSS";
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

const XMSSMT: &[Parameter] = parameters!["XMSSMT";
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
    "SHA2_20/2_192",
    "SHA2_20/4_192",
    "SHA2_40/2_192",
    "SHA2_40/4_192",
    "SHA2_40/8_192",
    "SHA2_60/3_192",
    "SHA2_60/6_192",
    "SHA2_60/12_192",
    "SHAKE256_20/2_256",
    "SHAKE256_20/4_256",
    "SHAKE256_40/2_256",
    "SHAKE256_40/4_256",
    "SHAKE256_40/8_256",
    "SHAKE256_60/3_256",
    "SHAKE256_60/6_256",
    "SHAKE256_60/12_256",
    "SHAKE256_20/2_192",
    "SHAKE256_20/4_192",
    "SHAKE256_40/2_192",
    "SHAKE256_40/4_192",
    "SHAKE256_40/8_192",
    "SHAKE256_60/3_192",
    "SHAKE256_60/6_192",
    "SHAKE256_60/12_192",
];

const LMS: &[Parameter] = parameters!["LMS";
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

const SPHINCS_SETS: &[Parameter] = parameters!["SPHINCS+";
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

fn sphincs(value: &str) -> Option<Parameter> {
    parameter(value, SPHINCS_SETS).or_else(|| {
        SPHINCS_SETS.iter().copied().find(|&(_, set)| {
            let suffix = if set.starts_with("Haraka-") {
                "-robust"
            } else {
                "-simple"
            };
            set.strip_suffix(suffix)
                .is_some_and(|base| matches_parameter(value, base))
        })
    })
}

#[cfg(test)]
mod tests {
    use super::lookup;

    #[test]
    fn settings_keep_the_canonical_algorithm_identity() {
        for (alias, full, family, set) in [
            (
                "slh_dsa_shake_128s",
                "SLH-DSA-SHAKE-128s",
                "SLH-DSA",
                "SHAKE-128s",
            ),
            (
                "xmss^mt-SHA2_20/4_256",
                "XMSSMT-SHA2_20/4_256",
                "XMSS",
                "SHA2_20/4_256",
            ),
            ("falcon-512", "Falcon-512", "Falcon", "512"),
        ] {
            let found = lookup(alias, "a").unwrap().unwrap();
            assert_eq!(found.name, full);
            assert_eq!(found.family, Some(family));
            assert_eq!(found.parameter, Some(set));
        }
    }
}
