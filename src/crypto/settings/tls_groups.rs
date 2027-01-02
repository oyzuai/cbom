//! Explicitly enabled TLS groups, as named in the IANA TLS Supported Groups registry.

use super::{
    super::{
        algorithms::{ffdhe, named, tls, Algorithm},
        Evidence,
    },
    meaning::{is_open, Reader, CHOSEN, LEFT, MAX_VALUE, TOO_MUCH, UNKNOWN},
    names,
};
use std::collections::BTreeSet;

const MAX_GROUPS: usize = 500;

pub(super) fn selector(name: &str, tls: bool) -> bool {
    [
        "ecdhcurve",
        "ecdhcurves",
        "curvepreferences",
        "tlsgroups",
        "tlsnamedgroups",
        "sslgroups",
        "tlseecdhautocurves",
        "tlsffdheautogroups",
    ]
    .iter()
    .any(|end| name.ends_with(end))
        || tls && (name.ends_with("curves") || name == "groups")
}

fn by_code(code: u16) -> Option<&'static str> {
    Some(match code {
        23 => "P-256",
        24 => "P-384",
        25 => "P-521",
        29 => "X25519",
        30 => "X448",
        256 => "ffdhe2048",
        257 => "ffdhe3072",
        258 => "ffdhe4096",
        259 => "ffdhe6144",
        260 => "ffdhe8192",
        512 => "MLKEM512",
        513 => "MLKEM768",
        514 => "MLKEM1024",
        4587 => "SecP256r1MLKEM768",
        4588 => "X25519MLKEM768",
        4589 => "SecP384r1MLKEM1024",
        25497 => "X25519Kyber768Draft00",
        _ => return None,
    })
}

fn group(word: &str) -> Option<&'static str> {
    let code = match word.strip_prefix("0x").or_else(|| word.strip_prefix("0X")) {
        Some(hex) => u16::from_str_radix(hex, 16).ok(),
        None => word.parse::<u16>().ok(),
    };
    if let Some(code) = code {
        return by_code(code);
    }
    match word {
        "dhe2048" => Some("ffdhe2048"),
        "dhe3072" => Some("ffdhe3072"),
        "dhe4096" => Some("ffdhe4096"),
        "dhe6144" => Some("ffdhe6144"),
        "dhe8192" => Some("ffdhe8192"),
        _ => names::group(word),
    }
}

/// What two sides that take a group agree on a key with.
pub(super) fn agreement(group: &'static str) -> Option<Algorithm> {
    let hybrid = match group {
        "X25519MLKEM768" => "X25519 + ML-KEM-768",
        "SecP256r1MLKEM768" => "secp256r1 + ML-KEM-768",
        "SecP384r1MLKEM1024" => "secp384r1 + ML-KEM-1024",
        "X25519Kyber768Draft00" => "X25519 + Kyber768Draft00",
        "X25519" | "X448" => return named(group),
        "MLKEM512" => return named("ML-KEM-512"),
        "MLKEM768" => return named("ML-KEM-768"),
        "MLKEM1024" => return named("ML-KEM-1024"),
        _ if group.starts_with("ffdhe") => return ffdhe(group),
        _ => return Some(named("ECDH")?.with(Some(group.strip_suffix("tls13").unwrap_or(group)))),
    };
    Some(Algorithm {
        name: hybrid,
        primitive: Some("key-agree"),
        family: None,
        parameter: None,
        mode: None,
        in_signature: false,
    })
}

pub(super) fn is_openssl_command(name: &str) -> bool {
    name.eq_ignore_ascii_case("groups") || name.eq_ignore_ascii_case("curves")
}

pub(super) fn openssl_group(name: &str) -> Option<&'static str> {
    const NAMES: &str = "X25519 X448 X25519MLKEM768 SecP256r1MLKEM768 SecP384r1MLKEM1024
        MLKEM512 MLKEM768 MLKEM1024 ffdhe2048 ffdhe3072 ffdhe4096 ffdhe6144 ffdhe8192
        brainpoolP256r1 brainpoolP384r1 brainpoolP512r1
        brainpoolP256r1tls13 brainpoolP384r1tls13 brainpoolP512r1tls13
        secp160k1 secp160r1 secp160r2 secp192k1 secp192r1 secp224k1 secp224r1
        secp256k1 secp256r1 secp384r1 secp521r1 prime192v1 prime256v1
        P-192 P-224 P-256 P-384 P-521 sect163k1 sect163r1 sect163r2 sect193r1 sect193r2
        sect233k1 sect233r1 sect239k1 sect283k1 sect283r1 sect409k1 sect409r1 sect571k1 sect571r1
        K-163 B-163 K-233 B-233 K-283 B-283 K-409 B-409 K-571 B-571";
    NAMES
        .split_ascii_whitespace()
        .find(|known| name.eq_ignore_ascii_case(known))
        .and_then(names::group)
}

pub(super) fn envoy_groups_supported(value: &str) -> bool {
    value.split(':').all(|name| {
        matches!(
            name,
            "P-224"
                | "secp224r1"
                | "P-256"
                | "prime256v1"
                | "P-384"
                | "secp384r1"
                | "P-521"
                | "secp521r1"
                | "X25519"
                | "x25519"
                | "X25519Kyber768Draft00"
                | "X25519MLKEM768"
        )
    })
}

pub(super) fn group_inventory(reader: &mut Reader, value: &str, shown: &str, line: u32) {
    reader.group_setting(shown, line);
    if value.len() > MAX_VALUE
        || reader
            .file
            .budget
            .spend(value.len().saturating_mul(17))
            .is_none()
    {
        return reader.missed(shown, line, TOO_MUCH);
    }
    let words = value.split(|c: char| c.is_ascii_whitespace() || matches!(c, ':' | ',' | '/'));
    for (index, name) in words.filter(|word| !word.is_empty()).enumerate() {
        if index == MAX_GROUPS {
            return reader.missed(shown, line, TOO_MUCH);
        }
        if let Some(algorithm) = group(name.trim_start_matches(['?', '*'])).and_then(agreement) {
            reader.found(algorithm, Some("tls-offer"), shown, line, Evidence::Config);
        }
    }
}

pub(super) fn offers(reader: &mut Reader, value: &str, shown: &str, line: u32, openssl: bool) {
    read_offers(reader, value, shown, line, openssl, true);
}

pub(super) fn openssl_inventory(reader: &mut Reader, value: &str, shown: &str, line: u32) -> bool {
    read_offers(reader, value, shown, line, true, false)
}

fn read_offers(
    reader: &mut Reader,
    value: &str,
    shown: &str,
    line: u32,
    openssl: bool,
    is_selected: bool,
) -> bool {
    reader.group_setting(shown, line);
    let work = value.len().saturating_mul(if openssl { 17 } else { 1 });
    if value.len() > MAX_VALUE || reader.file.budget.spend(work).is_none() {
        reader.missed(shown, line, TOO_MUCH);
        return false;
    }
    let mut allowed = BTreeSet::new();
    let mut complete = true;
    let words = value
        .split(|c: char| {
            matches!(c, ':' | '/') || !openssl && (c == ',' || c.is_ascii_whitespace())
        })
        .map(str::trim)
        .filter(|word| openssl || !word.is_empty());
    for (index, word) in words.enumerate() {
        if index >= MAX_GROUPS {
            reader.missed(shown, line, TOO_MUCH);
            // The unread suffix might remove an earlier group.
            return false;
        }
        let mut remove = false;
        let mut optional = false;
        let mut word = word;
        if openssl {
            let name = word.trim_start_matches(['?', '*', '-']);
            let signs = &word[..word.len() - name.len()];
            if name.is_empty()
                || name.starts_with('+')
                || name.contains(|c: char| c == ',' || c.is_ascii_whitespace())
                || ['?', '*', '-']
                    .iter()
                    .any(|sign| signs.matches(*sign).count() > 1)
            {
                reader.missed(shown, line, UNKNOWN);
                return false;
            }
            remove = signs.contains('-');
            optional = signs.contains('?');
            if matches!(
                name.to_ascii_lowercase().as_str(),
                "default" | "default_suite_b"
            ) {
                if remove || optional {
                    reader.missed(shown, line, UNKNOWN);
                    return false;
                }
                complete = false;
                reader.missed(shown, line, LEFT);
                continue;
            }
            word = name;
        } else if word.starts_with(['?', '*', '+', '-']) {
            complete = false;
            reader.missed(shown, line, UNKNOWN);
            continue;
        }
        let known = if openssl {
            openssl_group(word)
        } else {
            group(word)
        };
        match known {
            Some(group) if remove => {
                allowed.remove(group);
            }
            Some(group) => {
                allowed.insert(group);
            }
            None if !openssl
                && (word.eq_ignore_ascii_case("auto") || word.eq_ignore_ascii_case("default")) =>
            {
                complete = false;
                reader.missed(shown, line, LEFT);
            }
            None => {
                complete = false;
                reader.missed(shown, line, if is_open(word) { CHOSEN } else { UNKNOWN });
                if openssl && !optional {
                    return false;
                }
            }
        }
    }
    if is_selected && complete && !allowed.is_empty() {
        let classical = allowed.iter().all(|group| {
            agreement(group)
                .is_some_and(|algorithm| matches!(algorithm.family, Some("ECDH" | "FFDH")))
        });
        let kind = if classical {
            "tls-classical-groups"
        } else {
            "tls-other-groups"
        };
        reader.found(tls(), Some(kind), shown, line, Evidence::Config);
        reader.found(
            tls(),
            Some("tls-groups-complete"),
            shown,
            line,
            Evidence::Config,
        );
    }
    for group in allowed {
        if is_selected {
            reader.named_group(group, shown, line, Evidence::Config);
        } else if let Some(algorithm) = agreement(group) {
            reader.found(algorithm, Some("tls-offer"), shown, line, Evidence::Config);
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::group;

    #[test]
    fn iana_codes_and_names_agree() {
        for (code, name) in [
            (256, "ffdhe2048"),
            (257, "ffdhe3072"),
            (258, "ffdhe4096"),
            (259, "ffdhe6144"),
            (260, "ffdhe8192"),
            (4587, "SecP256r1MLKEM768"),
            (4588, "X25519MLKEM768"),
            (4589, "SecP384r1MLKEM1024"),
        ] {
            assert_eq!(group(name), Some(name));
            assert_eq!(group(&code.to_string()), Some(name));
            assert_eq!(group(&format!("0x{code:x}")), Some(name));
        }
        assert_eq!(group("0xffff"), None);
    }
}
