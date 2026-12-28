//! Explicitly enabled TLS groups, as named in the IANA TLS Supported Groups registry.

use super::{
    super::{
        algorithms::{ffdhe, named, Algorithm},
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
        _ => return Some(named("ECDH")?.with(Some(group))),
    };
    Some(Algorithm {
        name: hybrid,
        primitive: Some("key-agree"),
        family: None,
        parameter: None,
        mode: None,
    })
}

pub(super) fn is_openssl_command(name: &str) -> bool {
    name.eq_ignore_ascii_case("groups") || name.eq_ignore_ascii_case("curves")
}

pub(super) fn offers(reader: &mut Reader, value: &str, shown: &str, line: u32, openssl: bool) {
    reader.group_setting(shown, line);
    let work = value.len().saturating_mul(if openssl { 17 } else { 1 });
    if value.len() > MAX_VALUE || reader.file.budget.spend(work).is_none() {
        return reader.missed(shown, line, TOO_MUCH);
    }
    let mut allowed = BTreeSet::new();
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
            return;
        }
        let mut remove = false;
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
                return reader.missed(shown, line, UNKNOWN);
            }
            remove = signs.contains('-');
            word = name;
        } else if word.starts_with(['?', '*', '+', '-']) {
            reader.missed(shown, line, UNKNOWN);
            continue;
        }
        match group(word) {
            Some(group) if remove => {
                allowed.remove(group);
            }
            Some(group) => {
                allowed.insert(group);
            }
            None if word.eq_ignore_ascii_case("auto") || word.eq_ignore_ascii_case("default") => {
                reader.missed(shown, line, LEFT);
            }
            None if is_open(word) => reader.missed(shown, line, CHOSEN),
            None => reader.missed(shown, line, UNKNOWN),
        }
    }
    for group in allowed {
        reader.named_group(group, shown, line, Evidence::Config);
    }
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
