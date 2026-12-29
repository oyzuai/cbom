//! ECH configuration lists in service binding records (RFC 9848 and RFC 9849).

use super::{
    character_bytes, found, missed,
    zone::{number, strict_base64_len},
    Cryptography, File,
};
use crate::crypto::{
    algorithms::{named, Algorithm},
    material,
};
use std::collections::BTreeSet;

const UNREAD: &str = "has an ECH configuration that is not read";

pub(super) fn parameter(text: &str) -> Option<(bool, &str)> {
    let (key, value) = text.split_once('=').unwrap_or((text, ""));
    if word!(key, b"key5") {
        Some((true, value))
    } else if word!(key, b"ech", b"echconfig") {
        Some((false, value))
    } else {
        None
    }
}

pub(super) fn parameter_issue(parameters: &[&str], has_ech: bool) -> Option<&'static str> {
    let fields = parameters
        .iter()
        .map(|&text| text.split_once('=').unwrap_or((text, "")));
    let mut lists = fields
        .clone()
        .filter(|(key, _)| word!(key, b"mandatory", b"key0"));
    if !has_ech && lists.clone().next().is_none() {
        return None;
    }

    let mut codes = BTreeSet::new();
    let mut names = BTreeSet::new();
    for (key, value) in fields {
        let first = if let Some(code) = key_code(key) {
            if has_ech && code == 1 && !valid_alpn(key, value) {
                return Some("has an ALPN service parameter that is not read");
            }
            codes.insert(code)
        } else if has_ech {
            names.insert(key.to_ascii_lowercase())
        } else {
            true
        };
        if has_ech && !first {
            return Some("has a repeated DNS service parameter");
        }
    }

    let mut invalid_code = |code| {
        if has_ech {
            code == 0 || !codes.remove(&code)
        } else {
            code == 5 && !codes.contains(&code)
        }
    };
    let invalid = lists.any(|(key, value)| {
        if word!(key, b"mandatory") {
            let value = value
                .strip_prefix('"')
                .and_then(|value| value.strip_suffix('"'))
                .unwrap_or(value);
            value.split(',').any(|key| match key_code(key) {
                Some(code) => invalid_code(code),
                None => has_ech && !names.remove(&key.to_ascii_lowercase()),
            })
        } else {
            let mut bytes = Vec::new();
            if character_bytes(value, &mut bytes).is_none() {
                return has_ech;
            }
            let (keys, trailing) = bytes.as_chunks::<2>();
            has_ech && (keys.is_empty() || !trailing.is_empty())
                || keys
                    .iter()
                    .copied()
                    .map(u16::from_be_bytes)
                    .any(&mut invalid_code)
        }
    });
    invalid.then_some("has a mandatory service parameter that is missing or not read")
}

fn valid_alpn(key: &str, value: &str) -> bool {
    let mut bytes = Vec::new();
    if character_bytes(value, &mut bytes).is_none() || bytes.is_empty() {
        return false;
    }
    if word!(key, b"alpn") {
        let mut list = bytes.into_iter();
        let mut length = 0;
        while let Some(byte) = list.next() {
            match byte {
                b',' if length > 0 => {
                    length = 0;
                    continue;
                }
                b',' => return false,
                b'\\' => {
                    if !matches!(list.next(), Some(b'\\' | b',')) {
                        return false;
                    }
                }
                _ => {}
            }
            length += 1;
            if length > usize::from(u8::MAX) {
                return false;
            }
        }
        return length > 0;
    }

    let mut wire = bytes.as_slice();
    while let Some((&length, rest)) = wire.split_first() {
        if length == 0 {
            return false;
        }
        let Some(next) = rest.get(usize::from(length)..) else {
            return false;
        };
        wire = next;
    }
    true
}

fn key_code(key: &str) -> Option<u16> {
    let code = match key {
        key if word!(key, b"mandatory") => 0,
        key if word!(key, b"alpn") => 1,
        key if word!(key, b"no-default-alpn") => 2,
        key if word!(key, b"port") => 3,
        key if word!(key, b"ipv4hint") => 4,
        key if word!(key, b"ech") => 5,
        key if word!(key, b"ipv6hint") => 6,
        key if word!(key, b"dohpath") => 7,
        key if word!(key, b"ohttp") => 8,
        key if word!(key, b"tls-supported-groups") => 9,
        key if word!(key, b"docpath") => 10,
        key if word!(key, b"pvd") => 11,
        key if word!(key, b"oots") => 12,
        _ => {
            let (prefix, digits) = key.split_at_checked(3)?;
            if word!(prefix, b"key") && (digits.len() == 1 || !digits.starts_with('0')) {
                return number(digits);
            }
            return None;
        }
    };
    Some(code)
}

/// A key that RFC 9460 does not allow, such as one in quotes or with escapes.
pub(super) fn malformed(text: &str) -> bool {
    let key = text.split_once('=').map_or(text, |(key, _)| key);
    key.is_empty()
        || !key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        || key.split_at_checked(3).is_some_and(|(prefix, digits)| {
            word!(prefix, b"key")
                && digits.len() > 1
                && digits.starts_with('0')
                && digits.bytes().all(|byte| byte.is_ascii_digit())
        })
}

pub(super) fn read(
    into: &mut Cryptography,
    file: &File,
    line: u32,
    kind: &str,
    parameters: &[&str],
) {
    let label = format!("{kind} ECH");
    let work = 16 + file.path.len().min(1024);
    let mut seen = false;
    for (wire, text) in parameters
        .iter()
        .filter_map(|parameter_text| parameter(parameter_text))
    {
        if seen {
            missed(into, file, line, "has a repeated ECH parameter");
        }
        seen = true;
        let mut bytes = Vec::new();
        if character_bytes(text, &mut bytes).is_none() {
            missed(into, file, line, UNREAD);
            continue;
        }
        let decoded;
        let payload = if wire {
            Some(bytes.as_slice())
        } else if strict_base64_len(bytes.iter().copied()).is_some() {
            decoded = material::base64(&bytes);
            decoded.as_deref()
        } else {
            None
        };
        let Some(mut configs) = payload.and_then(list) else {
            missed(into, file, line, UNREAD);
            continue;
        };
        while !configs.is_empty() {
            if file.budget.spend(work).is_none() {
                into.missed(file.path, crate::SPENT);
                return;
            }
            let Some((version, contents)) = word16(&mut configs).zip(vector(&mut configs)) else {
                missed(into, file, line, UNREAD);
                break;
            };
            if version != 0xfe0d {
                missed(
                    into,
                    file,
                    line,
                    format!("has an unknown ECH configuration version ({version:#06x})"),
                );
                continue;
            }
            let Some((kem, key_len, suites, extensions)) = config(contents) else {
                missed(into, file, line, UNREAD);
                continue;
            };
            if let Some((expected, algorithms)) = kem_algorithms(kem) {
                if key_len != expected {
                    missed(into, file, line, UNREAD);
                }
                for algorithm in algorithms.into_iter().flatten() {
                    found(into, file, line, &label, algorithm);
                }
                if let Some(algorithm) = kem_kdf(kem) {
                    found(into, file, line, &label, algorithm);
                }
            } else {
                unknown(into, file, line, "KEM", kem);
            }
            for &[kdf_high, kdf_low, aead_high, aead_low] in suites.as_chunks::<4>().0 {
                if file.budget.spend(work).is_none() {
                    into.missed(file.path, crate::SPENT);
                    return;
                }
                let kdf = u16::from_be_bytes([kdf_high, kdf_low]);
                let aead = u16::from_be_bytes([aead_high, aead_low]);
                if let Some(algorithm) = kdf_algorithm(kdf) {
                    found(into, file, line, &label, algorithm);
                } else {
                    unknown(into, file, line, "KDF", kdf);
                }
                if let Some(algorithm) = aead_algorithm(aead) {
                    found(into, file, line, &label, algorithm);
                } else {
                    unknown(into, file, line, "AEAD", aead);
                }
            }
            if !extensions.is_empty() {
                missed(
                    into,
                    file,
                    line,
                    "has ECH configuration extensions that are not read",
                );
            }
        }
    }
}

fn unknown(into: &mut Cryptography, file: &File, line: u32, field: &str, number: u16) {
    missed(
        into,
        file,
        line,
        format!("has an unknown ECH HPKE {field} ({number:#06x})"),
    );
}

fn take<'a>(bytes: &mut &'a [u8], size: usize) -> Option<&'a [u8]> {
    let (here, rest) = bytes.split_at_checked(size)?;
    *bytes = rest;
    Some(here)
}

fn word16(bytes: &mut &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes(*take(bytes, 2)?.first_chunk()?))
}

fn vector<'a>(bytes: &mut &'a [u8]) -> Option<&'a [u8]> {
    let size = usize::from(word16(bytes)?);
    take(bytes, size)
}

fn list(mut data: &[u8]) -> Option<&[u8]> {
    let values = vector(&mut data)?;
    (data.is_empty() && values.len() >= 4).then_some(values)
}

fn config(mut data: &[u8]) -> Option<(u16, usize, &[u8], &[u8])> {
    take(&mut data, 1)?;
    let kem = word16(&mut data)?;
    let key = vector(&mut data)?;
    let suites = vector(&mut data)?;
    let &[_, name_length] = take(&mut data, 2)? else {
        return None;
    };
    take(&mut data, usize::from(name_length))?;
    let mut extensions = vector(&mut data)?;
    if key.is_empty()
        || suites.is_empty()
        || !suites.len().is_multiple_of(4)
        || name_length == 0
        || !data.is_empty()
    {
        return None;
    }
    let contents = extensions;
    while !extensions.is_empty() {
        word16(&mut extensions)?;
        vector(&mut extensions)?;
    }
    Some((kem, key.len(), suites, contents))
}

fn kem_algorithms(code: u16) -> Option<(usize, [Option<Algorithm>; 2])> {
    let ec = |curve| named("ECDH").map(|algorithm| algorithm.with(Some(curve)));
    let (length, algorithms) = match code {
        0x0010 => (65, [ec("P-256"), None]),
        0x0011 => (97, [ec("P-384"), None]),
        0x0012 => (133, [ec("P-521"), None]),
        0x0013 => (32, [ec("P-256"), None]),
        0x0014 => (48, [ec("P-384"), None]),
        0x0015 => (66, [ec("P-521"), None]),
        0x0016 => (65, [ec("secp256k1"), None]),
        0x0020 | 0x0022 => (32, [named("X25519"), None]),
        0x0021 => (56, [named("X448"), None]),
        0x0030 => (
            1216,
            [
                named("X25519"),
                named("Kyber").map(|algorithm| algorithm.with(Some("768"))),
            ],
        ),
        0x0040 => (800, [named("ML-KEM-512"), None]),
        0x0041 => (1184, [named("ML-KEM-768"), None]),
        0x0042 => (1568, [named("ML-KEM-1024"), None]),
        0x0050 => (1249, [named("ML-KEM-768"), ec("P-256")]),
        0x0051 => (1665, [named("ML-KEM-1024"), ec("P-384")]),
        0x647a => (1216, [named("ML-KEM-768"), named("X25519")]),
        _ => return None,
    };
    Some((length, algorithms))
}

fn kdf_algorithm(code: u16) -> Option<Algorithm> {
    let hash = match code {
        1 => "SHA-256",
        2 => "SHA-384",
        3 => "SHA-512",
        0x0010 => return named("SHAKE128"),
        0x0011 => return named("SHAKE256"),
        _ => return None,
    };
    named("HKDF").map(|algorithm| algorithm.with(Some(hash)))
}

fn kem_kdf(code: u16) -> Option<Algorithm> {
    match code {
        0x0010 | 0x0013 | 0x0016 | 0x0020 | 0x0022 => kdf_algorithm(1),
        0x0011 | 0x0014 => kdf_algorithm(2),
        0x0012 | 0x0015 | 0x0021 => kdf_algorithm(3),
        0x0050 | 0x0051 | 0x647a => named("SHA3-256"),
        _ => None,
    }
}

fn aead_algorithm(code: u16) -> Option<Algorithm> {
    match code {
        1 => named("AES-GCM").map(|algorithm| algorithm.with(Some("128"))),
        2 => named("AES-GCM").map(|algorithm| algorithm.with(Some("256"))),
        3 => named("ChaCha20-Poly1305"),
        _ => None,
    }
}
