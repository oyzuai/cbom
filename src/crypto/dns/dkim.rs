//! The DNS TXT key tag list from RFC 6376 and RFC 8463.

use super::{found, missed, Cryptography, File};
use crate::crypto::{
    algorithms::{named, size},
    material,
};
use std::collections::BTreeSet;

fn text(data: &[&str]) -> Option<Vec<u8>> {
    if !data.iter().any(|part| part.contains(['=', '\\'])) {
        return None;
    }
    let mut text = Vec::new();
    for part in data {
        let part = part
            .strip_prefix('"')
            .and_then(|part| part.strip_suffix('"'))
            .unwrap_or(part);
        let mut bytes = part.bytes();
        while let Some(byte) = bytes.next() {
            let byte = if byte != b'\\' {
                byte
            } else {
                let first = bytes.next()?;
                if first.is_ascii_digit() {
                    let (second, third) = (bytes.next()?, bytes.next()?);
                    if !second.is_ascii_digit() || !third.is_ascii_digit() {
                        return None;
                    }
                    u8::try_from(
                        u16::from(first - b'0') * 100
                            + u16::from(second - b'0') * 10
                            + u16::from(third - b'0'),
                    )
                    .ok()?
                } else {
                    first
                }
            };
            text.push(byte);
        }
    }
    Some(text)
}

fn tags(text: &str) -> impl Iterator<Item = &str> {
    text.trim().trim_end_matches(';').split(';').map(str::trim)
}

fn recognized(text: &str) -> bool {
    let mut public = false;
    let mut other_version = false;
    for (name, value) in tags(text).filter_map(|tag| tag.split_once('=')) {
        let (name, value) = (name.trim(), value.trim());
        if word!(name, b"v") {
            if word!(value, b"DKIM1") {
                return true;
            }
            other_version = true;
        } else if word!(name, b"p") {
            public = true;
        } else if word!(name, b"k") && word!(value, b"rsa", b"ed25519") {
            return true;
        }
    }
    public && !other_version
}

pub(super) fn marked(data: &[&str]) -> bool {
    text(data).map_or_else(
        || malformed(data),
        |text| recognized(&String::from_utf8_lossy(&text)),
    )
}

fn malformed(data: &[&str]) -> bool {
    data.iter()
        .any(|part| part.contains('\\') || part.contains('='))
        && data.iter().any(|part| recognized(part.trim_matches('"')))
}

pub(super) fn read(into: &mut Cryptography, file: &File, line: u32, data: &[&str]) -> bool {
    let Some(text) = text(data) else {
        let marked = malformed(data);
        if marked {
            missed(
                into,
                file,
                line,
                "has a DKIM key record that is not fully read",
            );
        }
        return marked;
    };
    let text = String::from_utf8_lossy(&text);
    if !recognized(&text) {
        return false;
    }
    let mut used = BTreeSet::new();
    let mut bad = false;
    let (mut public, mut hashes, mut kind) = (None, None, None);
    for (index, tag) in tags(&text).enumerate() {
        let Some((name, value)) = tag.split_once('=') else {
            bad = true;
            continue;
        };
        let (name, value) = (name.trim(), value.trim());
        if !name.starts_with(|c: char| c.is_ascii_alphabetic())
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            || !used.insert(name)
        {
            bad = true;
            continue;
        }
        if word!(name, b"v") {
            bad |= index != 0 || !word!(value, b"DKIM1");
        } else if word!(name, b"k") {
            kind = Some(value);
        } else if word!(name, b"p") {
            public = Some(value);
        } else if word!(name, b"h") {
            hashes = Some(value);
        }
    }
    if bad || public.is_none() {
        missed(
            into,
            file,
            line,
            "has a DKIM key record that is not fully read",
        );
    }
    let Some(public) = public.filter(|value| !value.is_empty()) else {
        return true;
    };
    let parts: Vec<_> = public.split_ascii_whitespace().collect();
    let bytes = if super::zone::base64_words(&parts) {
        material::base64(public.as_bytes())
    } else {
        None
    };
    let key = kind.unwrap_or("rsa");
    let (algorithm, bits) = if word!(key, b"rsa") {
        let bits = bytes.as_deref().and_then(material::rsa_public_bits);
        if bits.is_none() {
            missed(
                into,
                file,
                line,
                "has a DKIM RSA public key whose size is not read",
            );
        }
        ("RSA", bits)
    } else if word!(key, b"ed25519") {
        if !bytes.is_some_and(|bytes| bytes.len() == 32) {
            missed(
                into,
                file,
                line,
                "has a DKIM Ed25519 public key that is not read",
            );
        }
        ("Ed25519", None)
    } else {
        missed(into, file, line, "has an unknown DKIM key type");
        ("", None)
    };
    if let Some(algorithm) = named(algorithm) {
        let parameter = bits.and_then(size);
        let label = bits
            .filter(|_| parameter.is_none())
            .map(|bits| format!("DKIM ({bits}-bit RSA)"));
        found(
            into,
            file,
            line,
            label.as_deref().unwrap_or("DKIM"),
            algorithm.with(parameter),
        );
    }
    for hash in hashes
        .into_iter()
        .flat_map(|list| list.split(':'))
        .map(str::trim)
    {
        let algorithm = if word!(hash, b"sha1") {
            named("SHA-1")
        } else if word!(hash, b"sha256") {
            named("SHA-256")
        } else {
            None
        };
        if let Some(algorithm) = algorithm {
            found(into, file, line, "DKIM", algorithm);
        } else {
            missed(into, file, line, "has an unknown DKIM hash algorithm");
        }
    }
    true
}
