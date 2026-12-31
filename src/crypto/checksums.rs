//! File inventories from dpkg's deb-md5sums(5) and Arch's ALPM-MTREE.
//! A checksum describes the package contents. No trust decision follows from it.

use super::{algorithms, Cryptography, Evidence, File, Occurrence, SPENT};
use std::collections::BTreeSet;

pub(super) fn record(
    into: &mut Cryptography,
    path: &str,
    name: &str,
    field: &str,
    line: Option<u32>,
) {
    let Some(algorithm) = algorithms::named(name) else {
        return into.missed(path, "uses an unknown checksum algorithm");
    };
    into.found(
        algorithm,
        None,
        Occurrence {
            evidence: Evidence::Config,
            location: path.to_owned(),
            line,
            symbol: field.to_owned(),
            caller: None,
            source: None,
        },
    );
    into.read += 1;
}

pub(super) fn manifest(into: &mut Cryptography, file: &File) -> Result<bool, &'static str> {
    let deb = match file.name() {
        "md5sums"
            if file.path.split('/').any(|part| {
                part == "DEBIAN"
                    || part.strip_suffix('!').is_some_and(|name| {
                        name == "control.tar" || name.starts_with("control.tar.")
                    })
            }) =>
        {
            true
        }
        ".MTREE" => false,
        _ => return Ok(false),
    };
    if !deb && !file.bytes.starts_with(b"#mtree") {
        return Ok(false);
    }
    let mut seen = BTreeSet::new();
    let mut wrong = false;
    for (index, row) in file.bytes.split(|b| *b == b'\n').enumerate() {
        if index >= 1_000_000 {
            return Err("has too many package checksum entries");
        }
        file.budget.spend(row.len() + 32).ok_or(SPENT)?;
        let row = row.trim_ascii();
        if row.is_empty() || !deb && row.starts_with(b"#") {
            continue;
        }
        let mut check = |algorithm, field, value: &[u8], size| {
            if value.len() != size || !value.iter().all(u8::is_ascii_hexdigit) {
                wrong = true;
            } else if seen.insert(field) {
                record(into, file.path, algorithm, field, Some(index as u32 + 1));
            }
        };
        if deb {
            let row = row.strip_prefix(b"\\").unwrap_or(row);
            if row.len() > 34 && matches!(&row[32..34], b"  " | b" *") {
                check("MD5", "md5sums (damage detection only)", &row[..32], 32);
            } else {
                wrong = true;
            }
        } else {
            let mut fields = row.split(u8::is_ascii_whitespace).filter(|s| !s.is_empty());
            fields.next();
            for field in fields {
                let Some(at) = field.iter().position(|b| *b == b'=') else {
                    continue;
                };
                let value = &field[at + 1..];
                match &field[..at] {
                    b"md5digest" | b"md5" => {
                        check("MD5", "md5digest (damage detection only)", value, 32)
                    }
                    b"sha1digest" | b"sha1" => check("SHA-1", "sha1digest", value, 40),
                    b"sha256digest" | b"sha256" => check("SHA-256", "sha256digest", value, 64),
                    b"sha384digest" | b"sha384" => check("SHA-384", "sha384digest", value, 96),
                    b"sha512digest" | b"sha512" => check("SHA-512", "sha512digest", value, 128),
                    key if key.ends_with(b"digest") => {
                        return Err("has an unknown checksum algorithm")
                    }
                    _ => {}
                }
            }
        }
    }
    if wrong {
        return Err("has a malformed package checksum");
    }
    Ok(!seen.is_empty())
}
