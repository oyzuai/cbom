//! BIND DNSSEC private-key format.

use super::{
    algorithm, found, missed, place,
    zone::{base64_digits, signature_names},
    Cryptography, File, SPENT,
};
use crate::crypto::{algorithms::size, material};

pub(in crate::crypto) struct KeyFile {
    pub whole: bool,
    pub redacted: Option<Vec<u8>>,
}

pub(in crate::crypto) fn private_key(into: &mut Cryptography, file: &File) -> Option<KeyFile> {
    let mut rows = file.bytes.split(|&byte| byte == b'\n');
    let header = crate::mark(const { &crate::turned(b"Private-key-format:") });
    let version = rows
        .next()
        .and_then(|row| row.trim_ascii_start().strip_prefix(header.as_slice()))?;
    if file.budget.spend(file.bytes.len()).is_none() {
        into.missed(file.path, SPENT);
        return Some(KeyFile {
            whole: false,
            redacted: None,
        });
    }
    let version = version.trim_ascii();
    let mut whole = matches!(version, b"v1.0" | b"v1.1" | b"v1.2" | b"v1.3");
    if !whole {
        missed(
            into,
            file,
            1,
            "has an unknown BIND private key format version",
        );
    }
    let mut code = None;
    let mut modulus = None;
    let mut line = 1;
    let mut repeated = false;
    let mut has_material = false;
    for (index, row) in (2..).zip(rows) {
        let row = row.trim_ascii();
        if row.is_empty() {
            continue;
        }
        let (tag, value) = field(row).unwrap_or(("", &[]));
        let value = value.trim_ascii();
        let known = if word!(tag, b"Algorithm") {
            let end = value
                .iter()
                .position(u8::is_ascii_whitespace)
                .unwrap_or(value.len());
            let number = std::str::from_utf8(&value[..end])
                .ok()
                .and_then(|n| n.parse::<u8>().ok());
            if line == 1 {
                code = number;
                line = index;
            } else {
                repeated = true;
            }
            let label = value[end..].trim_ascii();
            let label = label
                .strip_prefix(b"(")
                .and_then(|label| label.strip_suffix(b")"));
            number.is_some()
                && (end == value.len()
                    || label.is_some_and(|label| {
                        !label.is_empty()
                            && label
                                .iter()
                                .all(|byte| byte.is_ascii_alphanumeric() || b"-_ /".contains(byte))
                    }))
        } else if material_tag(tag) {
            has_material = true;
            if word!(tag, b"Modulus") {
                repeated |= modulus.is_some();
                modulus.get_or_insert(value);
            }
            base64_value(value)
        } else if word!(tag, b"External") {
            value.is_empty()
        } else {
            version == b"v1.3" && metadata(tag, value)
        };
        if !known {
            whole = false;
            if file.budget.spend(16 + file.path.len().min(1024)).is_none() {
                continue;
            }
            let reason = "has a BIND private key row that is not read";
            if tag.len() <= 24
                && tag.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
                && tag
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
            {
                missed(into, file, index, format!("{reason} ({tag})"));
            } else {
                missed(into, file, index, reason);
            }
        }
    }
    if repeated {
        missed(into, file, 1, "has repeated fields in a BIND private key");
    }
    if file.budget.is_spent() {
        into.missed(file.path, SPENT);
    }
    if whole || line != 1 || has_material {
        identity(into, file, line, code, modulus);
    }
    whole &= code.is_some();
    let redacted = (!whole && has_material && code.is_some()).then(|| {
        let mut bytes = file.bytes.to_vec();
        for row in bytes.split_mut(|&byte| byte == b'\n') {
            let Some((tag, value)) = field(row) else {
                continue;
            };
            if material_tag(tag) && base64_value(value) {
                let from = row.len() - value.len();
                row[from..].fill(b' ');
            }
        }
        bytes
    });
    Some(KeyFile { whole, redacted })
}

fn field(row: &[u8]) -> Option<(&str, &[u8])> {
    let colon = row.iter().position(|&byte| byte == b':')?;
    let tag = std::str::from_utf8(row[..colon].trim_ascii()).ok()?;
    Some((tag, &row[colon + 1..]))
}

fn base64_value(value: &[u8]) -> bool {
    base64_digits(
        value
            .iter()
            .copied()
            .filter(|byte| !byte.is_ascii_whitespace()),
    )
}

fn material_tag(tag: &str) -> bool {
    word!(
        tag,
        b"Modulus",
        b"PublicExponent",
        b"PrivateExponent",
        b"Prime1",
        b"Prime2",
        b"Exponent1",
        b"Exponent2",
        b"Coefficient",
        b"PrivateKey",
        b"Key",
        b"Bits",
        b"GostAsn1",
        b"Engine",
        b"Label",
        b"Prime(p)",
        b"Subprime(q)",
        b"Base(g)",
        b"Private_value(x)",
        b"Public_value(y)",
        b"Generator(g)"
    )
}

fn metadata(tag: &str, value: &[u8]) -> bool {
    let time = word!(
        tag,
        b"Created",
        b"Publish",
        b"Activate",
        b"Revoke",
        b"Inactive",
        b"Delete",
        b"DSPublish",
        b"DSDelete",
        b"SyncPublish",
        b"SyncDelete"
    );
    let number = word!(tag, b"Predecessor", b"Successor", b"MaxTTL", b"RollPeriod");
    (time && value.len() == 14 || number && (1..=10).contains(&value.len()))
        && value.iter().all(u8::is_ascii_digit)
}

fn identity(
    into: &mut Cryptography,
    file: &File,
    line: u32,
    code: Option<u8>,
    modulus: Option<&[u8]>,
) {
    let names = match code {
        Some(157) => &["HMAC-MD5"][..],
        Some(161) => &["HMAC-SHA-1"][..],
        Some(162) => &["HMAC-SHA-224"][..],
        Some(163) => &["HMAC-SHA-256"][..],
        Some(164) => &["HMAC-SHA-384"][..],
        Some(165) => &["HMAC-SHA-512"][..],
        _ => code.map(signature_names).unwrap_or_default(),
    };
    let (label, kind) = if names.first().is_some_and(|name| name.starts_with("HMAC-")) {
        ("BIND TSIG", "secret-key")
    } else {
        ("BIND DNSSEC", "private-key")
    };
    let mut key = "unknown".to_owned();
    if let Some((primary, more)) = names.split_first() {
        let rsa = *primary == "RSASSA-PKCS1";
        let bits = modulus
            .filter(|body| rsa && body.len() <= 128 * 1024)
            .and_then(material::base64)
            .as_deref()
            .and_then(material::bit_length);
        if rsa && bits.is_none() {
            missed(into, file, line, "has a BIND RSA key size that is not read");
        }
        if let Some(algorithm) = algorithm(primary) {
            let parameter = bits.and_then(size);
            let place = bits
                .filter(|_| parameter.is_none())
                .map(|bits| format!("BIND DNSSEC ({bits}-bit RSA)"));
            let algorithm = algorithm.with(parameter);
            key = algorithm.full_name();
            found(
                into,
                file,
                line,
                place.as_deref().unwrap_or(label),
                algorithm,
            );
        }
        for algorithm in more.iter().filter_map(|name| algorithm(name)) {
            found(into, file, line, label, algorithm);
        }
    } else if let Some(code) = code {
        missed(
            into,
            file,
            line,
            format!("has an unknown BIND private key algorithm ({code})"),
        );
    } else {
        missed(
            into,
            file,
            line,
            "has a BIND private key without a readable algorithm number",
        );
    }
    material::key_at(into, &key, kind, false, place(file, line, label));
}
