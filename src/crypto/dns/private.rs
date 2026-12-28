//! BIND DNSSEC private-key format.

use super::{algorithm, found, missed, place, zone::signature_names, Cryptography, File, SPENT};
use crate::crypto::{algorithms::size, material};

pub(in crate::crypto) fn private_key(into: &mut Cryptography, file: &File) -> bool {
    let mut rows = file.bytes.split(|&byte| byte == b'\n');
    let header = crate::mark(const { &crate::turned(b"Private-key-format:") });
    let Some(version) = rows
        .next()
        .and_then(|row| row.trim_ascii_start().strip_prefix(header.as_slice()))
    else {
        return false;
    };
    if file.budget.spend(file.bytes.len()).is_none() {
        into.missed(file.path, SPENT);
        return true;
    }
    if !matches!(version.trim_ascii(), b"v1.0" | b"v1.1" | b"v1.2" | b"v1.3") {
        missed(
            into,
            file,
            1,
            "has an unknown BIND private key format version",
        );
    }
    let algorithm_field = crate::mark(const { &crate::turned(b"Algorithm:") });
    let modulus_field = crate::mark(const { &crate::turned(b"Modulus:") });
    let mut code = None;
    let mut modulus = None;
    let mut line = 1;
    let mut repeated = false;
    for (index, row) in (2..).zip(rows) {
        let row = row.trim_ascii();
        if let Some(value) = row.strip_prefix(algorithm_field.as_slice()) {
            if line != 1 {
                repeated = true;
                continue;
            }
            let number = value
                .trim_ascii()
                .split(|byte| byte.is_ascii_whitespace())
                .next();
            code = number.and_then(|n| std::str::from_utf8(n).ok()?.parse::<u8>().ok());
            line = index;
        } else if let Some(value) = row.strip_prefix(modulus_field.as_slice()) {
            repeated |= modulus.is_some();
            modulus.get_or_insert(value.trim_ascii());
        }
    }
    if repeated {
        missed(into, file, 1, "has repeated fields in a BIND private key");
    }
    let names = match code {
        Some(157) => &["HMAC-MD5"][..],
        Some(161) => &["HMAC-SHA-1"][..],
        Some(162) => &["HMAC-SHA-224"][..],
        Some(163) => &["HMAC-SHA-256"][..],
        Some(164) => &["HMAC-SHA-384"][..],
        Some(165) => &["HMAC-SHA-512"][..],
        _ => code.map(signature_names).unwrap_or_default(),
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
                place.as_deref().unwrap_or("BIND DNSSEC"),
                algorithm,
            );
        }
        for algorithm in more.iter().filter_map(|name| algorithm(name)) {
            found(into, file, line, "BIND DNSSEC", algorithm);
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
    material::key_at(
        into,
        &key,
        "private-key",
        false,
        place(file, line, "BIND DNSSEC"),
    );
    true
}
