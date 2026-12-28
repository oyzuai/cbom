//! The Caddyfile `tls` directive and the options it encloses, the key that Caddy
//! makes for its certificates, and how it reaches other servers over TLS.

use super::{
    lines,
    meaning::{is_open, names_any, Reader, BROKEN, TOO_MUCH, UNKNOWN},
};
use crate::crypto::{checks::Checks, Evidence};

/// All that Caddy knows as the key of a certificate.
const KEYS: &[&str] = &["ed25519", "p256", "p384", "rsa2048", "rsa4096"];

pub(super) fn read(reader: &mut Reader, text: &str) {
    if reader.file.budget.spend(text.len()).is_none() {
        return reader.missed("", 1, TOO_MUCH);
    }
    let mut depth = 0usize;
    let mut tls = None;
    for (line, row) in (1..).zip(text.lines()) {
        let row = lines::uncommented(row.trim());
        let mut words = row.split_ascii_whitespace();
        let Some(name) = words.next() else { continue };
        let value = row[name.len()..].trim();
        let opens = name == "{" || words.clone().last() == Some("{");
        let closes = name == "}";
        if closes {
            if tls.is_some_and(|(at, _)| at == depth) {
                tls = None;
            }
            depth = depth.saturating_sub(1);
        } else if name == "tls" {
            reader.tls(name, line);
            if opens {
                tls = Some((depth + 1, line));
            }
        } else if matches!(name, "key_type" | "tls_curves") {
            // `key_type` is both an option of the whole server and of one site.
            let value = value.trim_matches(['"', '`']);
            let known = if name == "key_type" { name } else { "curves" };
            let is_new = name == "key_type" && !is_open(value) && !KEYS.contains(&value);
            match value {
                "" => reader.missed(name, line, BROKEN),
                _ if is_new => reader.missed(name, line, UNKNOWN),
                value => lines::tls_setting(reader, known, name, value, line),
            }
        } else if name == "tls_insecure_skip_verify" {
            reader.checked(Checks::Off, name, line, Evidence::Config);
        } else if tls.is_some_and(|(at, _)| at == depth) {
            match name {
                "curves" | "protocols" | "ciphers" if !value.is_empty() => {
                    lines::tls_setting(reader, name, name, value, line);
                }
                "curves" | "protocols" | "ciphers" => reader.missed(name, line, BROKEN),
                _ if names_any(name) || names_any(value) => reader.missed("", line, UNKNOWN),
                _ => {}
            }
        } else if !opens && (names_any(name) || name == "import" && names_any(value)) {
            reader.missed("", line, UNKNOWN);
        }
        if opens {
            depth += 1;
        }
    }
    if let Some((_, line)) = tls {
        reader.missed("tls", line, BROKEN);
    }
}
