//! WireGuard protocol revision 1, OpenVPN 2.6 manual (2.4 ncp-ciphers),
//! MIT Kerberos 1.21 krb5.conf, kdc.conf and encryption types.
//! Read choices without retaining any credential or unrecognized value.

use super::{
    super::algorithms::{curve, hmac, named},
    meaning::{Reader, BROKEN, TOO_MUCH, UNKNOWN},
    names,
};

fn rows<'a>(reader: &mut Reader, text: &'a str, mut read: impl FnMut(&mut Reader, u32, &'a str)) {
    if reader.file.budget.spend(text.len()).is_none() {
        return reader.missed("", 1, TOO_MUCH);
    }
    for (i, row) in text.trim_start_matches('\u{feff}').lines().enumerate() {
        let line = i as u32 + 1;
        if i >= 1 << 16 || reader.file.budget.spend(64).is_none() {
            return reader.missed("", line, TOO_MUCH);
        }
        let row = row.split(['#', ';']).next().unwrap_or_default().trim();
        if !row.is_empty() {
            read(reader, line, row);
        }
    }
}

pub(super) fn wireguard(reader: &mut Reader, text: &str) {
    let mut interface = false;
    let mut found = false;
    rows(reader, text, |reader, line, row| {
        if row == "[Interface]" {
            interface = true;
        }
        if row == "[Peer]" && interface && !found {
            for name in ["X25519", "ChaCha20-Poly1305", "BLAKE2s"] {
                if let Some(a) = named(name) {
                    reader.set(&[a], "[Peer]", line);
                }
            }
            found = true;
        }
    });
    if !found {
        reader.missed("[Interface]", 1, BROKEN);
    }
}

// Plain .conf files need a distinctive option before we interpret 'auth' or 'cipher'.
pub(super) fn profile(text: &str) -> bool {
    text.lines().take(1000).any(|row| {
        matches!(
            row.split_ascii_whitespace().next(),
            Some(
                "data-ciphers"
                    | "ncp-ciphers"
                    | "data-ciphers-fallback"
                    | "tls-version-min"
                    | "tls-ciphersuites"
                    | "tls-crypt"
                    | "tls-auth"
            )
        )
    })
}

pub(super) fn openvpn(reader: &mut Reader, text: &str) {
    let mut block = None;
    rows(reader, text, |reader, line, row| {
        if let Some((name, _)) = block {
            if row.strip_prefix("</").and_then(|s| s.strip_suffix('>')) == Some(name) {
                block = None;
            }
            return;
        }
        if let Some(tag) = row.strip_prefix('<').and_then(|s| s.strip_suffix('>')) {
            if !matches!(tag, "connection" | "/connection") {
                if tag == "dh" {
                    option(reader, "dh", "[inline]", line);
                }
                block = Some((tag, line));
            }
            return;
        }
        let mut parts = row.split_ascii_whitespace();
        let key = parts.next().unwrap_or_default().trim_start_matches("--");
        if key == "config" {
            return reader.missed(key, line, "refers to another OpenVPN file");
        }
        if !matches!(
            key,
            "cipher"
                | "data-ciphers"
                | "data-ciphers-fallback"
                | "ncp-ciphers"
                | "auth"
                | "tls-version-min"
                | "tls-cipher"
                | "tls-ciphersuites"
                | "dh"
                | "ecdh-curve"
        ) {
            return;
        }
        let value = parts.next().unwrap_or_default().trim_matches(['\'', '"']);
        if parts.next().is_some() {
            reader.missed(key, line, UNKNOWN);
        }
        if matches!(
            key,
            "data-ciphers" | "ncp-ciphers" | "tls-cipher" | "tls-ciphersuites"
        ) {
            for (i, item) in value.split(':').enumerate() {
                if i >= 64 || reader.file.budget.spend(256).is_none() {
                    return reader.missed(key, line, TOO_MUCH);
                }
                if item.len() > 256 {
                    reader.missed(key, line, TOO_MUCH);
                    continue;
                }
                let shown = format!("{key}[{}]", i + 1);
                if matches!(key, "tls-cipher" | "tls-ciphersuites") {
                    if let Some((suite, algorithms)) = names::suite(item)
                        .filter(|(name, _)| name.contains("_WITH_") == (key == "tls-cipher"))
                    {
                        reader.set(&algorithms, &shown, line);
                        reader.tls(&shown, line).suites.insert(suite);
                    } else {
                        reader.missed(&shown, line, UNKNOWN);
                    }
                } else {
                    option(reader, &shown, item.strip_prefix('?').unwrap_or(item), line);
                }
            }
        } else {
            option(reader, key, value, line);
        }
    });
    if let Some((_, line)) = block {
        reader.missed("", line, BROKEN);
    }
}

fn option(reader: &mut Reader, key: &str, value: &str, line: u32) {
    if value.is_empty() || value.len() > 256 {
        return reader.missed(key, line, UNKNOWN);
    }
    let one = match key {
        "tls-version-min" => {
            let version = if value == "1.0" {
                "TLSv1".to_owned()
            } else {
                format!("TLSv{value}")
            };
            return reader.openssl_bound(key, line, &version, true);
        }
        "dh" if value == "none" => return,
        "dh" => named("DH"),
        "ecdh-curve" => curve(value).and_then(|p| named("EC").map(|a| a.with(Some(p)))),
        "auth" if value == "none" => return,
        "auth" => hmac(value),
        _ if value == "none" => return,
        _ => names::algorithms(value)
            .and_then(|a| a.first().copied())
            .filter(|a| matches!(a.primitive, Some("block-cipher" | "stream-cipher" | "ae"))),
    };
    if let Some(a) = one {
        reader.set(&[a], key, line);
    } else {
        reader.missed(key, line, UNKNOWN);
    }
}

pub(super) fn kerberos(reader: &mut Reader, text: &str) {
    let mut section = "";
    rows(reader, text, |reader, line, row| {
        if row.starts_with('[') {
            section = row;
            return;
        }
        if matches!(
            row.split_ascii_whitespace().next(),
            Some("include" | "includedir")
        ) {
            return reader.missed("", line, "refers to other Kerberos settings");
        }
        let (key, value) = row.split_once('=').unwrap_or((row, ""));
        let key = key.trim();
        match key {
            "allow_weak_crypto" if section == "[libdefaults]" => {
                if value.trim().len() > 256 {
                    return reader.missed(key, line, TOO_MUCH);
                }
                match value.trim().to_ascii_lowercase().as_str() {
                    "false" | "no" | "off" | "0" => {}
                    "true" | "yes" | "on" | "1" => reader.missed(
                        key,
                        line,
                        "permits weak encryption types without selecting one",
                    ),
                    _ => reader.missed(key, line, UNKNOWN),
                }
                return;
            }
            "default_tgs_enctypes" | "default_tkt_enctypes" | "permitted_enctypes"
                if section == "[libdefaults]" => {}
            "supported_enctypes" if section == "[realms]" => {}
            _ => return,
        }
        let mut any = false;
        for (i, item) in value
            .split(|c: char| c.is_ascii_whitespace() || c == ',')
            .filter(|s| !s.is_empty())
            .enumerate()
        {
            if i >= 64 || reader.file.budget.spend(256).is_none() {
                return reader.missed(key, line, TOO_MUCH);
            }
            any = true;
            let name = if key == "supported_enctypes" {
                item.split(':').next().unwrap_or_default()
            } else {
                item
            };
            if name.len() > 256 {
                reader.missed(key, line, TOO_MUCH);
                continue;
            }
            let (cipher, bits, mac) = match name.to_ascii_lowercase().as_str() {
                "aes256-cts" | "aes256-cts-hmac-sha1-96" => ("AES", Some("256"), "HMAC-SHA-1"),
                "aes128-cts" | "aes128-cts-hmac-sha1-96" => ("AES", Some("128"), "HMAC-SHA-1"),
                "aes256-sha2" | "aes256-cts-hmac-sha384-192" => {
                    ("AES", Some("256"), "HMAC-SHA-384")
                }
                "aes128-sha2" | "aes128-cts-hmac-sha256-128" => {
                    ("AES", Some("128"), "HMAC-SHA-256")
                }
                "arcfour-hmac" | "rc4-hmac" | "arcfour-hmac-md5" => ("RC4", None, "HMAC-MD5"),
                "des3-cbc-sha1" | "des3-hmac-sha1" | "des3-cbc-sha1-kd" => {
                    ("3DES", None, "HMAC-SHA-1")
                }
                _ => {
                    reader.missed(key, line, UNKNOWN);
                    continue;
                }
            };
            if let (Some(a), Some(b)) = (named(cipher), named(mac)) {
                reader.set(&[a.with(bits), b], key, line);
            }
        }
        if !any {
            reader.missed(key, line, UNKNOWN);
        }
    });
}
