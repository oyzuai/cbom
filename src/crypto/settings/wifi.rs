//! Explicit choices in wpa_supplicant and hostapd 2.11, NetworkManager
//! 1.52 802-11-wireless-security, iwd.network(5) (2019-09-22), and Windows
//! WLAN profile v1 (authEncryption).
//! IEEE 802.11-2020 section 12 defines the cipher suites. No defaults are assumed.

use super::{
    super::algorithms::named,
    meaning::{Reader, BROKEN, TOO_MUCH, UNKNOWN},
    xml::{Event, Xml},
};

const MAX_ROWS: usize = 1 << 16;
const MAX_CHOICES: usize = 64;

pub(super) fn read(reader: &mut Reader, text: &str) {
    if reader.file.budget.spend(text.len()).is_none() {
        return reader.missed("", 1, TOO_MUCH);
    }
    let mut active = true;
    for (index, row) in text.trim_start_matches('\u{feff}').lines().enumerate() {
        let line = index as u32 + 1;
        if index >= MAX_ROWS || reader.file.budget.spend(64).is_none() {
            return reader.missed("", line, TOO_MUCH);
        }
        let row = row.split('#').next().unwrap_or_default().trim();
        if row.starts_with('[') {
            active = matches!(
                row,
                "[wifi-security]" | "[802-11-wireless-security]" | "[802-1x]" | "[Security]"
            );
            continue;
        }
        if !active || row.is_empty() || row == "}" || row.starts_with(';') {
            continue;
        }
        let Some((key, value)) = row.split_once('=') else {
            reader.missed("", line, BROKEN);
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        match key {
            // The field alone specifies WEP. Neither it nor any key bytes
            // should appear in the report.
            "wep_key0" | "wep_key1" | "wep_key2" | "wep_key3" | "wep-key0" | "wep-key1"
            | "wep-key2" | "wep-key3" => {
                if !value.is_empty() {
                    choice(reader, "WEP", "WEP", line);
                }
            }
            "pairwise" | "group" | "wpa_pairwise" | "rsn_pairwise" | "group_cipher"
            | "key_mgmt" | "wpa_key_mgmt" | "key-mgmt" | "eap" | "EAP-Method" | "proto" | "wpa"
            | "ieee80211w" | "pmf" | "ieee8021x" => {
                let mut any = false;
                for (i, word) in value
                    .split(|c: char| c.is_ascii_whitespace() || c == ';')
                    .filter(|word| !word.is_empty())
                    .enumerate()
                {
                    if i >= MAX_CHOICES {
                        return reader.missed(key, line, TOO_MUCH);
                    }
                    choice(reader, key, word, line);
                    any = true;
                }
                if !any {
                    reader.missed(key, line, UNKNOWN);
                }
            }
            "EncryptedSecurity" => {
                reader.missed("Security", line, "contains encrypted Wi-Fi settings")
            }
            _ => {}
        }
    }
}

fn choice(reader: &mut Reader, key: &str, word: &str, line: u32) {
    if word.len() > 64
        || reader
            .file
            .budget
            .spend(256 + reader.file.path.len())
            .is_none()
    {
        return reader.missed(key, line, TOO_MUCH);
    }
    let word = word.to_ascii_uppercase();
    let cipher = match (key, word.as_str()) {
        ("proto", "WPA" | "WPA2" | "RSN")
        | ("wpa" | "pmf", "0" | "1" | "2" | "3")
        | ("ieee80211w", "0" | "1" | "2")
        | ("ieee8021x", "0")
        | ("useOneX", "FALSE") => return,
        ("ieee8021x", "1")
        | ("useOneX", "TRUE")
        | ("EAP-Method" | "eap", "TLS" | "TTLS" | "PEAP" | "TEAP") => {
            reader.tls(key, line);
            return;
        }
        ("authentication", "WPA" | "WPA2" | "WPA3" | "WPA3ENT" | "WPA3ENT192") => {
            reader.tls(key, line);
            return;
        }
        ("key_mgmt" | "key-mgmt" | "wpa_key_mgmt" | "authentication", value) => match value {
            "SAE" | "FT-SAE" | "WPA3SAE" => ("SAE", None),
            "OWE" => ("OWE", None),
            "WPA-EAP" | "FT-EAP" | "WPA-EAP-SHA256" | "WPA-EAP-SUITE-B-192" | "IEEE8021X" => {
                reader.tls(key, line);
                return;
            }
            "OPEN" | "NONE" | "WPA-PSK" | "FT-PSK" | "WPA-PSK-SHA256" | "WPAPSK" | "WPA2PSK" => {
                return
            }
            _ => return reader.missed(key, line, UNKNOWN),
        },
        (
            "pairwise" | "group" | "wpa_pairwise" | "rsn_pairwise" | "group_cipher" | "encryption"
            | "WEP",
            value,
        ) => match value {
            "NONE" => return,
            "WEP" | "WEP40" | "WEP104" | "TKIP" => ("RC4", None),
            "CCMP" | "CCMP-128" => ("AES-CCM", Some("128")),
            "AES" if key == "encryption" => ("AES-CCM", Some("128")),
            "CCMP-256" => ("AES-CCM", Some("256")),
            "GCMP" | "GCMP-128" => ("AES-GCM", Some("128")),
            "GCMP-256" | "GCMP256" => ("AES-GCM", Some("256")),
            _ => return reader.missed(key, line, UNKNOWN),
        },
        _ => return reader.missed(key, line, UNKNOWN),
    };
    if let Some(algorithm) = named(cipher.0) {
        reader.set(&[algorithm.with(cipher.1)], key, line);
    }
}

pub(super) fn profile(bytes: &[u8]) -> bool {
    let head = &bytes[..bytes.len().min(64 << 10)];
    let text = match super::wide(head) {
        Some(text) => std::borrow::Cow::Owned(text),
        None => String::from_utf8_lossy(head),
    };
    matches!(Xml::new(&text).next(), Some(Ok(Event::Open { name, .. })) if local(name) == "WLANProfile")
}

fn local(name: &str) -> &str {
    name.rsplit(':').next().unwrap_or(name)
}

pub(super) fn windows(reader: &mut Reader, text: &str) {
    // XML attributes are collected by the tokenizer before the first event.
    if text.len() > 1 << 20 || reader.file.budget.spend(text.len()).is_none() {
        return reader.missed("", 1, TOO_MUCH);
    }
    let mut xml = Xml::new(text);
    let mut stack = Vec::new();
    let mut waiting = None;
    for index in 0.. {
        let Some(event) = xml.next() else {
            break;
        };
        if index >= MAX_ROWS || stack.len() > 64 || reader.file.budget.spend(64).is_none() {
            return reader.missed("", xml.line(), TOO_MUCH);
        }
        match event {
            Ok(Event::Open { name, line, .. }) => {
                let field = local(name);
                if matches!(stack.as_slice(), [.., "security", "authEncryption"])
                    && matches!(field, "authentication" | "encryption" | "useOneX")
                {
                    waiting = Some((field, line));
                }
                stack.push(field);
            }
            Ok(Event::Close) => {
                if let Some((key, line)) = waiting.take() {
                    reader.missed(key, line, UNKNOWN);
                }
                stack.pop();
            }
            Ok(Event::Text(value, line)) => {
                if let Some((field, _)) = waiting.take() {
                    if stack.last() == Some(&field) {
                        choice(reader, field, value.trim(), line);
                    } else {
                        reader.missed(field, line, BROKEN);
                    }
                }
            }
            Err(()) => return reader.missed("", xml.line(), BROKEN),
        }
    }
}
