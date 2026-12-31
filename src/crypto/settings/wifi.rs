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

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(in crate::crypto) enum Profile {
    Supplicant,
    Hostapd,
    NetworkManager,
    Iwd,
}

impl Profile {
    pub(super) fn from_name(name: &str) -> Option<Self> {
        match name {
            "wpa_supplicant.conf" => Some(Self::Supplicant),
            "hostapd.conf" => Some(Self::Hostapd),
            _ if name.ends_with(".nmconnection") => Some(Self::NetworkManager),
            _ if name.ends_with(".psk") || name.ends_with(".8021x") => Some(Self::Iwd),
            _ => None,
        }
    }

    fn accepts(self, section: &str, key: &str) -> bool {
        match self {
            Self::Supplicant => matches!(
                key,
                "pairwise"
                    | "group"
                    | "key_mgmt"
                    | "proto"
                    | "ieee80211w"
                    | "eap"
                    | "wep_key0"
                    | "wep_key1"
                    | "wep_key2"
                    | "wep_key3"
            ),
            Self::Hostapd => matches!(
                key,
                "wpa_pairwise"
                    | "rsn_pairwise"
                    | "group_cipher"
                    | "wpa_key_mgmt"
                    | "wpa"
                    | "ieee80211w"
                    | "ieee8021x"
                    | "wep_key0"
                    | "wep_key1"
                    | "wep_key2"
                    | "wep_key3"
            ),
            Self::NetworkManager => match section {
                "[wifi-security]" | "[802-11-wireless-security]" => matches!(
                    key,
                    "pairwise"
                        | "group"
                        | "key-mgmt"
                        | "proto"
                        | "pmf"
                        | "wep-key0"
                        | "wep-key1"
                        | "wep-key2"
                        | "wep-key3"
                ),
                "[802-1x]" => key == "eap",
                _ => false,
            },
            Self::Iwd => {
                section == "[Security]" && matches!(key, "EAP-Method" | "EncryptedSecurity")
            }
        }
    }
}

pub(super) fn read(reader: &mut Reader, text: &str, profile: Profile) {
    if reader.file.budget.spend(text.len()).is_none() {
        return reader.missed("", 1, TOO_MUCH);
    }
    let mut section = "";
    for (index, row) in text.trim_start_matches('\u{feff}').lines().enumerate() {
        let line = index as u32 + 1;
        if index >= MAX_ROWS || reader.file.budget.spend(64).is_none() {
            return reader.missed("", line, TOO_MUCH);
        }
        let row = row.split('#').next().unwrap_or_default().trim();
        if row.starts_with('[') {
            section = row;
            continue;
        }
        if row.is_empty() || row == "}" || row.starts_with(';') {
            continue;
        }
        let Some((key, value)) = row.split_once('=') else {
            reader.missed("", line, BROKEN);
            continue;
        };
        let key = key.trim();
        if !profile.accepts(section, key) {
            continue;
        }
        let value = value.trim();
        match key {
            // The field alone specifies WEP. Neither it nor any key bytes
            // should appear in the report.
            "wep_key0" | "wep_key1" | "wep_key2" | "wep_key3" | "wep-key0" | "wep-key1"
            | "wep-key2" | "wep-key3" => {
                if !value.is_empty() {
                    choice(reader, "WEP", "WEP", line);
                } else {
                    reader.missed("WEP", line, UNKNOWN);
                }
            }
            "EncryptedSecurity" => {
                reader.missed("Security", line, "contains encrypted Wi-Fi settings")
            }
            _ => {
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
        ("key_mgmt" | "wpa_key_mgmt", "SAE-EXT-KEY" | "FT-SAE-EXT-KEY") => ("SAE", None),
        ("key_mgmt" | "wpa_key_mgmt", "WPA-EAP-SUITE-B" | "FT-EAP-SHA384")
        | ("ieee8021x", "1")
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
    type Selection = Option<(String, u32)>;
    let mut waiting: Option<(&str, u32, Selection)> = None;
    for index in 0.. {
        let Some(event) = xml.next() else {
            break;
        };
        if index >= MAX_ROWS || stack.len() > 64 || reader.file.budget.spend(64).is_none() {
            return reader.missed("", xml.line(), TOO_MUCH);
        }
        match event {
            Ok(Event::Open { name, line, .. }) => {
                if let Some((key, start, _)) = waiting.take() {
                    reader.missed(key, start, BROKEN);
                }
                let field = local(name);
                if matches!(stack.as_slice(), [.., "security", "authEncryption"])
                    && matches!(field, "authentication" | "encryption" | "useOneX")
                {
                    waiting = Some((field, line, None));
                }
                stack.push(field);
            }
            Ok(Event::Close) => {
                if let Some((key, start, value)) = waiting.take() {
                    match value {
                        Some((word, line)) => choice(reader, key, word.trim(), line),
                        None => reader.missed(key, start, UNKNOWN),
                    }
                }
                stack.pop();
            }
            Ok(Event::Text(value, line)) => {
                // Don't interpret a prefix when comments or CDATA split a selection.
                if let Some((key, start, previous)) = waiting.take() {
                    if previous.is_some() {
                        reader.missed(key, start, UNKNOWN);
                    } else {
                        let leading = &value[..value.len() - value.trim_start().len()];
                        let line = line + leading.bytes().filter(|&b| b == b'\n').count() as u32;
                        waiting = Some((key, start, Some((value, line))));
                    }
                }
            }
            Err(()) => return reader.missed("", xml.line(), BROKEN),
        }
    }
}
