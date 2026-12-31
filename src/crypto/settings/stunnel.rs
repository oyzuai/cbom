//! stunnel service options inherit from the rows before the first section.

use super::{
    lines::{tls_setting, variables, COMMANDS},
    meaning::{
        is_open, low, names_any, CipherList, Reader, CHOSEN, MAX_VALUE, OTHER_SETTINGS, TOO_MUCH,
        UNKNOWN,
    },
    names,
};
use crate::crypto::{checks::Checks, Evidence, TlsVersions};
use std::collections::{BTreeMap, BTreeSet};

type Choice<'t> = (&'t str, &'t str, u32);

#[derive(Clone)]
struct Service<'t> {
    client: Option<bool>,
    chain: Option<bool>,
    peer: Option<bool>,
    psk: Option<bool>,
    client_line: u32,
    min: Option<Choice<'t>>,
    max: Option<Choice<'t>>,
    choices: BTreeMap<&'static str, Choice<'t>>,
    openssl: BTreeMap<&'static str, Choice<'t>>,
    unknown_options: bool,
}

impl Default for Service<'_> {
    fn default() -> Self {
        Self {
            client: Some(false),
            chain: Some(false),
            peer: Some(false),
            psk: Some(false),
            client_line: 1,
            min: None,
            max: None,
            choices: BTreeMap::new(),
            openssl: BTreeMap::new(),
            unknown_options: false,
        }
    }
}

impl Service<'_> {
    fn write(
        &self,
        reader: &mut Reader,
        header: Option<u32>,
        seen: &mut BTreeSet<u32>,
        included: bool,
    ) {
        let line = header.unwrap_or(self.client_line);
        let work: usize = self
            .choices
            .values()
            .chain(self.openssl.values())
            .map(|(_, value, _)| value.len())
            .sum();
        if reader.file.budget.spend(work).is_none() {
            return reader.missed("", line, TOO_MUCH);
        }
        if !included
            && self.client == Some(true)
            && self.chain == Some(false)
            && self.peer == Some(false)
        {
            match self.psk {
                Some(false) => {
                    reader.checked(Checks::Off, "stunnel client", line, Evidence::Config)
                }
                Some(true) => match self.authentication() {
                    Some(true) => {}
                    Some(false) => {
                        reader.checked(Checks::Off, "stunnel client", line, Evidence::Config)
                    }
                    None => reader.missed(
                        "stunnel client",
                        line,
                        "leaves the client authentication method open",
                    ),
                },
                None => {}
            }
        }
        for (&setting, &(name, value, line)) in &self.choices {
            if seen.contains(&line) {
                continue;
            }
            match setting {
                "securitylevel" => match value.parse::<u8>() {
                    Ok(0) => {
                        reader.tls("securityLevel = 0", line);
                    }
                    Ok(1..=5) => {}
                    _ => reader.missed(name, line, option_reason(value)),
                },
                "curves" if value.is_empty() => reader.missed(
                    name,
                    line,
                    "sets an empty stunnel curve list whose behavior depends on OpenSSL",
                ),
                "curves" if included => {
                    super::tls_groups::openssl_inventory(reader, &variables(value), name, line);
                }
                "curves" => {
                    super::tls_groups::offers(reader, &variables(value), name, line, true);
                }
                "ciphers"
                    if self.openssl.contains_key("cipherstring")
                        || self.openssl.contains_key("ciphers") =>
                {
                    continue
                }
                "ciphersuites" if self.openssl.contains_key("ciphersuites") => continue,
                _ => tls_setting(reader, setting, name, value, line),
            }
            seen.insert(line);
        }
        for (&command, &(_, value, line)) in &self.openssl {
            if !matches!(command, "minprotocol" | "maxprotocol") && seen.insert(line) {
                if super::tls_groups::is_openssl_command(command) {
                    super::tls_groups::openssl_inventory(reader, &variables(value), "config", line);
                } else {
                    tls_setting(reader, command, "config", value, line);
                }
            }
        }
        self.versions(reader);
    }

    fn versions(&self, reader: &mut Reader) {
        let min = self.openssl.get("minprotocol").copied().or(self.min);
        let max = self.openssl.get("maxprotocol").copied().or(self.max);
        if let (Some((_, low, _)), Some((name, high, line))) = (min, max) {
            if let (Some(low), Some(high)) = (version(low), version(high)) {
                if low == high && !self.unknown_options && !self.openssl.contains_key("protocol") {
                    reader.tls(name, line).versions.insert(high);
                    return;
                }
            }
        }
        for (minimum, choice) in [(true, min), (false, max)] {
            let Some((name, value, line)) = choice else {
                continue;
            };
            if let Some(version) = version(value) {
                reader
                    .tls_versions(name, line, TlsVersions::bound(version, minimum))
                    .versions
                    .insert(version);
            } else if value.eq_ignore_ascii_case("all") {
                reader.tls(name, line);
            } else {
                reader.missed(name, line, option_reason(value));
                continue;
            }
            if minimum || min != max {
                reader.missed(
                    name,
                    line,
                    "uses stunnel protocol versions that depend on the runtime",
                );
            }
        }
    }

    fn authentication(&self) -> Option<bool> {
        let cap = version(self.max?.1)?;
        if !matches!(cap, "SSL 3.0" | "1.0" | "1.1" | "1.2")
            || !self.openssl.is_empty()
            || self.unknown_options
        {
            return None;
        }
        let mut modes = self.choices.get("ciphers")?.1.split(':').map(|word| {
            let (name, _) = names::suite(word)?;
            let (auth, _) = name.strip_prefix("TLS_")?.split_once("_WITH_")?;
            match auth {
                "PSK" | "DHE_PSK" | "ECDHE_PSK" => Some(true),
                "RSA" | "DHE_RSA" | "ECDHE_RSA" | "DHE_DSS" | "ECDHE_ECDSA" | "RSA_PSK" => {
                    Some(false)
                }
                _ => None,
            }
        });
        let first = modes.next()??;
        modes.all(|mode| mode == Some(first)).then_some(first)
    }
}

fn version(value: &str) -> Option<&'static str> {
    ["SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"]
        .into_iter()
        .find(|name| value.eq_ignore_ascii_case(name))
        .and_then(|name| names::version(name, false))
}

pub(super) fn read(reader: &mut Reader, text: &str) {
    const MAX_ROWS: usize = 1 << 16;
    if reader.file.budget.spend(2 * text.len()).is_none()
        || text.lines().take(MAX_ROWS + 1).count() > MAX_ROWS
    {
        return reader.missed("", 1, TOO_MUCH);
    }
    let mut service = Service::default();
    let mut defaults = None;
    let mut header = None;
    let mut own_config = true;
    let mut seen = BTreeSet::new();
    let mut ciphers = Vec::new();
    let included = text.lines().any(|row| {
        row.split_once('=')
            .is_some_and(|(name, _)| name.trim().eq_ignore_ascii_case("include"))
    });
    for (line, row) in (1..).zip(text.lines()) {
        let row = row.trim();
        if row.is_empty() || row.starts_with([';', '#']) {
            continue;
        }
        if row.starts_with('[') && row.ends_with(']') {
            if header.is_some() || included {
                service.write(reader, header, &mut seen, included);
            }
            service = if included {
                Service::default()
            } else {
                defaults.get_or_insert(service).clone()
            };
            header = Some(line);
            own_config = false;
            continue;
        }
        let Some((name, value)) = row.split_once('=') else {
            if names_any(row) {
                reader.missed("", line, OTHER_SETTINGS);
            }
            continue;
        };
        let (name, value) = (name.trim(), value.trim());
        let known = low(name);
        let switch = |reader: &mut Reader| match value.to_ascii_lowercase().as_str() {
            "yes" => Some(true),
            "no" => Some(false),
            _ => {
                reader.missed(name, line, option_reason(value));
                None
            }
        };
        match known.as_str() {
            "client" => {
                service.client = switch(reader);
                service.client_line = line;
            }
            "verifychain" => {
                service.chain = switch(reader);
                if service.chain == Some(true) {
                    reader.missed_at("verifyChain", line, UNKNOWN);
                }
            }
            "verifypeer" => {
                service.peer = switch(reader);
                if service.peer == Some(true) {
                    reader.missed_at("verifyPeer", line, UNKNOWN);
                }
            }
            "verify" => match value.parse::<u8>() {
                Ok(level @ 0..=4) => {
                    service.chain = Some((1..=3).contains(&level));
                    service.peer = Some(level >= 3);
                    if level != 0 {
                        reader.missed_at("verify", line, UNKNOWN);
                    }
                }
                _ => {
                    (service.chain, service.peer) = (None, None);
                    reader.missed(name, line, option_reason(value));
                }
            },
            "psksecrets" => {
                service.psk = (!is_open(value)).then_some(!value.is_empty());
                secret(
                    reader,
                    "PSKsecrets (pre-shared key authentication)",
                    value,
                    line,
                );
                if service.psk == Some(true) {
                    reader.missed_at("PSKsecrets", line, "names a key file that was not read");
                }
            }
            "ticketkeysecret" | "ticketmacsecret" => {
                let symbol = if known == "ticketkeysecret" {
                    "ticketKeySecret (session ticket encryption)"
                } else {
                    "ticketMacSecret (session ticket authentication)"
                };
                secret(reader, symbol, value, line);
            }
            "fips" => {
                if let Some(enabled) = switch(reader) {
                    reader.tls(if enabled { "fips = yes" } else { "fips = no" }, line);
                }
            }
            "provider" => match value {
                "legacy" => {
                    reader.tls("provider = legacy", line);
                }
                "default" | "base" | "fips" | "null" => {}
                _ => reader.missed(name, line, option_reason(value)),
            },
            "curve" | "curves" => {
                let inherited = defaults
                    .as_ref()
                    .and_then(|section| section.choices.get("curves"));
                let previous = service.choices.insert("curves", (name, value, line));
                if let Some((name, value, line)) =
                    previous.filter(|row| !row.1.is_empty() && inherited != Some(row))
                {
                    super::tls_groups::group_inventory(reader, &variables(value), name, line);
                }
            }
            "ciphers" | "ciphersuites" | "securitylevel" => {
                let key = match known.as_str() {
                    "ciphers" => "ciphers",
                    "ciphersuites" => "ciphersuites",
                    _ => "securitylevel",
                };
                let choice = (name, value, line);
                service.choices.insert(key, choice);
                if key != "securitylevel" && !value.is_empty() {
                    ciphers.push(choice);
                }
            }
            "sslversion" => {
                (service.min, service.max) = (Some((name, value, line)), Some((name, value, line)))
            }
            "sslversionmin" => service.min = Some((name, value, line)),
            "sslversionmax" => service.max = Some((name, value, line)),
            "config" => {
                if !own_config {
                    service.openssl.clear();
                    own_config = true;
                }
                let normalized = low(value.split(':').next().unwrap_or_default().trim());
                let command = value.split_once(':').and_then(|(_, value)| {
                    COMMANDS
                        .iter()
                        .copied()
                        .find(|known| *known == normalized)
                        .map(|command| (command, value.trim()))
                });
                if let Some((command, value)) = command {
                    service.openssl.insert(command, (name, value, line));
                } else {
                    service.unknown_options = true;
                    reader.missed(name, line, UNKNOWN);
                }
            }
            "cafile" => reader.missed_at("CAfile", line, UNKNOWN),
            "capath" => reader.missed_at("CApath", line, UNKNOWN),
            "cert" => reader.missed_at("cert", line, UNKNOWN),
            "key" => reader.missed_at("key", line, UNKNOWN),
            "requirecert" => reader.missed_at("requireCert", line, UNKNOWN),
            "pskidentity" => reader.missed_at("PSKidentity", line, UNKNOWN),
            "crlfile" => reader.missed_at("CRLfile", line, UNKNOWN),
            "crlpath" => reader.missed_at("CRLpath", line, UNKNOWN),
            "checkhost" => reader.missed_at("checkHost", line, UNKNOWN),
            "checkip" => reader.missed_at("checkIP", line, UNKNOWN),
            "checkemail" => reader.missed_at("checkEmail", line, UNKNOWN),
            "include" => {
                reader.missed_at(
                    "include",
                    line,
                    "takes stunnel service settings from an include that is not followed",
                );
            }
            "options" if !value.is_empty() => {
                service.unknown_options = true;
                reader.missed(name, line, UNKNOWN);
            }
            _ if reader.go_curves(name, value, name, line) => {}
            _ if names_any(name) => reader.missed(name, line, UNKNOWN),
            _ => {}
        }
    }
    service.write(reader, header, &mut seen, included);
    for (name, value, line) in ciphers.into_iter().filter(|row| !seen.contains(&row.2)) {
        if value.len() > MAX_VALUE
            || reader
                .file
                .budget
                .spend(value.len().saturating_mul(16))
                .is_none()
        {
            reader.missed(name, line, TOO_MUCH);
            break;
        }
        let list = CipherList::of(&variables(value));
        if list.is_known {
            reader.cipher_inventory(&list, name, line, Evidence::Config);
        } else {
            for reason in list.missed {
                reader.missed(name, line, reason);
            }
        }
    }
    if let Some(&(name, value, line)) = defaults
        .as_ref()
        .and_then(|section| section.choices.get("curves"))
        .filter(|row| !seen.contains(&row.2) && !row.1.is_empty())
    {
        super::tls_groups::openssl_inventory(reader, &variables(value), name, line);
    }
}

fn option_reason(value: &str) -> &'static str {
    if is_open(value) {
        CHOSEN
    } else {
        UNKNOWN
    }
}

fn secret(reader: &mut Reader, symbol: &str, value: &str, line: u32) {
    if value.is_empty() || is_open(value) {
        reader.missed(symbol, line, option_reason(value));
    } else {
        reader.tls(symbol, line);
    }
}
