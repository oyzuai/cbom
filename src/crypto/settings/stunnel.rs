//! stunnel service options inherit from the rows before the first section.

use super::{
    lines::{tls_setting, COMMANDS},
    meaning::{is_open, low, names_any, Reader, CHOSEN, OTHER_SETTINGS, TOO_MUCH, UNKNOWN},
};
use crate::crypto::{checks::Checks, Evidence};

#[derive(Clone, Copy)]
struct Service {
    client: Option<bool>,
    chain: Option<bool>,
    peer: Option<bool>,
    psk: Option<bool>,
    client_line: u32,
}

impl Default for Service {
    fn default() -> Self {
        Self {
            client: Some(false),
            chain: Some(false),
            peer: Some(false),
            psk: Some(false),
            client_line: 1,
        }
    }
}

impl Service {
    fn checks_off(self) -> bool {
        self.client == Some(true)
            && [self.chain, self.peer, self.psk]
                .iter()
                .all(|check| *check == Some(false))
    }
}

pub(super) fn read(reader: &mut Reader, text: &str) {
    const MAX_ROWS: usize = 1 << 16;
    if reader.file.budget.spend(text.len()).is_none()
        || text.lines().take(MAX_ROWS + 1).count() > MAX_ROWS
    {
        return reader.missed("", 1, TOO_MUCH);
    }
    let mut service = Service::default();
    let mut defaults = None;
    let mut header = None;
    let mut included = false;
    let mut off = Vec::new();
    for (line, row) in (1..).zip(text.lines()) {
        let row = row.trim();
        if row.is_empty() || row.starts_with([';', '#']) {
            continue;
        }
        if row.starts_with('[') && row.ends_with(']') {
            if let Some(previous) = header.filter(|_| service.checks_off()) {
                off.push(previous);
            }
            service = *defaults.get_or_insert(service);
            header = Some(line);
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
            "verifychain" => service.chain = switch(reader),
            "verifypeer" => service.peer = switch(reader),
            "verify" => match value.parse::<u8>() {
                Ok(level @ 0..=4) => {
                    service.chain = Some((1..=3).contains(&level));
                    service.peer = Some(level >= 3);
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
            }
            "ticketkeysecret" | "ticketmacsecret" => {
                let symbol = if known == "ticketkeysecret" {
                    "ticketKeySecret (session ticket encryption)"
                } else {
                    "ticketMacSecret (session ticket authentication)"
                };
                secret(reader, symbol, value, line);
            }
            "securitylevel" => match value.parse::<u8>() {
                Ok(0) => {
                    reader.tls("securityLevel = 0", line);
                }
                Ok(1..=5) => {}
                _ => reader.missed(name, line, option_reason(value)),
            },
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
            "curve" | "curves" if value.is_empty() => {
                reader.missed(
                    name,
                    line,
                    "sets an empty stunnel curve list whose behavior depends on OpenSSL",
                );
            }
            "curve" | "curves" => tls_setting(reader, "curves", name, value, line),
            "ciphers" | "ciphersuites" | "sslversion" | "sslversionmin" | "sslversionmax" => {
                tls_setting(reader, name, name, value, line);
            }
            "config" => match value.split_once(':') {
                Some((command, value)) if COMMANDS.contains(&low(command).as_str()) => {
                    tls_setting(reader, command.trim(), name, value.trim(), line);
                }
                _ => reader.missed(name, line, UNKNOWN),
            },
            "include" => {
                included = true;
                reader.missed(
                    "include",
                    line,
                    "takes stunnel service settings from an include that is not followed",
                );
            }
            "options" if !value.is_empty() => reader.missed(name, line, UNKNOWN),
            _ if reader.go_curves(name, value, name, line) => {}
            _ if names_any(name) => reader.missed(name, line, UNKNOWN),
            _ => {}
        }
    }
    if service.checks_off() {
        off.push(header.unwrap_or(service.client_line));
    }
    if !included {
        for line in off {
            reader.checked(Checks::Off, "stunnel client", line, Evidence::Config);
        }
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
