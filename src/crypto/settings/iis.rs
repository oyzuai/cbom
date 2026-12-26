//! What Windows' web server has of its own: `applicationHost.config`, its part of
//! `web.config`, and the commands that change them. The XML is read with that of
//! the classic .NET Framework, since both are in one file.

use super::{
    super::algorithms::named,
    dotnet::variables,
    meaning::{is_open, low, names_any, switch, Reader, CHOSEN, ENCRYPTS, KEYED, OFFERED, UNKNOWN},
    names::Algorithms,
    xml::Attribute,
};

/// What `sslFlags` of `access` are as a number: `Ssl`, `SslRequireCert` and
/// `Ssl128`.
const NEEDS_TLS: u32 = 8 | 64 | 256;

/// What an element is in, where that changes what it means.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Within {
    Ftp,
    /// Certificates that stand for a user.
    Mappings,
    Other,
}

/// Reads an element, and gives whether that was all it says.
pub(super) fn element<'a>(
    reader: &mut Reader,
    name: &str,
    get: &dyn Fn(&str) -> Option<&'a Attribute<'a>>,
    within: Within,
    line: u32,
) -> bool {
    match name {
        // What kind of file it is, which modules there are, and who may change it.
        "mimemap" | "globalmodules" | "section" => true,
        "access" => {
            if let Some(of) = get("sslFlags") {
                flags(reader, "sslFlags", &of.value, of.line);
            }
            get("sslFlags").is_some()
        }
        "ssl" if within == Within::Ftp => {
            ftp(reader, get);
            true
        }
        "hsts" => {
            // Both are off when they aren't written.
            let is_on = |name: &str| get(name).map(|of| (state(&of.value), of.line));
            match (is_on("enabled"), is_on("redirectHttpToHttps")) {
                (Some((State::On, _)), Some((State::On, line))) => {
                    reader.tls("redirectHttpToHttps", line);
                }
                (None | Some((State::Off, _)), _) | (_, None | Some((State::Off, _))) => {}
                (_, Some((_, line))) => reader.missed("redirectHttpToHttps", line, CHOSEN),
            }
            true
        }
        // Which hash a browser gets asked for is not in any setting.
        "digestauthentication" => {
            match get("enabled").map(|of| state(&of.value)) {
                Some(State::On) => reader.missed("digestAuthentication", line, KEYED),
                Some(State::Open) => reader.missed("digestAuthentication", line, CHOSEN),
                Some(State::Off) | None => {}
            }
            true
        }
        "add" if within == Within::Mappings => {
            if let Some(of) = get("certificate") {
                super::hidden(reader, &of.value, of.line);
            }
            false
        }
        _ => false,
    }
}

enum State {
    On,
    Off,
    Open,
}

fn state(value: &str) -> State {
    match switch(value.trim()) {
        Some(true) => State::On,
        None if is_open(&variables(value)) => State::Open,
        _ => State::Off,
    }
}

/// `Ssl, SslRequireCert`, or their number. To ask for a certificate alone needs
/// no TLS.
fn flags(reader: &mut Reader, shown: &str, value: &str, line: u32) {
    let value = variables(value);
    for flag in value.split(',').map(str::trim) {
        let needs = match &*flag.to_ascii_lowercase() {
            "ssl" | "ssl128" | "sslrequirecert" => true,
            "" | "none" | "sslnegotiatecert" | "sslmapcert" => false,
            _ if is_open(flag) => {
                reader.missed(shown, line, CHOSEN);
                continue;
            }
            number => match number.parse::<u32>() {
                Ok(number) => number & NEEDS_TLS != 0,
                Err(_) => {
                    reader.missed(shown, line, UNKNOWN);
                    continue;
                }
            },
        };
        if needs {
            reader.tls(shown, line);
        }
    }
}

/// A server for files uses TLS only if it is given a certificate. Then it is
/// required, unless something else is written.
fn ftp<'a>(reader: &mut Reader, get: &dyn Fn(&str) -> Option<&'a Attribute<'a>>) {
    let Some(of) = get("serverCertHash").filter(|of| !of.value.trim().is_empty()) else {
        return;
    };
    if is_open(&variables(&of.value)) {
        return reader.missed("serverCertHash", of.line, CHOSEN);
    }
    match get("controlChannelPolicy") {
        Some(of) => policy(reader, "controlChannelPolicy", &of.value, of.line),
        None => drop(reader.tls("serverCertHash", of.line)),
    }
}

fn policy(reader: &mut Reader, shown: &str, value: &str, line: u32) {
    match &*value.trim().to_ascii_lowercase() {
        "sslrequire" | "sslrequirecredentialsonly" | "1" | "2" => {
            reader.tls(shown, line);
        }
        "sslallow" | "0" => reader.missed(shown, line, OFFERED),
        _ if is_open(&variables(value)) => reader.missed(shown, line, CHOSEN),
        _ => reader.missed(shown, line, UNKNOWN),
    }
}

/// What is behind `[enc:`: `AesProvider:57686f6120447564652c:enc]`. The providers
/// with these names are there from the start, and any other can do anything.
pub(super) fn encrypted(reader: &mut Reader, shown: &str, rest: &str, line: u32) {
    let provider = rest.split(':').next().unwrap_or_default();
    let name = match &*provider.to_ascii_lowercase() {
        "aesprovider" | "iiswasonlyaesprovider" => "AES",
        "iiswasonlyrsaprovider" | "rsaprotectedconfigurationprovider" => "RSA",
        _ => return reader.missed(shown, line, ENCRYPTS),
    };
    let algorithm: Algorithms = named(name).into_iter().collect();
    reader.set(&algorithm, shown, line);
}

/// One setting by the path to it, as commands have it: `sslFlags`,
/// `ftpServer.security.ssl.controlChannelPolicy`. `false` if it is none of these.
pub(super) fn property(
    reader: &mut Reader,
    path: &str,
    shown: &str,
    value: &str,
    line: u32,
) -> bool {
    let name = path.rsplit('.').next().unwrap_or(path);
    match &*low(name) {
        "sslflags" => flags(reader, shown, value, line),
        "controlchannelpolicy" => policy(reader, shown, value, line),
        // It goes with the other.
        "datachannelpolicy" => {}
        _ => return false,
    }
    true
}

/// `appcmd set site /site.name:a "/+bindings.[protocol='https',…]"`
pub(super) fn appcmd(reader: &mut Reader, words: &[String], line: u32) {
    const SHOWN: &str = "appcmd";
    let verb = words.first().map(|verb| verb.to_ascii_lowercase());
    if !matches!(verb.as_deref(), Some("set" | "add")) {
        return;
    }
    let mut section = String::new();
    for word in &words[1..] {
        let word = word.trim_matches('"');
        let Some(option) = word.strip_prefix(['/', '-']) else {
            continue;
        };
        let option = option.trim_matches('"');
        // `/-bindings.[…]` takes one away.
        if option.starts_with('-') {
            continue;
        }
        let plain = option.to_ascii_lowercase().replace(['"', '\''], "");
        if plain.contains("protocol=https") {
            reader.tls(SHOWN, line);
            continue;
        }
        let Some((path, value)) = option.split_once(':') else {
            continue;
        };
        let value = value.trim_matches('"');
        match &*path.to_ascii_lowercase() {
            "section" => section = value.to_ascii_lowercase(),
            "bindings" => {
                let https = |one: &str| one.trim().to_ascii_lowercase().starts_with("https");
                if value.split(',').any(https) {
                    reader.tls(SHOWN, line);
                }
            }
            "enabled" if section.ends_with("digestauthentication") => match state(value) {
                State::On => reader.missed(SHOWN, line, KEYED),
                State::Open => reader.missed(SHOWN, line, CHOSEN),
                State::Off => {}
            },
            _ if property(reader, path, SHOWN, value, line) => {}
            _ if names_any(path) || section.ends_with("machinekey") || names_any(value) => {
                reader.missed(SHOWN, line, UNKNOWN);
            }
            _ => {}
        }
    }
}

/// `netsh http add sslcert` gives a port its certificate.
pub(super) fn netsh(reader: &mut Reader, words: &[String], line: u32) {
    let low: Vec<_> = words
        .iter()
        .take(3)
        .map(|word| word.to_ascii_lowercase())
        .collect();
    match &low.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["http", "add" | "update", "sslcert"] => drop(reader.tls("netsh", line)),
        ["http", ..] => {}
        // Rules for IPsec: `qmsecmethods=esp:sha1-3des`
        _ if words.iter().any(|word| names_any(word)) => reader.missed("netsh", line, UNKNOWN),
        _ => {}
    }
}
