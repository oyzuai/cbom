//! `server.xml` of WebSphere Liberty and Open Liberty. What is taken when nothing
//! is said is what the descriptions of its own settings have.

use super::{
    java::filled,
    meaning::{alone, is_open, switch, Reader, Setting, CHOSEN, KEYED, UNKNOWN},
    tomcat::{algorithm, versions},
    tree::cut,
    xml::{Attribute, Event, Xml},
};
use crate::crypto::{checks::Checks, Evidence};

pub(super) const ROOTS: &[&str] = &["client", "server"];

/// Elements that sign or check tokens, the setting that says how, and what it is
/// without one.
const TOKENS: &[(&str, &str, &str)] = &[
    ("jwtBuilder", "signatureAlgorithm", "RS256"),
    ("jwtConsumer", "signatureAlgorithm", "RS256"),
    ("oidcLogin", "signatureAlgorithm", "RS256"),
    ("openId", "hashAlgorithm", "SHA256"),
    ("openidConnectClient", "signatureAlgorithm", "HS256"),
    ("openidConnectProvider", "signatureAlgorithm", "HS256"),
    ("samlWebSso20", "signatureMethodAlgorithm", "SHA256"),
];

/// Settings that say what something is called, or where it is.
const NAMES: &[&str] = &[
    "alias",
    "audiences",
    "description",
    "displayId",
    "id",
    "issuer",
    "keyAliasName",
    "keysFileName",
    "location",
    "name",
    "password",
    "type",
];

struct Level<'a> {
    name: &'a str,
    /// What it takes, unless a setting in it says something else.
    default: Option<(&'static str, &'static str, u32)>,
}

pub(super) fn read(reader: &mut Reader, text: &str) {
    let mut levels: Vec<Level> = Vec::new();
    let mut xml = Xml::new(text);
    // Where a port for https is, and whether anything opens it.
    let (mut port, mut is_on) = (None, false);
    while let Some(event) = xml.next() {
        match event {
            Err(()) => {
                reader.missed("", xml.line(), super::meaning::BROKEN);
                break;
            }
            Ok(Event::Open {
                name,
                attributes,
                line,
            }) => {
                if name == "httpEndpoint" {
                    let opens = |one: &&Attribute| one.name == "httpsPort" && one.value != "-1";
                    port = port.or(attributes.iter().find(opens).map(|one| one.line));
                }
                is_on |= name == "ssl";
                let default = open(reader, name, &attributes, line);
                levels.push(Level { name, default });
            }
            Ok(Event::Text(text, line)) => {
                let text = text.trim();
                let Some((level, above)) = levels.split_last_mut() else {
                    continue;
                };
                if level.name == "feature" {
                    is_on |= feature(reader, text, line);
                } else if let Some(above) = above.last_mut() {
                    // `<ssl><sslProtocol>` is the same as `<ssl sslProtocol="">`.
                    if above.default.is_some_and(|(name, ..)| name == level.name) {
                        above.default = None;
                    }
                    setting(reader, above.name, level.name, text, line);
                }
            }
            Ok(Event::Close) => {
                if let Some(Level {
                    name,
                    default: Some((of, value, line)),
                }) = levels.pop()
                {
                    signs(reader, name, of, value, line);
                }
            }
        }
    }
    // The feature for TLS can be in another file.
    if let Some(line) = port.filter(|_| !is_on) {
        reader.missed("httpEndpoint.httpsPort", line, KEYED);
    }
}

/// What a feature turns on. `true` when it is TLS.
fn feature(reader: &mut Reader, text: &str, line: u32) -> bool {
    let name = text.rsplit(':').next().unwrap_or(text);
    let name = name.split_once('-').map_or(name, |(name, _)| name);
    match &*name.to_ascii_lowercase() {
        "ssl" | "transportsecurity" => {
            reader.tls("feature", line);
            true
        }
        _ => {
            if is_open(&filled(text)) {
                reader.missed("feature", line, CHOSEN);
            }
            false
        }
    }
}

/// Reads what an element has, and gives what it takes without a setting.
fn open(
    reader: &mut Reader,
    name: &str,
    attributes: &[Attribute],
    line: u32,
) -> Option<(&'static str, &'static str, u32)> {
    let has = |name: &str| attributes.iter().any(|one| one.name == name);
    match name {
        "ssl" => {
            reader.tls(name, line);
        }
        "include" => {
            for one in attributes.iter().filter(|one| one.name == "location") {
                reader.includes(&filled(&one.value), one.line);
            }
            return None;
        }
        // Its tokens are encrypted and signed, and no setting says how.
        "ltpa" => reader.missed(name, line, KEYED),
        // What MicroProfile Config says counts then.
        "mpJwt" if !has("signatureAlgorithm") => reader.missed(name, line, KEYED),
        // `<variable name="a" value="b"/>`
        "variable" | "property" | "sysProps" => {
            let of = attributes.iter().find(|one| one.name == "name");
            let value = attributes.iter().find(|one| one.name == "value");
            if let (Some(of), Some(value)) = (of, value) {
                other(reader, &of.value, &of.value, &value.value, value.line);
            }
            return None;
        }
        _ => {}
    }
    for one in attributes {
        setting(reader, name, one.name, &one.value, one.line);
    }
    let (_, of, value) = TOKENS.iter().find(|(own, ..)| *own == name)?;
    (!has(of)).then_some((*of, *value, line))
}

fn setting(reader: &mut Reader, element: &str, name: &str, value: &str, line: u32) {
    let (element, name) = (&*cut(element), &*cut(name));
    let shown = format!("{element}.{name}");
    let signs_here = TOKENS
        .iter()
        .any(|(own, of, _)| *own == element && *of == name);
    if signs_here {
        return signs(reader, element, name, value, line);
    }
    match (element, name) {
        // `{xor}` only hides it from people.
        _ if value.starts_with("{aes}") => algorithm(reader, &shown, "AES", line),
        _ if value.starts_with("{hash}") => algorithm(reader, &shown, "PBKDF2", line),
        ("ssl", "sslProtocol") => versions(reader, &shown, value, line),
        ("ssl", "enabledCiphers") => reader.setting(&Setting {
            name: "ciphers",
            shown: &shown,
            value: &filled(value),
            line,
            tls: true,
            named: false,
            kind: "",
            beside: &alone,
        }),
        ("ssl", "verifyHostname") | ("sslDefault", "httpHostNameVerification") => {
            if switch(value) == Some(false) {
                reader.checked(Checks::HostnameOff, &shown, line, Evidence::Config);
            }
        }
        (_, "allowedSignatureAlgorithms") => {
            for one in value.split(',').filter(|one| !one.trim().is_empty()) {
                algorithm(reader, &shown, one, line);
            }
        }
        // Without a signature, or without encryption.
        (_, "signatureAlgorithm") if value.eq_ignore_ascii_case("none") => {}
        (_, "signatureAlgorithm" | "keyManagementKeyAlgorithm" | "contentEncryptionAlgorithm") => {
            algorithm(reader, &shown, value, line);
        }
        (_, "jwkSigningKeySize") => algorithm(reader, &shown, &format!("RSA-{value}"), line),
        ("auditFileHandler", "encrypt" | "sign") => {
            if switch(value) != Some(false) {
                reader.missed(&shown, line, KEYED);
            }
        }
        // They name another element. What that has is read there.
        _ if NAMES.contains(&name) || name.ends_with("Ref") => {}
        _ => other(reader, name, &shown, value, line),
    }
}

fn other(reader: &mut Reader, name: &str, shown: &str, value: &str, line: u32) {
    reader.setting(&Setting {
        name,
        shown,
        value: &filled(value),
        line,
        tls: false,
        named: false,
        kind: "",
        beside: &alone,
    });
}

/// How a token is signed.
fn signs(reader: &mut Reader, element: &str, name: &str, value: &str, line: u32) {
    let shown = format!("{element}.{name}");
    let value = match element {
        // `SHA256` is short for that with RSA.
        "samlWebSso20" if value.starts_with("SHA") => format!("{value}withRSA"),
        _ => value.to_owned(),
    };
    if value.eq_ignore_ascii_case("none") {
        return;
    }
    if value == "SHA128withRSA" {
        return reader.missed(&shown, line, UNKNOWN);
    }
    algorithm(reader, &shown, &value, line);
}
