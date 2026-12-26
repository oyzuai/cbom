//! Jetty's XML, which calls the code of the server: `<Set name="a">b</Set>`.

use super::{
    java::{filled, option, property},
    meaning::{alone, is_open, low, names_any, switch, Reader, Setting, BROKEN, CHOSEN, KEYED},
    meaning::{LEFT, UNKNOWN},
    tomcat::versions,
    tree::cut,
    xml::{Attribute, Event, Xml},
};
use crate::crypto::{checks::Checks, Evidence};

pub(super) const ROOTS: &[&str] = &["Configure"];

/// Classes that hold what is set for TLS. The older ones are also what listens.
const CONTEXTS: &[&str] = &[
    "SslContextFactory",
    "SslSelectChannelConnector",
    "SslSocketConnector",
];

/// What an element is about.
struct Level<'a> {
    name: &'a str,
    /// What is set or called here or around it.
    of: String,
    /// It is what sets up TLS itself.
    is_context: bool,
    /// Something is in it.
    is_full: bool,
}

/// What is set up for TLS.
struct Context {
    line: u32,
    /// Something in it is written here, and isn't a property of the server.
    is_set: bool,
}

pub(super) fn read(reader: &mut Reader, text: &str) {
    let mut levels: Vec<Level> = Vec::new();
    let mut contexts: Vec<Context> = Vec::new();
    // `<Call name="setProperty"><Arg>a</Arg><Arg>b</Arg>`
    let mut given = None;
    let mut xml = Xml::new(text);
    while let Some(event) = xml.next() {
        match event {
            Err(()) => {
                reader.missed("", xml.line(), BROKEN);
                break;
            }
            Ok(Event::Open {
                name,
                attributes,
                line,
            }) => {
                if let Some(above) = levels.last_mut() {
                    above.is_full = true;
                }
                let find = |name: &str| {
                    let one = attributes.iter().find(|one| one.name == name)?;
                    Some(one.value.as_str())
                };
                let class = find("class").unwrap_or_default();
                let class = class.rsplit('.').next().unwrap_or(class);
                let class = class.split('$').next().unwrap_or(class);
                let is_context = CONTEXTS.contains(&class) && name != "Get";
                if is_context {
                    contexts.push(Context {
                        line,
                        is_set: false,
                    });
                }
                if name == "New" || name == "Configure" {
                    is_new(reader, name, class, line);
                }
                let of = match (name, find("name")) {
                    ("Set" | "Call" | "Put", Some(of)) => {
                        given = None;
                        // `setIncludeProtocols`, and `IncludeProtocols` of a `Set`.
                        let short = of.strip_prefix("set").or(of.strip_prefix("add"));
                        cut(short.unwrap_or(of)).into_owned()
                    }
                    ("New" | "Configure", _) => String::new(),
                    _ => levels.last().map_or_else(String::new, |up| up.of.clone()),
                };
                chosen(reader, name, &of, &attributes, contexts.last().is_some());
                levels.push(Level {
                    name,
                    of,
                    is_context,
                    is_full: find("property").is_some(),
                });
            }
            Ok(Event::Text(text, line)) => {
                let Some(level) = levels.last_mut() else {
                    continue;
                };
                level.is_full = true;
                let text = text.trim();
                if level.of == "Property" && level.name == "Arg" {
                    match given.take() {
                        None => given = Some(text.to_owned()),
                        Some(name) => property(reader, &name, text, line),
                    }
                    continue;
                }
                match contexts.last_mut() {
                    Some(context) => {
                        context.is_set = true;
                        protects(reader, &level.of, text, line);
                    }
                    None if level.name == "Set" => {
                        set(reader, &level.of, text, line, false);
                    }
                    None => {}
                }
            }
            Ok(Event::Close) => {
                let Some(level) = levels.pop() else {
                    continue;
                };
                if level.name == "Set"
                    && !level.is_full
                    && low(&level.of) == "endpointidentificationalgorithm"
                {
                    let line = xml.line();
                    reader.checked(Checks::HostnameOff, &level.of, line, Evidence::Config);
                }
                if let Some(context) = contexts.pop_if(|_| level.is_context) {
                    match context.is_set {
                        true => drop(reader.tls("SslContextFactory", context.line)),
                        false => reader.missed("SslContextFactory", context.line, CHOSEN),
                    }
                }
            }
        }
    }
}

/// A part of the server that does cryptography itself.
fn is_new(reader: &mut Reader, name: &str, class: &str, line: u32) {
    match class {
        "DigestAuthenticator" => reader.missed(class, line, KEYED),
        // They carry what is set up for TLS elsewhere.
        _ if class.starts_with("Ssl") || class.starts_with("Secure") => {}
        "KeyStoreScanner" => {}
        _ if names_any(class) => reader.missed(&format!("{name}.class"), line, UNKNOWN),
        _ => {}
    }
}

/// `<Property name="a" default="b"/>` is what the server is started with. Only
/// what it is without that is written here.
fn chosen(reader: &mut Reader, name: &str, of: &str, attributes: &[Attribute], in_context: bool) {
    let is_property = matches!(name, "Property" | "SystemProperty" | "Env");
    let default = attributes.iter().find(|one| one.name == "default");
    let Some(default) = default.filter(|one| is_property && !one.value.trim().is_empty()) else {
        return;
    };
    let is_choice = matches!(
        &*low(of),
        "includeciphersuites" | "includeprotocols" | "protocol" | "protocols"
    );
    if in_context && is_choice {
        reader.missed(of, default.line, CHOSEN);
    }
}

fn protects(reader: &mut Reader, of: &str, value: &str, line: u32) {
    match &*low(of) {
        "includeprotocols" | "protocol" | "protocols" => versions(reader, of, value, line),
        // They can be patterns, and the server looks which of its own fit.
        "includeciphersuites" if value.contains(['*', '^', '[', '\\']) => {
            reader.missed(of, line, LEFT);
        }
        "includeciphersuites" => set_as(reader, "ciphers", of, value, line, true),
        "trustall" => {
            if switch(value) == Some(true) {
                reader.checked(Checks::Off, of, line, Evidence::Config);
            }
        }
        "endpointidentificationalgorithm" | "securerandomalgorithm" => {
            set(reader, of, value, line, true);
        }
        // What is left out, where keys are, and who has to have a certificate.
        _ => {}
    }
}

fn set(reader: &mut Reader, name: &str, value: &str, line: u32, tls: bool) {
    // What is left out, and whose order counts, is not what is used.
    if low(name).starts_with("exclude") || name.ends_with("CipherSuitesOrder") {
        return;
    }
    set_as(reader, name, name, value, line, tls);
}

fn set_as(reader: &mut Reader, name: &str, shown: &str, value: &str, line: u32, tls: bool) {
    let value = filled(value);
    if name == "ciphers" && is_open(&value) {
        return reader.missed(shown, line, CHOSEN);
    }
    reader.setting(&Setting {
        name,
        shown,
        value: &value,
        line,
        tls,
        named: false,
        kind: "",
        beside: &alone,
    });
}

/// Modules that open a port with TLS, or say how it is done.
const MODULES: &[&str] = &["http2", "http3", "https", "ssl", "ssl-context"];

/// Whether it is what the server is started with: `start.ini`, `start.d/ssl.ini`.
pub(super) fn is_start(path: &str, name: &str, bytes: &[u8]) -> bool {
    let begins = |row: &[u8]| {
        let row = row.trim_ascii_start();
        row.starts_with(b"--module=") || row.starts_with(b"jetty.")
    };
    name == "start.ini"
        || path.contains("start.d/")
        || bytes.split(|byte| *byte == b'\n').any(begins)
}

/// `--module=https` and `jetty.sslContext.keyStorePath=etc/keystore.p12`
pub(super) fn start(reader: &mut Reader, text: &str) {
    for (row, line) in text.lines().zip(1..) {
        let row = row.trim();
        if row.is_empty() || row.starts_with('#') {
            continue;
        }
        let modules = [
            "--module=",
            "--add-module=",
            "--add-modules=",
            "--add-to-start=",
        ];
        if let Some(names) = modules.iter().find_map(|start| row.strip_prefix(start)) {
            if names.split(',').any(|one| MODULES.contains(&one.trim())) {
                reader.tls("--module", line);
            } else if is_open(&filled(names)) {
                reader.missed("--module", line, CHOSEN);
            }
            continue;
        }
        if let Some((name, value)) = option(row) {
            property(reader, name, value, line);
            continue;
        }
        // `name?=value` is only for when nothing else says it.
        let Some((name, value)) = row.split_once('=') else {
            // `etc/jetty-https.xml`, before there were modules.
            let file = row.rsplit('/').next().unwrap_or(row);
            if matches!(
                file,
                "jetty-http2.xml" | "jetty-https.xml" | "jetty-ssl.xml"
            ) {
                reader.tls("jetty-ssl.xml", line);
            }
            continue;
        };
        let name = name.trim().trim_end_matches(['?', '+']);
        let context = ["jetty.sslContext.", "jetty.ssl."];
        match context.iter().find_map(|start| name.strip_prefix(start)) {
            Some(of) => protects(reader, of, value.trim(), line),
            None if name.starts_with("--") => {}
            None => property(reader, name, value.trim(), line),
        }
    }
}
