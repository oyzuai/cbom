//! XML of servers for Java: `server.xml` and `context.xml` of Tomcat, and the
//! `web.xml` of an application.

use super::{
    super::NO_SETTINGS,
    java::filled,
    jetty, liberty,
    meaning::{alone, is_open, names_any, switch, Reader, Setting, BROKEN, CHOSEN, KEYED, UNKNOWN},
    names, wildfly,
    xml::{Attribute, Event, Xml},
    Format,
};
use crate::{crypto::WorkValue, SPENT};

/// The first elements of what is read here.
const ROOTS: &[&str] = &[
    "Context",
    "Engine",
    "Host",
    "Server",
    "tomcat-users",
    "web-app",
    "web-fragment",
];

/// Attributes that name code, or say something for people.
const NAMES_OF_CODE: &[&str] = &["auth", "className", "description", "factory", "type"];

struct Level<'a> {
    name: &'a str,
    /// It is in a connector without TLS, so nothing about TLS counts.
    off: bool,
}

/// How long the comment before the first element can be.
const MAX_START: usize = 64 << 10;

/// Which server for Java some XML is for.
pub(super) fn server(name: &str, bytes: &[u8]) -> Option<Format> {
    if !name.ends_with(".xml") && !name.ends_with(".xml.default") {
        return None;
    }
    let start = String::from_utf8_lossy(&bytes[..bytes.len().min(MAX_START)]);
    let Some(Ok(Event::Open { name, .. })) = Xml::new(&start).next() else {
        return None;
    };
    match name {
        _ if ROOTS.contains(&name) => Some(Format::Tomcat),
        _ if jetty::ROOTS.contains(&name) => Some(Format::Jetty),
        _ if wildfly::is_wildfly(&start) => Some(Format::Wildfly),
        _ if liberty::ROOTS.contains(&name) => Some(Format::Liberty),
        _ => None,
    }
}

pub(super) fn read(reader: &mut Reader, text: &str) {
    let mut levels: Vec<Level> = Vec::new();
    // `<param-name>`, for the `<param-value>` that comes after it.
    let mut param = String::new();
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
                let off = levels.last().is_some_and(|above| above.off);
                let off = open(reader, off, name, &attributes, line);
                levels.push(Level { name, off });
            }
            Ok(Event::Text(text, line)) => {
                let name = levels.last().map_or("", |level| level.name);
                element(reader, name, &mut param, text.trim(), line);
            }
            Ok(Event::Close) => {
                levels.pop();
            }
        }
    }
}

fn element(reader: &mut Reader, name: &str, param: &mut String, text: &str, line: u32) {
    let upper = text.to_ascii_uppercase();
    match name {
        "transport-guarantee" if matches!(&*upper, "CONFIDENTIAL" | "INTEGRAL") => {
            reader.tls(name, line);
        }
        "auth-method" if upper == "CLIENT-CERT" => {
            reader.tls(name, line);
        }
        // MD5 for long, and SHA-256 in newer servers.
        "auth-method" if upper == "DIGEST" => reader.missed(name, line, KEYED),
        "transport-guarantee" | "auth-method" => {
            if is_open(&filled(text)) {
                reader.missed(name, line, CHOSEN);
            }
        }
        "param-name" | "env-entry-name" => text.clone_into(param),
        "param-value" | "env-entry-value" => set(reader, param, param, text, line, false),
        "description" | "display-name" => {}
        // Another file is put in here.
        _ if is_open(text) => reader.missed("", line, NO_SETTINGS),
        _ => {}
    }
}

fn set(reader: &mut Reader, name: &str, shown: &str, value: &str, line: u32, tls: bool) {
    reader.setting(&Setting {
        name,
        shown,
        value: &filled(value),
        line,
        tls,
        named: false,
        kind: "",
        beside: &alone,
    });
}

/// Reads what an element has, and gives whether TLS is off in it.
fn open(reader: &mut Reader, off: bool, name: &str, attributes: &[Attribute], line: u32) -> bool {
    let find = |name: &str| {
        let one = attributes.iter().find(|one| one.name == name)?;
        Some((one.value.as_str(), one.line))
    };
    let full_class = find("className").map_or("", |(class, _)| class);
    let class = full_class.rsplit('.').next().unwrap_or(full_class);
    match name {
        "Connector" => {
            // Without it `scheme` and `secure` only tell of a proxy in front.
            let Some((value, line)) = find("SSLEnabled") else {
                return true;
            };
            let value = filled(value);
            if is_open(&value) {
                reader.missed("Connector.SSLEnabled", line, CHOSEN);
            } else if switch(value.trim()) == Some(true) {
                reader.tls("Connector.SSLEnabled", line);
            } else {
                return true;
            }
            protects(reader, name, attributes);
        }
        "SSLHostConfig" | "Certificate" | "OpenSSLConf" | "OpenSSLConfCmd" if off => {}
        "SSLHostConfig" => {
            reader.tls(name, line);
            protects(reader, name, attributes);
        }
        "Certificate" => {
            let kind = find("type").filter(|(value, _)| *value != "UNDEFINED");
            if let Some((value, line)) = kind {
                algorithm(reader, "Certificate.type", value, line);
            }
        }
        // `<OpenSSLConfCmd name="Groups" value="X25519"/>`, as OpenSSL has them.
        // `<Parameter name="tls.version" value="1.2"/>`
        "OpenSSLConfCmd" | "Parameter" | "Environment" => {
            if let (Some((of, _)), Some((value, line))) = (find("name"), find("value")) {
                set(reader, of, of, value, line, name == "OpenSSLConfCmd");
            }
        }
        "CredentialHandler" if class == "SecretKeyCredentialHandler" => {
            let (value, line) = find("algorithm").unwrap_or(("PBKDF2WithHmacSHA1", line));
            static HANDLER: [u8; 52] =
                crate::turned(b"org.apache.catalina.realm.SecretKeyCredentialHandler");
            if full_class.as_bytes() == crate::mark(&HANDLER) {
                let raw = find("iterations");
                let extra = raw.map_or(0, |(text, _)| text.len());
                if reader
                    .file
                    .budget
                    .spend(1 + (value.len() + extra) / 4)
                    .is_none()
                {
                    reader.missed("CredentialHandler", line, SPENT);
                    return off;
                }
                let iterations = match raw {
                    Some((text, at)) => {
                        let text = filled(text);
                        let count = text.trim().parse::<i32>().ok().filter(|&count| count > 0);
                        if let Some(count) = count {
                            WorkValue::Number(count as u64)
                        } else {
                            if !is_open(&text) {
                                reader.missed("CredentialHandler.iterations", at, UNKNOWN);
                            }
                            WorkValue::AtRuntime
                        }
                    }
                    None => WorkValue::Default,
                };
                let configured = filled(value);
                if let Some(algorithms) = names::algorithms(configured.trim()) {
                    let mut used = false;
                    for algorithm in algorithms {
                        if matches!(algorithm.family, Some("PBKDF2" | "PBES1" | "PBES2")) {
                            used = true;
                            reader.set_iterations(
                                algorithm,
                                "CredentialHandler.algorithm",
                                line,
                                iterations,
                            );
                        } else {
                            reader.set(&[algorithm], "CredentialHandler.algorithm", line);
                        }
                    }
                    if let Some((_, at)) = raw.filter(|_| !used) {
                        reader.missed(
                            "CredentialHandler.iterations",
                            at,
                            "sets iterations for a handler without a known password derivation",
                        );
                    }
                } else if let Some((_, at)) = raw {
                    let reason = if is_open(&configured) {
                        "sets iterations for a handler whose algorithm is chosen when it runs"
                    } else {
                        "sets iterations for a handler whose algorithm is unknown"
                    };
                    reader.missed("CredentialHandler.iterations", at, reason);
                } else {
                    algorithm(reader, "CredentialHandler.algorithm", value, line);
                }
            } else {
                algorithm(reader, "CredentialHandler.algorithm", value, line);
            }
        }
        // Without one, passwords are kept as they are.
        "CredentialHandler" if class == "MessageDigestCredentialHandler" => {
            if let Some((value, line)) = find("algorithm") {
                algorithm(reader, "CredentialHandler.algorithm", value, line);
            }
        }
        "Interceptor" if class == "EncryptInterceptor" => match find("encryptionAlgorithm") {
            Some((value, line)) => {
                algorithm(reader, "Interceptor.encryptionAlgorithm", value, line);
            }
            // It isn't the same in all versions.
            None => reader.missed("EncryptInterceptor", line, KEYED),
        },
        "Valve" if class == "DigestAuthenticator" => match find("algorithms") {
            Some((value, line)) => {
                for one in value.split(',') {
                    algorithm(reader, "Valve.algorithms", one, line);
                }
            }
            None => reader.missed("DigestAuthenticator", line, KEYED),
        },
        // They only load OpenSSL.
        "Listener" if matches!(class, "AprLifecycleListener" | "OpenSSLLifecycleListener") => {}
        _ => {
            // `SSLValve` takes what a proxy in front has read.
            if names_any(class) && class != "SSLValve" {
                reader.missed(&format!("{name}.className"), line, UNKNOWN);
            }
            for one in attributes {
                let shown = format!("{name}.{}", one.name);
                if name == "Realm" && one.name == "digest" {
                    algorithm(reader, &shown, &one.value, one.line);
                } else if !NAMES_OF_CODE.contains(&one.name) {
                    set(reader, one.name, &shown, &one.value, one.line, false);
                }
            }
        }
    }
    off
}

pub(super) fn algorithm(reader: &mut Reader, shown: &str, value: &str, line: u32) {
    let value = filled(value);
    match names::algorithms(value.trim()) {
        Some(algorithms) => reader.set(&algorithms, shown, line),
        None if is_open(&value) => reader.missed(shown, line, CHOSEN),
        None => reader.missed(shown, line, UNKNOWN),
    }
}

/// The versions of TLS in a list, as Java names them. `TLS` alone leaves it to
/// Java, and `SSLv2Hello` is only how the first message looks.
pub(super) fn versions(reader: &mut Reader, shown: &str, value: &str, line: u32) {
    const ANY: &[&str] = &[
        "DEFAULT",
        "SSL",
        "SSL_TLS",
        "SSL_TLSV2",
        "SSLV2HELLO",
        "TLS",
    ];
    let value = filled(value);
    reader.tls(shown, line);
    for one in value.split([',', ' ']).filter(|one| !one.is_empty()) {
        if let Some(version) = names::version(one, true) {
            reader.tls(shown, line).versions.insert(version);
        } else if is_open(one) {
            reader.missed(shown, line, CHOSEN);
        } else if !ANY.contains(&&*one.to_ascii_uppercase()) {
            reader.missed(shown, line, UNKNOWN);
        }
    }
}

/// What a connector or one of its hosts says of TLS. The rest is where keys are,
/// how long something is kept, and who has to have a certificate.
fn protects(reader: &mut Reader, of: &str, attributes: &[Attribute]) {
    for one in attributes {
        let value = filled(&one.value);
        let (name, value) = match one.name {
            "ciphers" | "SSLCipherSuite" => ("ciphers", value),
            "cipherSuites" | "groups" => (one.name, value),
            "protocols" | "sslEnabledProtocols" | "SSLProtocol" => {
                // `TLSv1.2+TLSv1.3` and `all-TLSv1`. Tomcat says what all are.
                let value = value.replace('+', ",").replace('-', ",-");
                let all = |part: &str| match part.trim().eq_ignore_ascii_case("all") {
                    true => "TLSv1,TLSv1.1,TLSv1.2,TLSv1.3".to_owned(),
                    false => part.replace(' ', ""),
                };
                let all: Vec<String> = value.split(',').map(all).collect();
                ("protocols", all.join(","))
            }
            // `TLS` leaves the version to the others.
            "sslProtocol" if !matches!(value.trim(), "TLS" | "SSL") => ("protocols", value),
            _ => continue,
        };
        let shown = format!("{of}.{}", one.name);
        set(reader, name, &shown, &value, one.line, true);
    }
}
