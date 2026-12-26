//! WildFly and JBoss EAP: `standalone.xml`, `domain.xml`, what clients of them
//! have in `wildfly-config.xml`, and scripts for `jboss-cli`, which make the same.

use super::{
    java::{filled, property},
    meaning::{alone, is_open, names_any, Reader, Setting, BROKEN, CHOSEN, KEYED, UNKNOWN},
    names,
    tomcat::{algorithm, versions},
    tree::cut,
    xml::{Event, Xml},
};

/// The names of its XML begin with one of these.
const SPACES: &[&str] = &["urn:elytron:", "urn:jboss:", "urn:wildfly"];
/// How many elements are looked at for one.
const FIRST: usize = 4;
/// Values in values in a script.
const MAX_DEEP: usize = 16;

/// Settings that say what something is called, or where it is.
const NAMES: &[&str] = &[
    "alias",
    "alias-filter",
    "class",
    "class-name",
    "code",
    "description",
    "file",
    "key-alias",
    "key-store",
    "key-store-name",
    "module",
    "name",
    "path",
    "provider",
    "provider-name",
    "relative-to",
    "socket-binding",
    "ssl-socket-binding",
    "type",
];

/// One setting of an element: its name, its value and its line.
struct Given {
    name: String,
    value: String,
    line: u32,
}

pub(super) fn is_wildfly(start: &str) -> bool {
    let mut opened = 0;
    for event in Xml::new(start) {
        match event {
            Ok(Event::Open { attributes, .. }) => {
                let mut spaces = attributes
                    .iter()
                    .filter(|one| one.name.starts_with("xmlns"));
                if spaces.any(|one| SPACES.iter().any(|space| one.value.starts_with(space))) {
                    return true;
                }
                opened += 1;
            }
            Ok(_) => {}
            Err(()) => return false,
        }
        if opened >= FIRST {
            return false;
        }
    }
    false
}

struct Level<'a> {
    name: &'a str,
    /// The setting that a text in it is for.
    of: Option<String>,
    /// A part that encrypts, until a setting in it says how.
    unsaid: Option<u32>,
}

pub(super) fn read(reader: &mut Reader, text: &str) {
    let mut levels: Vec<Level> = Vec::new();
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
                let name = name.rsplit(':').next().unwrap_or(name);
                let given: Vec<Given> = attributes
                    .into_iter()
                    .filter(|one| !one.name.contains(':') && one.name != "xmlns")
                    .map(|one| Given {
                        name: one.name.to_owned(),
                        value: one.value,
                        line: one.line,
                    })
                    .collect();
                let find = |name: &str| given.iter().find(|one| one.name == name);
                let of = find("name").map(|one| cut(&one.value).into_owned());
                let up = levels.last_mut();
                let is_java = up.as_ref().is_some_and(|up| up.name == "system-properties");
                if let (Some(up), Some(of)) = (up, &of) {
                    if matches!(&**of, "sym_algorithm" | "asym_algorithm") {
                        up.unsaid = None;
                    }
                }
                let kind = find("type").map_or("", |one| one.value.as_str());
                let hides = matches!(name, "protocol" | "encrypt-protocol")
                    && matches!(kind, "SYM_ENCRYPT" | "ASYM_ENCRYPT" | "SSL_KEY_EXCHANGE");
                match (&of, find("value")) {
                    (Some(of), Some(value)) if is_java => {
                        property(reader, of, &value.value, value.line);
                    }
                    _ => element(reader, name, &given, line),
                }
                levels.push(Level {
                    name,
                    of,
                    unsaid: hides.then_some(line),
                });
            }
            Ok(Event::Text(text, line)) => {
                let Some(level) = levels.last() else {
                    continue;
                };
                let name = match level.name {
                    "property" | "param" | "module-option" => level.of.as_deref(),
                    name => Some(name),
                };
                if let Some(name) = name {
                    other(reader, name, name, text.trim(), line);
                }
            }
            Ok(Event::Close) => {
                if let Some(line) = levels.pop().and_then(|level| level.unsaid) {
                    reader.missed("protocol", line, KEYED);
                }
            }
        }
    }
}

/// Reads what a part of the server has. What isn't said is what the
/// server takes by itself.
fn element(reader: &mut Reader, name: &str, given: &[Given], line: u32) {
    let has = |name: &str| given.iter().any(|one| one.name == name);
    match name {
        "https-listener"
        | "server-ssl-context"
        | "client-ssl-context"
        | "ssl-context"
        | "dynamic-client-ssl-context" => {
            reader.tls(name, line);
        }
        // Those of older versions, in a realm or in a connector.
        "ssl" if !has("enabled") => {
            reader.tls(name, line);
        }
        "bcrypt-mapper" => algorithm(reader, name, "bcrypt", line),
        "salted-simple-digest-mapper" | "simple-digest-mapper" if !has("algorithm") => {
            algorithm(reader, name, "MD5", line);
        }
        "scram-mapper" if !has("algorithm") => {
            algorithm(reader, name, "SCRAM-SHA-256", line);
        }
        "x509-credential-mapper" if has("digest-from") && !has("digest-algorithm") => {
            algorithm(reader, name, "SHA-1", line);
        }
        "secret-key-credential-store" if !has("key-size") => {
            algorithm(reader, name, "AES-256", line);
        }
        // A row, a file or a token says with which, or what the server is.
        "modular-crypt-mapper" | "credential-store" | "jwt" | "key-store-masked-password" => {
            reader.missed(name, line, KEYED);
        }
        "cipher-token" | "digest-token" if !has("algorithm") => {
            reader.missed(name, line, KEYED);
        }
        // `<property name="a" value="b"/>`
        "module-option" | "property" | "param" | "init-param" => {
            let find = |name: &str| given.iter().find(|one| one.name == name);
            if let (Some(of), Some(value)) = (find("name"), find("value")) {
                if !is_reference(&of.value) {
                    other(reader, &of.value, &of.value, &value.value, value.line);
                }
            }
            return;
        }
        _ => {}
    }
    // `<filter enabling="false" predefined="HASH_MD5"/>` leaves it out.
    if given
        .iter()
        .any(|one| one.name == "enabling" && one.value == "false")
    {
        return;
    }
    for one in given {
        attribute(reader, name, one);
    }
}

fn attribute(reader: &mut Reader, element: &str, one: &Given) {
    let (element, name) = (&*cut(element), &*cut(&one.name));
    let (value, line) = (one.value.trim(), one.line);
    let shown = format!("{element}.{name}");
    let is_tls = matches!(
        element,
        "https-listener" | "server-ssl-context" | "client-ssl-context" | "engine" | "ssl"
    );
    match (element, name) {
        _ if value.is_empty() => {}
        ("protocol", "names") => versions(reader, &shown, value, line),
        (_, "protocol" | "protocols" | "enabled-protocols" | "ssl-protocol") if is_tls => {
            versions(reader, &shown, value, line);
        }
        ("cipher-suite", "selector" | "names")
        | (
            _,
            "cipher-suite" | "cipher-suite-filter" | "cipher-suite-names" | "enabled-cipher-suites",
        ) => reader.setting(&Setting {
            name: "ciphers",
            shown: &shown,
            value: &filled(value),
            line,
            tls: true,
            named: false,
            kind: "",
            beside: &alone,
        }),
        // Which code checks a certificate: `SunX509`, `PKIX`.
        ("key-manager" | "trust-manager", "algorithm") => {}
        (_, "generate-self-signed-certificate-host") => reader.missed(&shown, line, KEYED),
        ("secret-key-credential-store", "key-size") => match is_open(&filled(value)) {
            true => reader.missed(&shown, line, CHOSEN),
            false => algorithm(reader, &shown, &format!("AES-{value}"), line),
        },
        (_, "algorithm" | "digest-algorithm") => kept(reader, &shown, value, line),
        (_, "allow-sasl-mechanisms" | "mechanism-name" | "sasl-mechanism-selector")
        | ("sasl-mechanism-selector", "selector") => {
            for one in value.split_whitespace() {
                mechanism(reader, &shown, one, line);
            }
        }
        (_, "host-name-verification-policy") if value == "ANY" => {
            let off = crate::crypto::checks::Checks::HostnameOff;
            reader.checked(off, &shown, line, crate::crypto::Evidence::Config);
        }
        // They name another part. What that has is read there.
        (_, name) if NAMES.contains(&name) || is_reference(name) => {}
        _ => other(reader, name, &shown, value, line),
    }
}

fn is_reference(name: &str) -> bool {
    const ENDS: &[&str] = &["-context", "-index", "-realm", "-ref"];
    ENDS.iter().any(|end| name.ends_with(end))
}

/// `password-salt-digest-sha-256`, `simple-digest-md5`, `otp-sha1`, `HS256`.
fn kept(reader: &mut Reader, shown: &str, value: &str, line: u32) {
    const STARTS: &[&str] = &[
        "password-salt-digest-",
        "salt-password-digest-",
        "simple-digest-",
        "digest-",
        "otp-",
    ];
    if value == "clear" {
        return;
    }
    let start = STARTS.iter().find_map(|start| value.strip_prefix(start));
    algorithm(reader, shown, start.unwrap_or(value), line);
}

/// A way to sign in. Most of them do no cryptography themselves.
fn mechanism(reader: &mut Reader, shown: &str, value: &str, line: u32) {
    let is_digest = value.starts_with("DIGEST") || value.starts_with("SCRAM");
    match value {
        "DIGEST" => algorithm(reader, shown, "MD5", line),
        // `#FAMILY(DIGEST)`, and what begins with `-` is left out.
        _ if value.starts_with('#') && names_any(value) => reader.missed(shown, line, UNKNOWN),
        "CLIENT_CERT" => drop(reader.tls(shown, line)),
        _ if is_digest => {
            let name = value.strip_suffix("-PLUS").unwrap_or(value);
            let name = name.strip_prefix("DIGEST-").unwrap_or(name);
            algorithm(reader, shown, name, line);
        }
        _ if is_open(&filled(value)) => reader.missed(shown, line, CHOSEN),
        _ => {}
    }
}

fn other(reader: &mut Reader, name: &str, shown: &str, value: &str, line: u32) {
    match name {
        // Of JGroups.
        "sym_algorithm" | "asym_algorithm" => algorithm(reader, shown, value, line),
        "hashAlgorithm" if names::algorithms(value).is_some() => {
            algorithm(reader, shown, value, line);
        }
        _ => reader.setting(&Setting {
            name,
            shown,
            value: &filled(value),
            line,
            tls: false,
            named: false,
            kind: "",
            beside: &alone,
        }),
    }
}

/// Whether a script is for `jboss-cli`.
pub(super) fn is_script(text: &str) -> bool {
    const WORDS: &[&str] = &["batch", "connect", "embed-host-controller", "embed-server"];
    text.lines().map(str::trim).any(|row| {
        let first = row.split_whitespace().next().unwrap_or_default();
        WORDS.contains(&first)
            || row.starts_with('/') && row.contains(":add(")
            || row.starts_with("/subsystem=")
    })
}

/// `/subsystem=elytron/server-ssl-context=a:add(protocols=["TLSv1.3"])`
pub(super) fn script(reader: &mut Reader, text: &str) {
    let mut rows = text.lines().zip(1_u32..);
    while let Some((row, line)) = rows.next() {
        let mut row = row.trim().to_owned();
        if row.starts_with('#') {
            continue;
        }
        while row.ends_with('\\') {
            row.pop();
            let Some((next, _)) = rows.next() else {
                break;
            };
            row.push_str(next.trim());
        }
        command(reader, &row, line);
    }
}

fn command(reader: &mut Reader, row: &str, line: u32) {
    // `security enable-ssl-http-server --key-store-name=a`
    if row.starts_with("security enable-ssl") {
        reader.tls("security enable-ssl", line);
        return;
    }
    let start = row.find('/').filter(|_| !row.starts_with("echo"));
    let Some((path, rest)) = start.and_then(|at| apart(&row[at..])) else {
        let first = row.split_whitespace().next().unwrap_or_default();
        if !matches!(first, "echo" | "if" | "end-if" | "else" | "try" | "catch") && names_any(row) {
            reader.missed("", line, UNKNOWN);
        }
        return;
    };
    let last = path.rsplit('/').next().unwrap_or(path);
    let (kind, name) = last.split_once('=').unwrap_or((last, ""));
    let (operation, given) = rest.split_once('(').unwrap_or((rest, ""));
    let given = given.rsplit_once(')').map_or(given, |(given, _)| given);
    match operation.trim() {
        "add" => {
            if kind == "system-property" {
                for (of, value) in pairs(given) {
                    if of == "value" {
                        property(reader, name, unquoted(value), line);
                    }
                }
                return;
            }
            parts(reader, kind, given, line);
        }
        "write-attribute" | "map-put" | "list-add" => {
            let pairs = pairs(given);
            let find = |name: &str| pairs.iter().find(|(own, _)| *own == name);
            if let (Some((_, of)), Some((_, value))) = (find("name"), find("value")) {
                let of = unquoted(of);
                match value.starts_with('{') || value.starts_with("[{") {
                    true => parts(reader, of, value, line),
                    false => {
                        let one = Given {
                            name: of.to_owned(),
                            value: list(value),
                            line,
                        };
                        attribute(reader, kind, &one);
                    }
                }
            }
        }
        // It makes a key, or a request for a certificate with one.
        "generate-key-pair" => {
            let pairs = pairs(given);
            let find = |name: &str| pairs.iter().find(|(own, _)| *own == name);
            let of = find("algorithm").map_or("RSA", |(_, value)| unquoted(value));
            match find("key-size").map(|(_, value)| unquoted(value)) {
                Some(size) if of == "RSA" || of == "DSA" => {
                    algorithm(reader, operation, &format!("{of}-{size}"), line);
                }
                _ => algorithm(reader, operation, of, line),
            }
            if let Some((_, value)) = find("signature-algorithm") {
                algorithm(reader, operation, unquoted(value), line);
            }
        }
        _ => {}
    }
}

/// The path of a part, and what is done with it.
fn apart(row: &str) -> Option<(&str, &str)> {
    let mut quote = false;
    for (at, letter) in row.char_indices() {
        match letter {
            '"' => quote = !quote,
            ':' if !quote => return Some((&row[..at], &row[at + 1..])),
            '(' | ' ' if !quote => return None,
            _ => {}
        }
    }
    None
}

/// Reads a part and those that are in it.
fn parts(reader: &mut Reader, kind: &str, text: &str, line: u32) {
    let mut left = vec![(kind.to_owned(), text, 0)];
    while let Some((kind, text, deep)) = left.pop() {
        let mut given = Vec::new();
        for (name, value) in pairs(text) {
            if value.contains('{') && deep < MAX_DEEP {
                left.push((name.to_owned(), value, deep + 1));
            } else {
                given.push(Given {
                    name: name.to_owned(),
                    value: list(value),
                    line,
                });
            }
        }
        element(reader, &kind, &given, line);
    }
}

/// `a=b, c=[d, e], f={g=>h}`. In `[{a=b},{c=d}]` those of all are next to each
/// other.
fn pairs(text: &str) -> Vec<(&str, &str)> {
    let mut out = Vec::new();
    let (mut start, mut deep, mut quote) = (0, 0_usize, false);
    for (at, letter) in text.char_indices().chain([(text.len(), ',')]) {
        let is_end = at == text.len();
        match letter {
            _ if is_end => {}
            '"' => {
                quote = !quote;
                continue;
            }
            _ if quote => continue,
            '[' | '{' | '(' if deep > 0 || !text[start..at].trim().is_empty() => {
                deep += 1;
                continue;
            }
            '[' | '{' | '(' => {}
            ']' | '}' | ')' if deep > 0 => {
                deep -= 1;
                continue;
            }
            ']' | '}' | ')' => {}
            ',' if deep == 0 => {}
            _ => continue,
        }
        if let Some((name, value)) = text[start..at].split_once('=') {
            let value = value.strip_prefix('>').unwrap_or(value);
            out.push((unquoted(name), value.trim()));
        }
        start = (at + 1).min(text.len());
    }
    out
}

fn unquoted(text: &str) -> &str {
    text.trim().trim_matches('"')
}

/// `["TLSv1.2","TLSv1.3"]` as one text.
fn list(value: &str) -> String {
    let value = value.trim();
    match value.strip_prefix('[') {
        Some(inner) => inner.trim_end_matches(']').replace(['"', ' '], ""),
        None => unquoted(value).to_owned(),
    }
}
