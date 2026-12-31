//! The settings of HAProxy: words in lines, of which many have options of their
//! own, and values that go through functions such as `,sha2(256)`.

use super::{
    super::{tls_version, TlsVersions},
    meaning::{
        alone, is_open, names_any, Reader, Setting, BROKEN, CHOSEN, KEYED, OPEN, OPEN_NAMED,
        UNKNOWN,
    },
    names, tls_groups,
};

const DEFAULT_BIND_CURVES: &str = "ssl-default-bind-curves";

const SECTIONS: &[&str] = &[
    "acme",
    "backend",
    "crt-store",
    "frontend",
    "listen",
    "peers",
    "userlist",
];

pub(super) fn is_haproxy(text: &str) -> bool {
    text.lines().any(|line| {
        let mut words = line.split_ascii_whitespace();
        let (first, second) = (words.next().unwrap_or_default(), words.next());
        let is_alone = second.is_none_or(|word| word.starts_with('#'));
        let named = second.is_some_and(|word| !word.starts_with(['#', '=', ':']));
        let listen = first != "listen"
            || match words.next() {
                None | Some("from") => true,
                Some(word) => {
                    word.starts_with('#')
                        || word.contains(':')
                            && words.next().is_none_or(|word| word.starts_with('#'))
                }
            };
        !line.starts_with([' ', '\t'])
            && (is_alone && matches!(first, "crt-store" | "global" | "defaults")
                || named && listen && SECTIONS.contains(&first))
    })
}

/// They say how connections are made, and choose no algorithm.
const HOW: &[&str] = &[
    "httpclient.ssl.",
    "ssl-engine",
    "ssl-load-extra-",
    "ssl-mode-async",
    "ssl-propquery",
    "ssl-provider",
    "ssl-server-verify",
    "ssl-skip-self-issued-ca",
    "tune.ssl.",
];

/// Options that have their value in the next word.
const WITH_VALUE: &[&str] = &[
    "accept-netscaler-cip",
    "agent-addr",
    "agent-inter",
    "agent-port",
    "agent-send",
    "backlog",
    "check-proto",
    "comment",
    "downinter",
    "error-limit",
    "fall",
    "fastinter",
    "guid",
    "guid-prefix",
    "hash-key",
    "init-addr",
    "interface",
    "inter",
    "level",
    "log-bufsize",
    "log-proto",
    "max-reuse",
    "maxconn",
    "maxqueue",
    "minconn",
    "mode",
    "mss",
    "namespace",
    "nbconn",
    "nice",
    "observe",
    "on-error",
    "on-marked-down",
    "on-marked-up",
    "pool-conn-name",
    "pool-low-conn",
    "pool-max-conn",
    "pool-purge-delay",
    "process",
    "proxy-v2-options",
    "quic-cc-algo",
    "redir",
    "resolve-net",
    "resolve-opts",
    "resolve-prefer",
    "resolvers",
    "rise",
    "shard",
    "shards",
    "slowstart",
    "socks4",
    "source",
    "usesrc",
    "thread",
    "track",
    "weight",
    "ws",
    "addr",
    "alpn",
    "ca-file",
    "ca-ignore-err",
    "ca-sign-file",
    "ca-sign-pass",
    "ca-verify-file",
    "check-alpn",
    "check-sni",
    "cookie",
    "crl-file",
    "crt",
    "crt-ignore-err",
    "crt-list",
    "default-crt",
    "id",
    "name",
    "npn",
    "port",
    "proto",
    "sni",
    "tls-ticket-keys",
    "user",
    "verify",
    "verifyhost",
];

/// The key that HAProxy makes for a certificate.
#[derive(Default)]
struct NewKey {
    line: u32,
    /// What `keytype`, `bits` and `curves` say, and where.
    said: [Option<(String, u32)>; 3],
}

impl NewKey {
    fn options(&mut self, words: &[String], line: u32) {
        let names = ["keytype", "bits", "curves"];
        for pair in words.windows(2) {
            if let Some(at) = names.iter().position(|name| *name == pair[0]) {
                self.said[at] = Some((pair[1].clone(), line));
            }
        }
    }

    /// `is_made` when there is one even if nothing says which.
    fn tell(self, reader: &mut Reader, is_made: bool) {
        let [kind, bits, curves] = self.said;
        if !is_made && kind.is_none() && bits.is_none() && curves.is_none() {
            return;
        }
        let is_rsa = match &kind {
            Some((kind, line)) if is_open(kind) => return reader.missed("keytype", *line, CHOSEN),
            Some((kind, _)) if kind.eq_ignore_ascii_case("rsa") => true,
            Some((kind, _)) if kind.eq_ignore_ascii_case("ecdsa") => false,
            Some((_, line)) => return reader.missed("keytype", *line, UNKNOWN),
            // Then it is ECDSA, and what is for the other one isn't used.
            None => false,
        };
        let (name, size) = match is_rsa {
            true => ("bits", bits),
            false => ("curves", curves),
        };
        let Some((size, line)) = size else {
            let line = kind.map_or(self.line, |(_, line)| line);
            return reader.missed("keytype", line, KEYED);
        };
        let found = match is_rsa {
            true => names::algorithms(&format!("RSA{size}")),
            false => names::algorithms(&size),
        };
        match found {
            Some(algorithms) => reader.set(&algorithms, name, line),
            None if is_open(&size) => reader.missed(name, line, CHOSEN),
            None => reader.missed(name, line, UNKNOWN),
        }
    }
}

/// The first words of all sections.
fn is_section(word: &str) -> bool {
    const REST: &[&str] = &[
        "cache",
        "defaults",
        "dynamic-update",
        "fcgi-app",
        "global",
        "http-errors",
        "log-forward",
        "log-profile",
        "mailers",
        "program",
        "resolvers",
        "ring",
        "traces",
    ];
    SECTIONS.contains(&word) || REST.contains(&word)
}

pub(super) fn read(reader: &mut Reader, text: &str) {
    let mut section = String::new();
    let mut key: Option<NewKey> = None;
    let mut bind_default = None;
    for (line, row) in (1..).zip(text.lines()) {
        let Some(words) = words(row) else {
            reader.missed("", line, BROKEN);
            continue;
        };
        let Some((name, values)) = words.split_first() else {
            continue;
        };
        if name == DEFAULT_BIND_CURVES {
            if let [curves] = values {
                if section == "global" {
                    if let Some(default) = bind_default.replace((curves.clone(), line, false)) {
                        tell_bind_default(reader, default);
                    }
                } else {
                    tls_groups::openssl_inventory(reader, curves, name, line);
                }
            } else {
                reader.missed(name, line, BROKEN);
            }
            continue;
        }
        if is_section(name) {
            if let Some(key) = key.take() {
                key.tell(reader, true);
            }
            section.clone_from(name);
            key = (name == "acme").then(|| NewKey {
                line,
                ..NewKey::default()
            });
        } else if let Some(key) = &mut key {
            key.options(&words, line);
        } else if section == "crt-store" && name == "load" {
            let mut key = NewKey::default();
            key.options(values, line);
            key.tell(reader, false);
        }
        let default_used = bind_default
            .as_mut()
            .filter(|_| matches!(section.as_str(), "frontend" | "listen" | "peers"))
            .map(|(_, _, used)| used);
        directive(reader, name, values, line, default_used);
    }
    if let Some(key) = key {
        key.tell(reader, true);
    }
    if let Some(default) = bind_default {
        tell_bind_default(reader, default);
    }
}

fn tell_bind_default(reader: &mut Reader, (value, line, used): (String, u32, bool)) {
    if used {
        tls_groups::offers(reader, &value, DEFAULT_BIND_CURVES, line, true);
    } else {
        tls_groups::openssl_inventory(reader, &value, DEFAULT_BIND_CURVES, line);
    }
}

/// The words of a line, with a mark for each variable. They are only filled in
/// between double quotes. `None` when a quote doesn't end.
fn words(row: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut word: Option<String> = None;
    let mut quote = None;
    let mut letters = row.chars().peekable();
    while let Some(letter) = letters.next() {
        match (letter, quote) {
            (_, Some(open)) if letter == open => quote = None,
            ('\\', None | Some('"')) => word.get_or_insert_default().extend(letters.next()),
            ('$', Some('"')) => {
                let is_long = letters.next_if_eq(&'{').is_some();
                let is_part = |c: &char| c.is_ascii_alphanumeric() || *c == '_';
                while letters.next_if(is_part).is_some() {}
                let split = is_long
                    && letters.next_if_eq(&'[').is_some()
                    && letters.next_if_eq(&'*').is_some()
                    && letters.next_if_eq(&']').is_some();
                if is_long {
                    // `${NAME-default}`
                    while letters.next_if(|c| !matches!(c, '}' | '"')).is_some() {}
                    letters.next_if_eq(&'}');
                }
                word.get_or_insert_default()
                    .push(if split { OPEN_NAMED } else { OPEN });
            }
            ('"' | '\'', None) => {
                word.get_or_insert_default();
                quote = Some(letter);
            }
            ('#', None) => break,
            (_, None) if letter.is_whitespace() => words.extend(word.take()),
            _ => word.get_or_insert_default().push(letter),
        }
    }
    words.extend(word);
    quote.is_none().then_some(words)
}

fn setting(reader: &mut Reader, name: &str, shown: &str, value: &str, line: u32) {
    if matches!(name, "curves" | "ssl-default-server-curves") {
        return tls_groups::offers(reader, value, shown, line, true);
    }
    reader.setting(&Setting {
        name,
        shown,
        value,
        line,
        tls: true,
        named: false,
        kind: "",
        beside: &alone,
    });
}

fn directive(
    reader: &mut Reader,
    name: &str,
    values: &[String],
    line: u32,
    default_used: Option<&mut bool>,
) {
    let first = values.first().map_or("", String::as_str);
    let from = |start: usize| values.get(start..).unwrap_or_default();
    let split = values.iter().any(|word| word.contains(OPEN_NAMED));
    match name {
        "ssl-default-bind-options" | "ssl-default-server-options" => {
            options(reader, values, line, split, None)
        }
        _ if name.starts_with("ssl-default-") => {
            setting(reader, name, name, &values.join(" "), line);
        }
        "ssl-dh-param-file" => {
            reader.set(&names::algorithms("DH").unwrap_or_default(), name, line);
        }
        "tune.ssl.default-dh-param" => {
            let size = first.parse().ok().and_then(super::size);
            let dh = names::algorithms("DH").unwrap_or_default();
            match size {
                Some(size) => {
                    let sized: Vec<_> = dh.iter().map(|dh| dh.with(Some(size))).collect();
                    reader.set(&sized, name, line);
                }
                None => reader.missed(name, line, if is_open(first) { CHOSEN } else { UNKNOWN }),
            }
        }
        "bind" => {
            // There is no other version for it.
            if first.starts_with("quic") && first.contains('@') {
                reader
                    .tls_versions("bind quic", line, TlsVersions::list(["1.3"]))
                    .versions
                    .insert("1.3");
            }
            options(reader, from(1), line, split, default_used);
        }
        // Their own name and address come first.
        "server" => options(reader, from(2), line, split, None),
        "server-template" => options(reader, from(3), line, split, None),
        "default-server" | "ssl-f-use" => options(reader, values, line, split, None),
        "tcp-check" | "http-check" if first == "connect" => {
            options(reader, from(1), line, split, None)
        }
        "option" if first == "ssl-hello-chk" => {
            reader.tls("ssl-hello-chk", line).versions.insert("SSL 3.0");
        }
        "user" => {
            let at = values.iter().position(|word| word == "password");
            if let Some(password) = at.and_then(|at| values.get(at + 1)) {
                match password.starts_with('$') {
                    true => setting(reader, "password", "password", password, line),
                    // The oldest way of `crypt`, which has no mark.
                    false => reader.missed("password", line, UNKNOWN),
                }
            }
        }
        "setenv" | "presetenv" => {
            reader.setting(&Setting {
                name: first,
                shown: first,
                value: &from(1).join(" "),
                line,
                tls: false,
                named: false,
                kind: "",
                beside: &alone,
            });
        }
        _ if HOW.iter().any(|start| name.starts_with(start)) => {}
        _ if reader.go_curves(name, &values.join(" "), name, line) => {}
        _ if names_any(name) => reader.missed(name, line, UNKNOWN),
        _ => {}
    }
    for value in values {
        functions(reader, value, line);
    }
}

/// What `bind` and `server` have behind their address.
fn options(
    reader: &mut Reader,
    words: &[String],
    line: u32,
    split: bool,
    default_used: Option<&mut bool>,
) {
    let (mut min, mut max, mut forced) = (None, None, None);
    let (mut min_open, mut max_open, mut open) = (false, false, split);
    let mut versions = std::collections::BTreeSet::new();
    let mut excluded = 0;
    let mut symbol = None;
    let option_version = |word| match word {
        "sslv3" => Some("SSL 3.0"),
        "tlsv10" => Some("1.0"),
        "tlsv11" => Some("1.1"),
        "tlsv12" => Some("1.2"),
        "tlsv13" => Some("1.3"),
        _ => None,
    };
    let mut words = words.iter().map(String::as_str);
    let (mut curves, mut ecdhe) = (None, None);
    let (mut tls_bind, mut known_bind) = (false, !split);
    let mut check_ssl = false;
    let mut cert_list = false;
    while let Some(word) = words.next() {
        match word {
            "ssl" => tls_bind = true,
            "check-ssl" => check_ssl = true,
            "ciphers" | "ciphersuites" | "sigalgs" | "client-sigalgs" => {
                setting(reader, word, word, words.next().unwrap_or_default(), line);
            }
            "curves" | "ecdhe" => {
                let selected = if word == "curves" {
                    &mut curves
                } else {
                    &mut ecdhe
                };
                if let Some(earlier) = selected.replace(words.next().unwrap_or_default()) {
                    tls_groups::group_inventory(reader, earlier, word, line);
                }
            }
            "ssl-min-ver" | "ssl-max-ver" => {
                let value = words.next().unwrap_or_default();
                let version = match value {
                    "SSLv3" => Some("SSL 3.0"),
                    "TLSv1.0" => Some("1.0"),
                    "TLSv1.1" => Some("1.1"),
                    "TLSv1.2" => Some("1.2"),
                    "TLSv1.3" => Some("1.3"),
                    _ => None,
                };
                versions.extend(version);
                if word == "ssl-min-ver" {
                    (min, min_open) = (version, version.is_none());
                } else {
                    (max, max_open) = (version, version.is_none());
                }
                forced = None;
                symbol.get_or_insert(word);
            }
            "crt-list" => {
                cert_list = true;
                known_bind = false;
                words.next();
            }
            _ if WITH_VALUE.contains(&word)
                || word == "set-proxy-v2-tlv-fmt"
                || word
                    .strip_prefix("set-proxy-v2-tlv-fmt(")
                    .is_some_and(|id| id.ends_with(')')) =>
            {
                words.next();
            }
            _ if is_open(word) => {
                open = true;
                known_bind = false;
            }
            _ => {
                if let Some(version) = word.strip_prefix("force-").and_then(option_version) {
                    versions.insert(version);
                    (min, max, forced) = (Some(version), Some(version), Some(version));
                    (min_open, max_open) = (false, false);
                    symbol.get_or_insert(word);
                } else if let Some(version) = word
                    .strip_prefix("no-")
                    .and_then(option_version)
                    .and_then(tls_version)
                {
                    excluded |= 1 << version;
                    symbol.get_or_insert(word);
                } else {
                    known_bind = false;
                }
            }
        }
    }
    let uses_default = tls_bind && curves.is_none() && default_used.is_some();
    if uses_default {
        if let Some(used) = default_used {
            *used |= known_bind;
        }
    }
    if uses_default && !known_bind || cert_list && (curves.is_some() || ecdhe.is_some()) {
        reader.missed("bind", line, "leaves the bind's TLS groups unresolved");
    }
    if let Some(curves) = curves {
        if let Some(ecdhe) = ecdhe {
            tls_groups::group_inventory(reader, ecdhe, "ecdhe", line);
        }
        if cert_list {
            tls_groups::group_inventory(reader, curves, "curves", line);
        } else {
            setting(reader, "curves", "curves", curves, line);
        }
    } else if let Some(ecdhe) = ecdhe {
        if uses_default || cert_list {
            tls_groups::group_inventory(reader, ecdhe, "ecdhe", line);
        } else {
            setting(reader, "curves", "ecdhe", ecdhe, line);
        }
    }
    if tls_bind && check_ssl {
        reader.tls("ssl", line);
        if symbol.is_some() {
            reader.tls("check-ssl", line);
        }
    }
    let Some(symbol) = symbol
        .or(check_ssl.then_some("check-ssl"))
        .or(tls_bind.then_some("ssl"))
    else {
        return;
    };
    let facts = if min_open || max_open || open {
        reader.missed(symbol, line, CHOSEN);
        if open {
            TlsVersions::Open(0)
        } else {
            let limits = TlsVersions::bounds(min.and_then(tls_version), max.and_then(tls_version));
            TlsVersions::Open(0).with_exclusions(limits.exclusions() | excluded)
        }
    } else if min.is_some() || max.is_some() || excluded != 0 {
        let limits = if let Some(version) = forced {
            TlsVersions::list([version])
        } else {
            TlsVersions::bounds(min.and_then(tls_version), max.and_then(tls_version))
        };
        limits.with_exclusions(excluded)
    } else {
        TlsVersions::Unseen
    };
    reader
        .tls_versions(symbol, line, facts)
        .versions
        .extend(versions);
}

/// Functions that a value goes through: `req.hdr(x),sha2(256),hex`.
fn functions(reader: &mut Reader, text: &str, line: u32) {
    let is_name = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut rest = text;
    while let Some(at) = rest.find(is_name) {
        let is_behind = rest[..at].ends_with(',');
        rest = &rest[at..];
        let end = rest.find(|c| !is_name(c)).unwrap_or(rest.len());
        let (name, behind) = rest.split_at(end);
        rest = behind;
        // The hash of a certificate.
        if matches!(name, "ssl_c_sha1" | "ssl_f_sha1" | "ssl_s_sha1") {
            reader.set(&names::algorithms("SHA-1").unwrap_or_default(), name, line);
        }
        if !is_behind {
            continue;
        }
        let given = behind.strip_prefix('(').unwrap_or_default();
        let given = given.split([',', ')']).next().unwrap_or_default().trim();
        let wanted = match name {
            "sha1" => "SHA-1".to_owned(),
            "sha2" if given.is_empty() => "SHA-256".to_owned(),
            "sha2" => format!("SHA-{given}"),
            "digest" | "jwt_verify" | "jwt_verify_cert" => given.to_owned(),
            "hmac" => format!("HMAC-{given}"),
            "aes_gcm_dec" | "aes_gcm_enc" => format!("AES-{given}-GCM"),
            "aes_cbc_dec" | "aes_cbc_enc" => format!("AES-{given}-CBC"),
            _ if name.starts_with("jwt_decrypt") => {
                reader.missed(name, line, super::meaning::KEYED);
                continue;
            }
            _ => continue,
        };
        match names::algorithms(&wanted) {
            Some(algorithms) => reader.set(&algorithms, name, line),
            // `txn.kind`, which holds what an earlier line put there.
            None if given.contains('.') || is_open(given) => reader.missed(name, line, CHOSEN),
            None => reader.missed(name, line, UNKNOWN),
        }
    }
}
