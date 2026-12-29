//! Literal TLS and password settings in the HTTP Caddyfile.

use super::{
    lines,
    meaning::{names_any, Reader, BROKEN, CHOSEN, TOO_MUCH, UNKNOWN},
};
use crate::crypto::{checks::Checks, material, Cryptography, Evidence, File};
use std::{borrow::Cow, collections::BTreeMap, path::Path};

const KEYS: &[&str] = &["ed25519", "p256", "p384", "rsa2048", "rsa4096"];
const CURVES: &[&str] = &[
    "x25519mlkem768",
    "x25519",
    "secp256r1",
    "secp384r1",
    "secp521r1",
];
const PROTOCOLS: &[&str] = &["tls1.2", "tls1.3"];
const CIPHERS: &[&str] = &[
    "TLS_AES_128_GCM_SHA256",
    "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
    "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
];
const MAX_DEPTH: usize = 200;
const MAX_WORDS: usize = 4096;
const MAX_REASONS: usize = 16;
const UNRESOLVED: &str = "names certificate files that were not resolved";

#[derive(Default)]
pub(in crate::crypto) struct CertificateFiles {
    read: BTreeMap<String, Option<material::PemIdentity>>,
    pending: Vec<(String, [String; 2])>,
}

fn disk_path(path: &Path) -> Option<String> {
    let text = path.to_str()?;
    if !path.is_absolute() {
        return None;
    }
    // The ordinary and verbatim Windows paths agree for ordinary file names.
    if cfg!(windows)
        && path.components().any(|part| {
            let std::path::Component::Normal(part) = part else {
                return false;
            };
            let part = part.to_str().unwrap_or_default();
            let stem = part.split('.').next().unwrap_or_default().trim_end();
            let stem = stem.to_ascii_uppercase();
            part.ends_with([' ', '.'])
                || part.contains(':')
                || matches!(
                    stem.as_str(),
                    "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
                )
                || stem
                    .strip_prefix("COM")
                    .or_else(|| stem.strip_prefix("LPT"))
                    .is_some_and(|n| {
                        matches!(
                            n,
                            "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
                        )
                    })
        })
    {
        return None;
    }
    Some(if cfg!(windows) {
        crate::windows_path_text(text)
    } else {
        text.to_owned()
    })
}

impl CertificateFiles {
    pub(in crate::crypto) fn remember(into: &mut Cryptography, file: &File) {
        let path = file.budget.disk_file.borrow();
        let Some(path) = path.as_deref() else {
            return;
        };
        let Some(identity) = material::pem_identity(file) else {
            return;
        };
        let Some(path) = disk_path(path) else {
            return;
        };
        let size = path.len() + size_of::<material::PemIdentity>() + 64;
        if into.caddy_files.read.len() < material::MAX_KEYS && into.has_room(size) {
            into.keep(size);
            into.caddy_files
                .read
                .entry(path)
                .and_modify(|saved| *saved = None)
                .or_insert(Some(identity));
        }
    }

    pub(in crate::crypto) fn finish(into: &mut Cryptography) {
        use material::PemIdentity::{Certificate, PrivateKey};
        let files = std::mem::take(&mut into.caddy_files);
        for (place, [cert, key]) in files.pending {
            let found = |path: &str| files.read.get(path).and_then(Option::as_ref);
            if !matches!((found(&cert), found(&key)), (Some(Certificate(cert)), Some(PrivateKey(key))) if cert == key)
            {
                into.missed_at(&place, UNRESOLVED.into());
            }
        }
    }

    fn check(reader: &mut Reader, [cert, key]: [&str; 2], line: u32) {
        if reader.depth != 0 || reader.file.budget.disk_file.borrow().is_none() {
            return reader.missed_at("tls", line, UNRESOLVED);
        }
        let (Some(cert), Some(key)) = (disk_path(Path::new(cert)), disk_path(Path::new(key)))
        else {
            return reader.missed_at("tls", line, UNRESOLVED);
        };
        let place = reader.reason_place("tls", line);
        let size = place.len() + cert.len() + key.len() + size_of::<[String; 3]>();
        if !reader.into.has_room(size) {
            return reader.missed_at("tls", line, UNRESOLVED);
        }
        if reader.reserve_reason() {
            reader.into.keep(size);
            reader.into.caddy_files.pending.push((place, [cert, key]));
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope {
    Global,
    Site,
    Handlers,
    Proxy,
    Http,
    Tls,
    EmptyTls,
    Accounts(Password),
    Ech,
    Pki,
    Ca,
    CaKeyPair,
    Other,
    Declaration,
    Deferred,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Password {
    Bcrypt,
    Argon2id,
}

struct Block<'t> {
    name: Cow<'t, str>,
    line: u32,
    scope: Scope,
    transport: Transport<'t>,
    protocols: Protocols,
    proxy: Option<(&'static str, u32)>,
    upstreams: Vec<(&'static str, u32)>,
    opaque_transport: bool,
}

#[derive(Default)]
struct Transport<'t> {
    curves: Option<(u32, Vec<Word<'t>>)>,
    tls: Option<u32>,
    skip_verify: Option<u32>,
    invalid: bool,
}

impl Transport<'_> {
    fn tell(self, reader: &mut Reader) {
        if self.invalid {
            return;
        }
        if let Some(line) = self.tls {
            reader.tls("tls", line);
        }
        if let Some(line) = self.skip_verify {
            reader.checked(
                Checks::Off,
                "tls_insecure_skip_verify",
                line,
                Evidence::Config,
            );
        }
        if let Some((line, args)) = self.curves {
            list(reader, "tls_curves", &args, line, false);
        }
    }
}

struct Protocols {
    min: Option<usize>,
    max: Option<usize>,
    line: Option<u32>,
    invalid: bool,
}

impl Default for Protocols {
    fn default() -> Self {
        Self {
            min: Some(0),
            max: Some(PROTOCOLS.len() - 1),
            line: None,
            invalid: false,
        }
    }
}

impl Protocols {
    fn defer(&mut self) {
        self.min = None;
        self.max = None;
        self.line = None;
    }

    fn set(&mut self, reader: &mut Reader, args: &[Word<'_>], line: u32, opens: bool) {
        if opens || !(1..=2).contains(&args.len()) {
            self.invalid = true;
            return reader.missed_at("protocols", line, BROKEN);
        }
        if args.iter().any(|arg| arg.text.contains('{')) {
            self.defer();
            return reader.missed_at("protocols", line, CHOSEN);
        }
        let index = |word: &Word<'_>| PROTOCOLS.iter().position(|known| word.text == *known);
        let min = index(&args[0]);
        let max = args.get(1).and_then(index);
        if min.is_none() || args.len() == 2 && max.is_none() {
            self.invalid = true;
            return reader.missed_at("protocols", line, UNKNOWN);
        }
        self.min = min;
        self.max = max.or(self.max);
        self.line = Some(line);
    }

    fn tell(self, reader: &mut Reader) {
        let Some(line) = self.line.filter(|_| !self.invalid) else {
            return;
        };
        let (Some(min), Some(max)) = (self.min, self.max) else {
            return reader.missed_at("protocols", line, CHOSEN);
        };
        if min > max {
            return reader.missed_at("protocols", line, BROKEN);
        }
        reader
            .tls("protocols", line)
            .versions
            .extend(PROTOCOLS[min..=max].iter().map(|version| &version[3..]));
    }
}

struct Https {
    known: bool,
    http_port: Option<u16>,
    https_port: Option<u16>,
    site_lines: Vec<u32>,
    has_tls: bool,
}

impl Https {
    fn new() -> Self {
        Self {
            known: true,
            http_port: Some(80),
            https_port: Some(443),
            site_lines: Vec::new(),
            has_tls: false,
        }
    }

    fn global(
        &mut self,
        reader: &mut Reader,
        name: &str,
        args: &[Word<'_>],
        line: u32,
        opens: bool,
    ) {
        let valid = !opens && !args.is_empty();
        let valid = match name {
            "http_port" | "https_port" => {
                let port = match args {
                    [port] if valid => port.text.parse().ok(),
                    _ => None,
                };
                if name == "http_port" {
                    self.http_port = port;
                } else {
                    self.https_port = port;
                }
                port.is_some()
            }
            _ => {
                let valid = valid
                    && args.iter().all(|word| {
                        matches!(
                            &*word.text,
                            "off" | "disable_certs" | "disable_redirects" | "ignore_loaded_certs"
                        )
                    });
                self.known = valid;
                valid
            }
        };
        if !valid {
            reader.missed_at(
                name,
                line,
                if args.iter().any(|word| variable(&word.text)) {
                    CHOSEN
                } else {
                    UNKNOWN
                },
            );
        }
    }

    fn addresses(&mut self, reader: &mut Reader, words: &[Word<'_>], line: u32) {
        let mut tls = false;
        for address in words.iter().flat_map(|word| word.text.split(',')) {
            if address.is_empty() {
                continue;
            }
            match self.address(address) {
                Ok(value) => tls |= value,
                Err(reason) => reader.missed_at("site address", line, reason),
            }
        }
        if tls {
            self.site_lines.push(line);
        }
    }

    fn address(&self, address: &str) -> Result<bool, &'static str> {
        if address.contains(['{', '}']) {
            return Err(CHOSEN);
        }
        let (scheme, address) = address.split_once("://").unwrap_or(("", address));
        if !matches!(scheme, "" | "https" | "http") {
            return Err(UNKNOWN);
        }
        let authority = address.split('/').next().unwrap_or_default();
        let (host, port) = if let Some(ip) = authority.strip_prefix('[') {
            let (host, tail) = ip.split_once(']').ok_or(BROKEN)?;
            let port = if tail.is_empty() {
                ""
            } else {
                tail.strip_prefix(':').ok_or(BROKEN)?
            };
            (host, port)
        } else if authority.parse::<std::net::IpAddr>().is_ok() {
            (authority, "")
        } else {
            authority.rsplit_once(':').unwrap_or((authority, ""))
        };
        let port = if port.is_empty() {
            None
        } else {
            Some(port.parse::<u16>().map_err(|_| BROKEN)?)
        };
        match scheme {
            "http" => {
                if port
                    .or(self.http_port)
                    .zip(self.https_port)
                    .is_some_and(|(port, https)| port == https)
                {
                    return Err(BROKEN);
                }
                return Ok(false);
            }
            "https" => match port.or(self.https_port).zip(self.http_port) {
                Some((port, http)) if port == http => return Err(BROKEN),
                None => return Err(CHOSEN),
                _ => {}
            },
            _ => {}
        }
        let qualifies = !host.is_empty()
            && (host.parse::<std::net::IpAddr>().is_ok()
                || host
                    .strip_prefix("*.")
                    .unwrap_or(host)
                    .chars()
                    .all(|ch| ch.is_alphanumeric() || ".-_".contains(ch)));
        Ok(
            scheme == "https" && (qualifies || host.is_empty() || port.is_some())
                || host.is_empty() && port.is_some() && port == self.https_port
                || self.known && qualifies && self.http_port.is_some() && port != self.http_port,
        )
    }

    fn finish_site(&mut self, reader: &mut Reader) {
        if !self.has_tls {
            for &line in &self.site_lines {
                reader.tls("site address", line);
            }
        }
        self.site_lines.clear();
        self.has_tls = false;
    }
}

struct Word<'t> {
    text: Cow<'t, str>,
    bare: bool,
}

impl Word<'_> {
    fn brace(&self) -> bool {
        self.bare && matches!(&*self.text, "{" | "}")
    }
}

struct Rows<'t> {
    rest: &'t str,
    line: u32,
}

impl<'t> Rows<'t> {
    /// Quotes, heredocs and a trailing unescaped backslash carry a row across
    /// line ends. Only a bare brace at a token boundary can delimit a block.
    fn next(&mut self, row: &mut Vec<Word<'t>>) -> Result<Option<u32>, (u32, &'static str)> {
        row.clear();
        let mut start = self.line;
        while let Some(letter) = self.rest.chars().next() {
            if letter == '\n' {
                self.rest = &self.rest[1..];
                self.line += 1;
                if !row.is_empty() {
                    return Ok(Some(start));
                }
            } else if letter.is_whitespace() {
                self.rest = &self.rest[letter.len_utf8()..];
            } else if letter == '#' {
                self.rest = self.rest.find('\n').map_or("", |at| &self.rest[at..]);
            } else if let Some(rest) = self.rest.strip_prefix("\\\n") {
                self.rest = rest;
                self.line += 1;
            } else {
                if row.is_empty() {
                    start = self.line;
                }
                if row.len() == MAX_WORDS {
                    return Err((start, TOO_MUCH));
                }
                let line = self.line;
                let word = self.word(letter).ok_or((line, BROKEN))?;
                row.push(word);
            }
        }
        Ok((!row.is_empty()).then_some(start))
    }

    fn word(&mut self, first: char) -> Option<Word<'t>> {
        if matches!(first, '"' | '`') {
            let inner = &self.rest[1..];
            let mut chars = inner.char_indices();
            let mut stripped = String::new();
            let mut from = 0;
            while let Some((at, letter)) = chars.next() {
                if letter == first {
                    self.rest = &inner[at + 1..];
                    let text = if from == 0 {
                        Cow::Borrowed(&inner[..at])
                    } else {
                        stripped.push_str(&inner[from..at]);
                        Cow::Owned(stripped)
                    };
                    return Some(Word { text, bare: false });
                }
                if first == '"' && letter == '\\' {
                    match chars.clone().next() {
                        Some((quote, '"')) => {
                            stripped.push_str(&inner[from..at]);
                            stripped.push('"');
                            from = quote + 1;
                            chars.next();
                        }
                        Some((_, '\\')) => {
                            chars.next();
                        }
                        _ => {}
                    }
                }
                self.line += u32::from(letter == '\n');
            }
            return None;
        }

        if self.rest.starts_with("<<") {
            let end = self.rest.find([' ', '\n']).unwrap_or(self.rest.len());
            let (word, rest) = self.rest.split_at(end);
            self.rest = rest;
            let word = if word.contains('\r') {
                Cow::Owned(word.replace('\r', ""))
            } else {
                Cow::Borrowed(word)
            };
            if let Some(body) = rest.strip_prefix('\n') {
                let marker = &word[2..];
                if marker.is_empty()
                    || !marker
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
                {
                    return None;
                }
                return self.heredoc(marker, body);
            }
            return Some(Word {
                text: word,
                bare: true,
            });
        }

        let mut end = self.rest.len();
        let mut chars = self.rest.char_indices();
        while let Some((at, letter)) = chars.next() {
            if letter.is_whitespace() {
                end = at;
                break;
            }
            if letter == '\\' {
                match chars.clone().next() {
                    Some((_, '\n')) => {
                        end = at;
                        break;
                    }
                    Some((_, '\\')) => {
                        chars.next();
                    }
                    _ => {}
                }
            }
        }
        let (word, rest) = self.rest.split_at(end);
        self.rest = rest;
        let text = if word.starts_with("\\<<") {
            &word[1..]
        } else {
            word
        };
        Some(Word {
            text: Cow::Borrowed(text),
            bare: text == word,
        })
    }

    fn heredoc(&mut self, marker: &str, body: &'t str) -> Option<Word<'t>> {
        self.line += 1;
        let mut at = 0;
        for line in body.split_inclusive('\n') {
            let trimmed = line.trim_start_matches([' ', '\t']);
            if trimmed
                .strip_prefix(marker)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(char::is_whitespace))
            {
                let indent = line.len() - trimmed.len();
                self.rest = &body[at + indent + marker.len()..];
                let text = body[..at].strip_suffix('\n').unwrap_or(&body[..at]);
                let text = if indent == 0 {
                    Cow::Borrowed(text)
                } else {
                    let prefix = &line[..indent];
                    let mut stripped = String::with_capacity(text.len());
                    for (index, line) in text.split('\n').enumerate() {
                        if index != 0 {
                            stripped.push('\n');
                        }
                        if !line.is_empty() {
                            stripped.push_str(line.strip_prefix(prefix)?);
                        }
                    }
                    Cow::Owned(stripped)
                };
                return Some(Word { text, bare: false });
            }
            at += line.len();
            self.line += 1;
        }
        None
    }
}

pub(super) fn read(reader: &mut Reader, text: &str) {
    let previous = reader.reason_limit.replace((MAX_REASONS, 0));
    read_file(reader, text);
    let count = std::mem::replace(&mut reader.reason_limit, previous).map_or(0, |(_, count)| count);
    if count > MAX_REASONS {
        reader.missed_at(
            "",
            0,
            format!("has {} more unread settings", count - MAX_REASONS),
        );
    }
}

fn read_file(reader: &mut Reader, text: &str) {
    if reader.file.budget.spend(text.len()).is_none() {
        return reader.missed_at("", 1, TOO_MUCH);
    }
    let mut rows = Rows {
        rest: text.trim_start_matches('\u{feff}'),
        line: 1,
    };
    let mut words = Vec::new();
    let mut blocks: Vec<Block<'_>> = Vec::new();
    let mut implicit_site = false;
    let mut saw_block = false;
    let mut https = Https::new();
    loop {
        let line = match rows.next(&mut words) {
            Ok(Some(line)) => line,
            Ok(None) => break,
            Err((line, reason)) => return reader.missed_at("", line, reason),
        };
        let opens = words
            .last()
            .is_some_and(|word| word.brace() && word.text == "{");
        if words.len() == 1 && words[0].brace() && words[0].text == "}" {
            match blocks.pop() {
                Some(block) if block.scope == Scope::Site => {
                    https.finish_site(reader);
                }
                Some(block) if block.scope == Scope::EmptyTls => {
                    reader.missed_at("tls", block.line, BROKEN);
                }
                Some(block) if block.scope == Scope::Http => {
                    if let Some(proxy) = blocks
                        .last_mut()
                        .filter(|block| block.scope == Scope::Proxy)
                    {
                        proxy.transport = block.transport;
                        proxy.proxy = block.proxy;
                    }
                }
                Some(block) => {
                    if let Some((name, line)) = block.proxy {
                        reader.tls(name, line);
                    }
                    for (name, line) in block.upstreams {
                        if block.opaque_transport {
                            reader.missed_at(name, line, "leaves the upstream TLS transport open");
                        } else {
                            reader.tls(name, line);
                        }
                    }
                    block.transport.tell(reader);
                    block.protocols.tell(reader);
                }
                None => reader.missed_at("", line, BROKEN),
            }
            continue;
        }
        if words[..words.len() - usize::from(opens)]
            .iter()
            .any(Word::brace)
        {
            reader.missed_at("", line, BROKEN);
            continue;
        }
        if opens {
            words.pop();
        }
        if let Some(transport) = blocks
            .last_mut()
            .filter(|block| block.scope == Scope::Http)
            .map(|block| &mut block.transport)
        {
            match words.first().map(|word| &*word.text) {
                Some(name @ ("tls" | "tls_insecure_skip_verify" | "tls_curves"))
                    if opens || (name == "tls_curves") == (words.len() == 1) =>
                {
                    reader.missed_at(name, line, BROKEN);
                    transport.invalid = true;
                    if !opens {
                        continue;
                    }
                }
                Some("tls") => transport.tls = Some(line),
                Some("tls_insecure_skip_verify") => transport.skip_verify = Some(line),
                Some("tls_curves") => {
                    transport.curves = Some((line, words.split_off(1)));
                    continue;
                }
                Some(name) if name == "import" || variable(name) => {
                    *transport = Transport {
                        invalid: transport.invalid,
                        ..Transport::default()
                    };
                }
                _ => {}
            }
        }
        let name = words.first().map_or("", |word| &*word.text);
        let args = words.get(1..).unwrap_or_default();
        if let Some(proxy) = blocks
            .last_mut()
            .filter(|block| block.scope == Scope::Proxy)
        {
            if matches!(name, "transport" | "import") || variable(name) {
                proxy.transport = Transport::default();
            }
        }
        if let Some(block) = blocks
            .last_mut()
            .filter(|block| block.scope == Scope::EmptyTls)
        {
            reader.tls("tls", block.line);
            block.scope = Scope::Tls;
        }
        if let Some(block) = blocks.last_mut().filter(|block| block.scope == Scope::Tls) {
            if name == "protocols" {
                block.protocols.set(reader, args, line, opens);
                if !opens {
                    continue;
                }
            } else if name == "import" || variable(name) {
                block.protocols.defer();
            }
        }
        if let Some(block) = blocks.last_mut() {
            match (block.scope, name) {
                (Scope::Http, "forward_proxy_url") if !opens => {
                    block.proxy = proxy_url(reader, "forward_proxy_url", args, line, opens);
                    continue;
                }
                (Scope::Http, "network_proxy") if !opens => {
                    block.proxy = match args {
                        [module, args @ ..] if module.text == "url" => {
                            proxy_url(reader, "network_proxy", args, line, false)
                        }
                        [module] if module.text == "none" => None,
                        _ => {
                            reader.missed_at(name, line, UNKNOWN);
                            None
                        }
                    };
                    continue;
                }
                (Scope::Http, "network_proxy" | "forward_proxy_url" | "import") => {
                    block.proxy = None
                }
                (Scope::Http, name) if variable(name) => block.proxy = None,
                (Scope::Proxy, "to") if !opens => {
                    if args.is_empty() {
                        reader.missed_at(name, line, BROKEN);
                    } else if https_upstream(reader, name, args, line) {
                        block.upstreams.push(("to", line));
                    }
                    continue;
                }
                (Scope::Proxy, "transport") => {
                    block.opaque_transport = args.first().is_none_or(|word| word.text != "http");
                    block.proxy = None;
                }
                (Scope::Proxy, "import") => block.opaque_transport = true,
                (Scope::Proxy, name) if variable(name) => block.opaque_transport = true,
                _ => {}
            }
        }
        let parent = blocks
            .last()
            .map(|block| (block.scope, &*block.name))
            .or_else(|| implicit_site.then_some((Scope::Site, "site")));
        let mut upstreams = Vec::new();
        let scope = match (parent, name) {
            (_, "import") => {
                reader.missed_at(
                    "import",
                    line,
                    "takes Caddy settings from an unresolved import",
                );
                Scope::Deferred
            }
            (Some((Scope::Declaration, _)), name) => {
                if names_any(name)
                    || matches!(
                        name,
                        "tls" | "basic_auth" | "basicauth" | "invoke" | "acme_server"
                    )
                    || args.iter().any(|word| word.text.starts_with("https://"))
                {
                    reader.missed_at(
                        "snippet or named route",
                        line,
                        "leaves settings in a Caddy declaration to be resolved at its use",
                    );
                }
                Scope::Declaration
            }
            (Some((Scope::Deferred, _)), _) => Scope::Deferred,
            (Some(_), name) if variable(name) => {
                reader.missed_at("", line, CHOSEN);
                Scope::Deferred
            }
            (None, "") if !saw_block => Scope::Global,
            (None, "") => {
                reader.missed_at("", line, BROKEN);
                Scope::Deferred
            }
            (None, name)
                if opens
                    && name.ends_with(')')
                    && (name.starts_with('(') || name.starts_with("&(")) =>
            {
                Scope::Declaration
            }
            (None, _) => {
                https.addresses(reader, &words, line);
                if opens || !words.last().is_some_and(|word| word.text.ends_with(',')) {
                    implicit_site = !opens;
                }
                Scope::Site
            }
            (Some((Scope::Global, _)), "auto_https" | "http_port" | "https_port") => {
                https.global(reader, name, args, line, opens);
                Scope::Other
            }
            (
                Some((Scope::Site | Scope::Handlers, _)),
                "reverse_proxy" | "forward_auth" | "php_fastcgi",
            ) => {
                if https_upstream(reader, name, args, line) {
                    let symbol = match name {
                        "forward_auth" => "forward_auth",
                        "php_fastcgi" => "php_fastcgi",
                        _ => "reverse_proxy",
                    };
                    if opens {
                        upstreams.push((symbol, line));
                    } else {
                        reader.tls(symbol, line);
                    }
                }
                Scope::Proxy
            }
            (Some((scope, parent)), name) => {
                if scope == Scope::Site && name == "tls" {
                    https.has_tls = true;
                }
                directive(reader, scope, parent, name, args, line, opens)
            }
        };
        if opens {
            if blocks.len() == MAX_DEPTH {
                return reader.missed_at("", line, TOO_MUCH);
            }
            let name = match (parent, scope) {
                (_, Scope::Declaration) => Cow::Borrowed("snippet or named route"),
                (None, Scope::Site) => Cow::Borrowed("site"),
                (None, Scope::Global) => Cow::Borrowed("global options"),
                (Some((Scope::Accounts(_), _)), _) => Cow::Borrowed("basic_auth"),
                _ => words
                    .drain(..usize::from(!words.is_empty()))
                    .next()
                    .map_or(Cow::Borrowed(""), |word| word.text),
            };
            blocks.push(Block {
                name,
                line,
                scope,
                transport: Transport::default(),
                protocols: Protocols::default(),
                proxy: None,
                upstreams,
                opaque_transport: false,
            });
            saw_block = true;
        }
    }
    if implicit_site {
        https.finish_site(reader);
    }
    for block in blocks {
        reader.missed_at(&block.name, block.line, BROKEN);
    }
}

fn variable(word: &str) -> bool {
    word.contains("{$") || word.contains("{args[") || word.contains("{args.")
}

fn directive(
    reader: &mut Reader,
    scope: Scope,
    parent: &str,
    name: &str,
    args: &[Word<'_>],
    line: u32,
    opens: bool,
) -> Scope {
    let arg = args.first().map_or("", |arg| &*arg.text);
    match (scope, name) {
        (Scope::Site, "tls") => {
            match args.len() {
                _ if args
                    .iter()
                    .any(|word| variable(&word.text) || word.text.contains('{')) =>
                {
                    reader.missed_at(name, line, CHOSEN);
                    return Scope::Deferred;
                }
                0 if opens => return Scope::EmptyTls,
                1 if matches!(arg, "internal" | "force_automate") || arg.contains('@') => {
                    reader.tls(name, line);
                }
                2 if args.iter().all(|word| !word.text.is_empty()) => {
                    reader.tls(name, line);
                    CertificateFiles::check(reader, [arg, &args[1].text], line);
                }
                _ => {
                    reader.missed_at(name, line, BROKEN);
                    return Scope::Deferred;
                }
            }
            Scope::Tls
        }
        (Scope::Http, "tls" | "tls_insecure_skip_verify" | "tls_curves")
        | (Scope::Tls, "protocols") => Scope::Deferred,
        (Scope::Tls | Scope::Global, "key_type") | (Scope::Tls, "curves" | "ciphers") => {
            list(reader, name, args, line, opens);
            Scope::Other
        }
        (Scope::Tls, "client_auth") => {
            reader.missed_at(
                name,
                line,
                "sets a client certificate policy that is not read yet",
            );
            Scope::Deferred
        }
        (Scope::Tls, _) | (Scope::Other, "listener_wrappers" | "strict_sni_host")
            if scope == Scope::Tls || parent == "servers" =>
        {
            go_curves(reader, name, args, line);
            reader.missed_at(name, line, "sets a Caddy TLS option that is not read yet");
            Scope::Deferred
        }
        (Scope::Site | Scope::Handlers, "handle" | "handle_path" | "handle_errors" | "route")
        | (Scope::Proxy, "handle_response") => Scope::Handlers,
        (Scope::Other, "handle_response") if parent == "intercept" => Scope::Handlers,
        (Scope::Site | Scope::Handlers, "invoke") => {
            reader.missed_at(
                name,
                line,
                "takes Caddy settings from an unresolved named route",
            );
            Scope::Deferred
        }
        (Scope::Site | Scope::Handlers, "acme_server") => {
            reader.missed_at(
                name,
                line,
                "sets a Caddy certificate authority that is not read yet",
            );
            Scope::Deferred
        }
        (Scope::Proxy, "to") => {
            reader.missed_at(name, line, BROKEN);
            Scope::Deferred
        }
        (Scope::Proxy, "transport") => match arg {
            "http" => Scope::Http,
            "fastcgi" => Scope::Other,
            _ => {
                reader.missed_at(name, line, UNKNOWN);
                Scope::Deferred
            }
        },
        (Scope::Proxy, "dynamic") => {
            reader.missed_at(name, line, "takes Caddy upstream addresses from a module");
            Scope::Deferred
        }
        (Scope::Http, name) if name.starts_with("tls_") || name == "network_proxy" => {
            reader.missed_at(name, line, "sets a Caddy TLS option that is not read yet");
            Scope::Deferred
        }
        (Scope::Site | Scope::Handlers, "basic_auth" | "basicauth") => {
            let args = if arg == "*" || arg.starts_with(['@', '/']) {
                &args[1..]
            } else {
                args
            };
            let algorithm = args.first().map_or("bcrypt", |arg| &*arg.text);
            match (opens && args.len() <= 2, algorithm) {
                (true, "bcrypt") => Scope::Accounts(Password::Bcrypt),
                (true, "argon2id") => Scope::Accounts(Password::Argon2id),
                _ => {
                    reader.missed_at(
                        "basic_auth",
                        line,
                        if variable(algorithm) { CHOSEN } else { UNKNOWN },
                    );
                    Scope::Deferred
                }
            }
        }
        (Scope::Accounts(algorithm), _) => {
            let matches = matches!(
                (
                    algorithm,
                    arg.strip_prefix('$').and_then(|hash| hash.split_once('$'))
                ),
                (Password::Bcrypt, Some(("2" | "2a" | "2b" | "2x" | "2y", _)))
                    | (Password::Argon2id, Some(("argon2id", _)))
            );
            if name.is_empty()
                || args.len() != 1
                || opens
                || !matches
                || !reader.password_hash(arg, "basic_auth", line)
            {
                let reason = if variable(arg) { CHOSEN } else { UNKNOWN };
                reader.missed_at("basic_auth", line, reason);
            }
            Scope::Deferred
        }
        (Scope::Global, "ech") => {
            if args.is_empty() || args.iter().any(|word| word.text.is_empty()) {
                reader.missed_at(name, line, BROKEN);
            } else if args.iter().any(|word| variable(&word.text)) {
                reader.missed_at(name, line, CHOSEN);
            } else {
                reader.tls("ech", line);
                if let Some(hpke) = crate::crypto::algorithms::named("HPKE") {
                    reader.set(&[hpke], "ech", line);
                }
            }
            Scope::Ech
        }
        (Scope::Ech, _) => {
            reader.missed_at(
                "ech",
                line,
                "uses an ECH publication option that is not read yet",
            );
            Scope::Deferred
        }
        (Scope::Global, "pki") if opens && args.is_empty() => Scope::Pki,
        (Scope::Pki, "ca") if args.len() <= 1 => {
            if variable(arg) {
                reader.missed_at("pki ca", line, CHOSEN);
                return Scope::Deferred;
            }
            reader.tls("pki ca (certificate authority)", line);
            Scope::Ca
        }
        (Scope::Ca, "root" | "intermediate") if opens && args.is_empty() => {
            reader.missed_at(name, line, UNRESOLVED);
            Scope::CaKeyPair
        }
        (
            Scope::Ca,
            "name"
            | "root_cn"
            | "intermediate_cn"
            | "intermediate_lifetime"
            | "maintenance_interval"
            | "renewal_window_ratio",
        )
        | (Scope::CaKeyPair, "cert" | "key" | "format")
            if !opens && args.len() == 1 =>
        {
            Scope::Other
        }
        (Scope::Pki | Scope::Ca | Scope::CaKeyPair, _) => {
            reader.missed_at(
                "pki",
                line,
                "uses an unrecognized certificate authority option",
            );
            Scope::Deferred
        }
        (Scope::Site | Scope::Handlers, name) if !name.starts_with('@') => {
            let ordinary = "abort bind copy_response copy_response_headers encode error file_server
                fs header intercept log log_append log_level log_name log_skip map method metrics
                push redir request_body request_header respond rewrite root templates
                timeouts tracing try_files uri vars";
            if !ordinary.split_ascii_whitespace().any(|known| name == known) {
                go_curves(reader, name, args, line);
                reader.missed_at(name, line, "uses a Caddy directive that is not read yet");
            }
            Scope::Other
        }
        (Scope::Global, name) => {
            let ordinary = "admin debug default_bind email events filesystem grace_period http_port
                https_port log metrics order persist_config servers shutdown_delay storage_check
                storage_clean_interval";
            if !ordinary.split_ascii_whitespace().any(|known| name == known) {
                go_curves(reader, name, args, line);
                reader.missed_at(
                    name,
                    line,
                    "uses a Caddy global option that is not read yet",
                );
            }
            Scope::Other
        }
        (_, name) if !name.starts_with('@') && names_any(name) => {
            reader.missed_at(name, line, UNKNOWN);
            Scope::Other
        }
        _ => Scope::Other,
    }
}

fn go_curves(reader: &mut Reader, name: &str, args: &[Word<'_>], line: u32) {
    let value = args
        .iter()
        .map(|word| &*word.text)
        .collect::<Vec<_>>()
        .join(" ");
    reader.go_curves(name, &value, name, line);
}

fn proxy_url(
    reader: &mut Reader,
    name: &'static str,
    args: &[Word<'_>],
    line: u32,
    opens: bool,
) -> Option<(&'static str, u32)> {
    if opens || args.len() != 1 {
        reader.missed_at(name, line, BROKEN);
        return None;
    }
    https_upstream(reader, name, args, line).then_some((name, line))
}

fn https_upstream(reader: &mut Reader, name: &str, args: &[Word<'_>], line: u32) -> bool {
    if args.iter().any(|arg| arg.text.contains('{')) {
        reader.missed_at(name, line, CHOSEN);
        return false;
    }
    args.iter().any(|arg| arg.text.starts_with("https://"))
}

fn list(reader: &mut Reader, name: &str, args: &[Word<'_>], line: u32, opens: bool) {
    let (known, supported, max) = match name {
        "key_type" => (name, KEYS, 1),
        "curves" | "tls_curves" => ("curves", CURVES, MAX_WORDS),
        _ => (name, CIPHERS, MAX_WORDS),
    };
    if opens || args.is_empty() || args.len() > max {
        return reader.missed_at(name, line, BROKEN);
    }
    if args
        .iter()
        .any(|word| variable(&word.text) || word.text.contains('{'))
    {
        return reader.missed_at(name, line, CHOSEN);
    }
    if args.iter().any(|word| !supported.contains(&&*word.text)) {
        return reader.missed_at(name, line, UNKNOWN);
    }
    let words: Vec<_> = args
        .iter()
        .map(|word| &*word.text)
        .filter(|word| known != "ciphers" || word.contains("_WITH_"))
        .collect();
    if words.len() != args.len() {
        reader.missed_at(
            name,
            line,
            "names cipher suites that cannot be configured here",
        );
    }
    if !words.is_empty() {
        lines::tls_setting(reader, known, name, &words.join(" "), line);
    }
}
