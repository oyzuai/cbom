//! Literal TLS and password settings in the HTTP Caddyfile.

use super::{
    lines,
    meaning::{names_any, Reader, BROKEN, CHOSEN, TOO_MUCH, UNKNOWN},
};
use crate::crypto::{checks::Checks, material, Cryptography, Evidence, MAX_NAME};
use std::{borrow::Cow, collections::BTreeSet};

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

#[derive(serde::Serialize, serde::Deserialize)]
pub(in crate::crypto) struct CaddyFiles {
    #[serde(with = "crate::wire::path")]
    file: String,
    pairs: Vec<Pair>,
    missed: usize,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Pair {
    #[serde(with = "crate::wire::path")]
    certificate: String,
    #[serde(with = "crate::wire::path")]
    key: String,
    line: u32,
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
    curves: Option<(u32, Vec<Word<'t>>)>,
    invalid_curves: bool,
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
    let mut pairs = Vec::new();
    read_file(reader, text, &mut pairs);
    let count = std::mem::replace(&mut reader.reason_limit, previous).map_or(0, |(_, count)| count);
    if !pairs.is_empty() {
        reader.into.caddy_files.push(CaddyFiles {
            file: reader.file.path.to_owned(),
            pairs,
            missed: count,
        });
    } else if count > MAX_REASONS {
        reader.missed_at(
            "",
            0,
            format!("has {} more unread settings", count - MAX_REASONS),
        );
    }
}

pub(in crate::crypto) fn finish(into: &mut Cryptography) {
    let files = std::mem::take(&mut into.caddy_files);
    if files.is_empty() {
        return;
    }
    let wanted: BTreeSet<_> = files
        .iter()
        .flat_map(|file| &file.pairs)
        .flat_map(|pair| [pair.certificate.as_str(), pair.key.as_str()])
        .collect();
    let (certificates, keys) = material::tls_files(into, &wanted);
    for file in files {
        let mut count = file.missed;
        for pair in file.pairs {
            if !certificates.contains(&pair.certificate) || !keys.contains(&pair.key) {
                count += 1;
                if count <= MAX_REASONS {
                    into.missed_at(
                        &format!("{}:{} (tls)", file.file, pair.line),
                        UNRESOLVED.into(),
                    );
                }
            }
        }
        if count > MAX_REASONS {
            into.missed_at(
                &file.file,
                format!("has {} more unread settings", count - MAX_REASONS).into(),
            );
        }
    }
}

fn read_file(reader: &mut Reader, text: &str, pairs: &mut Vec<Pair>) {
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
                Some(block) if block.scope == Scope::EmptyTls => {
                    reader.missed_at("tls", block.line, BROKEN);
                }
                Some(block) => {
                    if let Some((line, args)) = block.curves {
                        list(reader, "tls_curves", &args, line, false);
                    }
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
        if let Some(block) = blocks.last_mut().filter(|block| block.scope == Scope::Http) {
            match words.first().map(|word| &*word.text) {
                Some("tls_curves") if opens || words.len() == 1 => {
                    reader.missed_at("tls_curves", line, BROKEN);
                    block.curves = None;
                    block.invalid_curves = true;
                    if !opens {
                        continue;
                    }
                }
                Some("tls_curves") => {
                    if !block.invalid_curves {
                        block.curves = Some((line, words.split_off(1)));
                    }
                    continue;
                }
                Some(name) if name == "import" || variable(name) => block.curves = None,
                _ => {}
            }
        }
        let name = words.first().map_or("", |word| &*word.text);
        let args = words.get(1..).unwrap_or_default();
        if let Some(block) = blocks
            .last_mut()
            .filter(|block| block.scope == Scope::EmptyTls)
        {
            reader.tls("tls", block.line);
            block.scope = Scope::Tls;
        }
        let parent = blocks
            .last()
            .map(|block| (block.scope, &*block.name))
            .or_else(|| implicit_site.then_some((Scope::Site, "site")));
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
            (_, name) if variable(name) => {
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
                if words.iter().any(|word| variable(&word.text)) {
                    reader.missed_at("", line, CHOSEN);
                }
                if opens || !words.last().is_some_and(|word| word.text.ends_with(',')) {
                    implicit_site = !opens;
                }
                Scope::Site
            }
            (Some((scope, parent)), name) => {
                directive(reader, (scope, parent), name, args, line, opens, pairs)
            }
        };
        if opens {
            if blocks.len() == MAX_DEPTH {
                return reader.missed_at("", line, TOO_MUCH);
            }
            let name = match (parent, scope) {
                (None, Scope::Site) => Cow::Borrowed("site"),
                (None, Scope::Global) => Cow::Borrowed("global options"),
                (_, Scope::Declaration) => Cow::Borrowed("snippet or named route"),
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
                curves: None,
                invalid_curves: false,
            });
            saw_block = true;
        }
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
    (scope, parent): (Scope, &str),
    name: &str,
    args: &[Word<'_>],
    line: u32,
    opens: bool,
    pairs: &mut Vec<Pair>,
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
                    if let Some(pair) = pair(reader, arg, &args[1].text, line) {
                        pairs.push(pair);
                    } else {
                        reader.missed_at(name, line, UNRESOLVED);
                    }
                }
                _ => {
                    reader.missed_at(name, line, BROKEN);
                    return Scope::Deferred;
                }
            }
            Scope::Tls
        }
        (Scope::Http, "tls_curves") => Scope::Deferred,
        (Scope::Tls | Scope::Global, "key_type")
        | (Scope::Tls, "curves" | "ciphers" | "protocols") => {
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
        (Scope::Site | Scope::Handlers, "reverse_proxy" | "forward_auth" | "php_fastcgi") => {
            upstreams(reader, name, args, line);
            Scope::Proxy
        }
        (Scope::Proxy, "to") => {
            if args.is_empty() {
                reader.missed_at(name, line, BROKEN);
            } else {
                upstreams(reader, name, args, line);
            }
            Scope::Other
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
        (Scope::Http, "tls" | "tls_insecure_skip_verify") => {
            if opens || !args.is_empty() {
                reader.missed_at(name, line, BROKEN);
            } else if name == "tls" {
                reader.tls(name, line);
            } else {
                reader.checked(Checks::Off, name, line, Evidence::Config);
            }
            Scope::Other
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
        (Scope::Site | Scope::Handlers, name) if !name.starts_with('@') => {
            let ordinary = "abort bind copy_response copy_response_headers encode error file_server
                fs header intercept log log_append log_level log_name log_skip map method metrics
                push redir request_body request_header respond rewrite root templates
                timeouts tracing try_files uri vars";
            if !ordinary.split_ascii_whitespace().any(|known| name == known) {
                reader.missed_at(name, line, "uses a Caddy directive that is not read yet");
            }
            Scope::Other
        }
        (Scope::Global, name) => {
            let ordinary = "admin debug default_bind email events filesystem grace_period http_port
                https_port log metrics order persist_config servers shutdown_delay storage_check
                storage_clean_interval";
            if !ordinary.split_ascii_whitespace().any(|known| name == known) {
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

fn pair(reader: &mut Reader, certificate: &str, key: &str, line: u32) -> Option<Pair> {
    let file = reader.file.path;
    let (directory, _) = file.rsplit_once('/')?;
    let in_directory = |path: &str| {
        if path.starts_with('/')
            || path.contains([':', '\\', '!'])
            || path.chars().any(char::is_control)
        {
            return None;
        }
        let mut relative = path.split('/').filter(|part| !matches!(*part, "" | "."));
        let first = relative.next()?;
        let mut joined = format!("{directory}/{first}");
        if first == ".." {
            return None;
        }
        for part in relative {
            if part == ".." {
                return None;
            }
            joined.push('/');
            joined.push_str(part);
        }
        Some(joined)
    };
    if file.len() > MAX_NAME || certificate.len() > MAX_NAME || key.len() > MAX_NAME {
        return None;
    }
    let certificate = in_directory(certificate)?;
    let key = in_directory(key)?;
    reader
        .into
        .keep(certificate.len() + key.len() + file.len() + size_of::<Pair>())
        .then(|| Pair {
            certificate,
            key,
            line: reader.at(line),
        })
}

fn upstreams(reader: &mut Reader, name: &str, args: &[Word<'_>], line: u32) {
    if args
        .iter()
        .any(|arg| variable(&arg.text) || arg.text.starts_with('{'))
    {
        reader.missed_at(name, line, CHOSEN);
    }
    if args.iter().any(|arg| arg.text.starts_with("https://")) {
        reader.tls(name, line);
    }
}

fn list(reader: &mut Reader, name: &str, args: &[Word<'_>], line: u32, opens: bool) {
    let (known, supported, max) = match name {
        "key_type" => (name, KEYS, 1),
        "curves" | "tls_curves" => ("curves", CURVES, MAX_WORDS),
        "ciphers" => (name, CIPHERS, MAX_WORDS),
        _ => ("protocols", PROTOCOLS, 2),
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
    if args.iter().any(|word| !supported.contains(&&*word.text))
        || known == "protocols" && args.len() == 2 && args[0].text > args[1].text
    {
        return reader.missed_at(name, line, UNKNOWN);
    }
    if known == "protocols" {
        let min = &*args[0].text;
        let max = args.get(1).map_or("tls1.3", |word| &*word.text);
        let range = PROTOCOLS
            .iter()
            .copied()
            .filter(|version| *version >= min && *version <= max)
            .map(|version| &version[3..]);
        reader.tls(name, line).versions.extend(range);
        return;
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
