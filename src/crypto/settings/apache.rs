//! The settings of Apache: a name and values in each line, and groups that look
//! like XML.

use super::{
    super::{
        checks::{Checks, MAYBE},
        tls_version, Evidence, TlsVersions,
    },
    lines::{joined, variables},
    meaning::{
        alone, is_open, low, names_any, switch, CipherList, Reader, Setting, CHOSEN, KEYED, LEFT,
        MAX_BLOCKS, OPEN, OPEN_NAMED, TOO_MUCH, UNKNOWN,
    },
    names::{self, Algorithms},
    template::{BRANCH_END, BRANCH_START, TEMPLATE_OUTPUT},
    tls_groups,
};
use std::borrow::Cow;

/// Whether a text is one, by its groups or by names that no other program has.
/// Where its path says so too, including others is enough.
pub(super) fn is_apache(text: &str, is_named: bool) -> bool {
    const STARTS: &[&str] = &[
        "<directory",
        "<elseif",
        "<files",
        "<if",
        "<ifdefine",
        "<ifmodule",
        "<limit",
        "<location",
        "<macro",
        "<mdomain",
        "<mdomainset",
        "<proxy",
        "<virtualhost",
        "authdigestalgorithm",
        "authldapurl",
        "authtype",
        "gnutlsenable",
        "gnutlspriorities",
        "loadmodule",
        "mdomain",
        "mdprivatekeys",
        "nssciphersuite",
        "nssengine",
        "nssprotocol",
        "requestheader",
        "rewritecond",
        "secrule",
        "serverroot",
        "sessioncryptopassphrase",
        "sslcertificatefile",
        "sslciphersuite",
        "sslengine",
        "sslopensslconfcmd",
        "sslprotocol",
        "sslproxyciphersuite",
        "sslproxyengine",
        "sslproxyprotocol",
        "tlsengine",
        "tlsprotocol",
    ];
    text.lines().any(|line| {
        let mut words = line.split_ascii_whitespace();
        let word = words.next().unwrap_or_default();
        let value = words.next();
        // An include alone is also what a sentence can begin with.
        let is_path = value.is_some_and(|value| value.contains(['/', '*', '.', '$']));
        // All have a value behind them.
        value.is_some()
            && (STARTS.iter().any(|start| word.eq_ignore_ascii_case(start))
                || is_named
                    && is_path
                    && ["include", "includeoptional"]
                        .iter()
                        .any(|start| word.eq_ignore_ascii_case(start)))
    })
}

/// How connections are made or checked, which chooses no algorithm.
const HOW: &[&str] = &[
    "sslca",
    "sslcompression",
    "sslcryptodevice",
    "sslfips",
    "sslhonorcipherorder",
    "sslinsecurerenegotiation",
    "sslocsp",
    "ssloptions",
    "sslpassphrasedialog",
    "sslproxyca",
    "sslproxycheck",
    "sslproxymachine",
    "sslproxyverify",
    "sslrandomseed",
    "sslreneg",
    "sslrequire",
    "sslsession",
    "sslstapling",
    "sslstrictsni",
    "sslusername",
    "sslusestapling",
    "sslverify",
    "tlshonorclientorder",
    "tlsoptions",
    "tlsproxyca",
    "tlsproxymachine",
    "tlssessioncache",
    "tlsstrictsni",
];

pub(super) fn read(reader: &mut Reader, text: &str) {
    // A session's passphrase, and whether a cipher is named for it.
    let (mut secret, mut has_cipher) = (None, false);
    let (mut domain, mut has_keys) = (None, false);
    let mut scopes = vec![Some(ProtocolScope::default())];
    let mut branch_depth = 0;
    let mut incomplete = false;
    let mut groups = None;
    let mut ambiguous_groups = false;
    for (line, row) in joined(text) {
        let (row, templated) = template_row(&row, &mut branch_depth);
        let row = row.trim();
        let template_output = row.contains(TEMPLATE_OUTPUT);
        if template_output || row.starts_with([OPEN, OPEN_NAMED]) {
            ambiguous_groups = true;
            scopes.iter_mut().rev().flatten().next().unwrap().reopen();
            reader.missed("", line, CHOSEN);
            if !row
                .split_whitespace()
                .next()
                .is_some_and(|name| is_protocol(&low(name)))
            {
                continue;
            }
        }
        if row.is_empty() || row.starts_with('#') {
            continue;
        }
        expression(reader, row, line);
        if let Some(group) = row.strip_prefix('<') {
            let name = group
                .trim_end_matches('>')
                .split_ascii_whitespace()
                .next()
                .unwrap_or_default();
            if ["mdomain", "mdomainset"].contains(&&*name.to_ascii_lowercase()) {
                domain.get_or_insert(line);
            }
            if group.starts_with('/') {
                if scopes.len() > 1 {
                    if let Some(scope) = scopes.pop().unwrap() {
                        scope.tell(reader, false);
                    }
                }
            } else {
                if scopes.len() == MAX_BLOCKS {
                    reader.missed("", line, TOO_MUCH);
                    incomplete = true;
                    break;
                }
                let proxy = ["proxy", "proxymatch"]
                    .iter()
                    .any(|known| name.eq_ignore_ascii_case(known));
                scopes.push(
                    (proxy || name.eq_ignore_ascii_case("virtualhost")).then(|| ProtocolScope {
                        proxy_only: proxy,
                        ..ProtocolScope::default()
                    }),
                );
            }
            continue;
        }
        let words = words(row);
        let Some((name, values)) = words.split_first() else {
            continue;
        };
        let known = low(name);
        if is_protocol(&known) {
            let (mut fact, versions, mut missed) = protocols(values);
            if template_output {
                fact = TlsVersions::Open(0);
                missed = None;
            }
            let proxy = known == "sslproxyprotocol";
            let index = scopes
                .iter()
                .rposition(|scope| {
                    scope
                        .as_ref()
                        .is_some_and(|scope| proxy || !scope.proxy_only)
                })
                .unwrap();
            let conditional = templated || index + 1 != scopes.len();
            let pending = &mut scopes[index].as_mut().unwrap().directives[usize::from(proxy)];
            if conditional {
                fact = pending
                    .as_ref()
                    .map_or(fact.open(), |earlier| earlier.2.merge(fact.open()));
                missed = missed
                    .or_else(|| pending.as_ref().and_then(|earlier| earlier.4))
                    .or(Some(CHOSEN));
            }
            let mut seen = pending.take().map_or_else(Default::default, |old| old.3);
            seen.extend(versions);
            *pending = Some((name.clone(), line, fact, seen, missed));
            continue;
        }
        match &*known {
            "include" | "includeoptional" => {
                ambiguous_groups = true;
                scopes.iter_mut().rev().flatten().next().unwrap().reopen();
            }
            "sessioncryptopassphrase" | "sessioncryptopassphrasefile" => {
                secret.get_or_insert(line);
            }
            "sessioncryptocipher" => has_cipher = true,
            "mdomain" => {
                domain.get_or_insert(line);
            }
            "mdprivatekeys" => has_keys = true,
            "sslopensslconfcmd" => {
                if let Some((command, values)) = values.split_first() {
                    if tls_groups::is_openssl_command(command) {
                        ambiguous_groups |= templated;
                        if let Some((previous, value, line)) =
                            groups.replace((command.clone(), values.join(" "), line))
                        {
                            tls_groups::openssl_inventory(reader, &value, &previous, line);
                            ambiguous_groups = true;
                        }
                        continue;
                    }
                }
            }
            _ => {}
        }
        directive(reader, name, &known, values, line);
    }
    incomplete |= scopes.len() > 1;
    for scope in scopes.into_iter().flatten() {
        scope.tell(reader, incomplete);
    }
    if let Some((command, value, line)) = groups {
        if ambiguous_groups || incomplete {
            tls_groups::openssl_inventory(reader, &value, &command, line);
            reader.missed(&command, line, LEFT);
        } else {
            tls_groups::offers(reader, &value, &command, line, true);
        }
    }
    // Another file can have the rest, so the defaults aren't taken for it.
    if let Some(line) = secret.filter(|_| !has_cipher) {
        reader.missed("SessionCryptoPassphrase", line, KEYED);
    }
    if let Some(line) = domain.filter(|_| !has_keys) {
        reader.missed("MDomain", line, KEYED);
    }
}

fn is_protocol(name: &str) -> bool {
    matches!(name, "sslprotocol" | "sslproxyprotocol")
}

fn template_row<'a>(row: &'a str, depth: &mut usize) -> (Cow<'a, str>, bool) {
    if !row.contains([BRANCH_START, BRANCH_END]) {
        return (Cow::Borrowed(row), *depth != 0);
    }
    let mut content = String::with_capacity(row.len());
    let mut conditional = false;
    for letter in row.chars() {
        match letter {
            BRANCH_START => *depth += 1,
            BRANCH_END => *depth = depth.saturating_sub(1),
            letter => {
                conditional |= *depth != 0 && !letter.is_whitespace();
                content.push(letter);
            }
        }
    }
    (Cow::Owned(content), conditional)
}

type ProtocolDirective = (
    String,
    u32,
    TlsVersions,
    std::collections::BTreeSet<&'static str>,
    Option<&'static str>,
);

#[derive(Default)]
struct ProtocolScope {
    directives: [Option<ProtocolDirective>; 2],
    proxy_only: bool,
}

impl ProtocolScope {
    fn reopen(&mut self) {
        for (_, _, facts, _, _) in self.directives.iter_mut().flatten() {
            *facts = TlsVersions::Open(0);
        }
    }

    fn tell(self, reader: &mut Reader, incomplete: bool) {
        for (name, line, fact, versions, missed) in self.directives.into_iter().flatten() {
            if let Some(reason) = missed {
                reader.missed(&name, line, reason);
            }
            reader
                .tls_versions(&name, line, if incomplete { fact.open() } else { fact })
                .versions
                .extend(versions);
        }
    }
}

/// Functions of an expression: `<If "md5(%{REQUEST_URI}) == 'a'">`, and
/// `%{sha1:a}` where a text can have one in it.
fn expression(reader: &mut Reader, row: &str, line: u32) {
    if !row.contains(['(', ':']) {
        return;
    }
    let row = row.to_ascii_lowercase();
    let is_expression = ["<if ", "<elseif ", "require ", "setenvifexpr "]
        .iter()
        .any(|start| row.starts_with(start))
        || row.contains("expr");
    for (name, algorithm) in [("md5", "MD5"), ("sha1", "SHA-1")] {
        let is_used = row.match_indices(name).any(|(at, _)| {
            let (before, behind) = (&row[..at], &row[at + name.len()..]);
            let is_apart = !before.ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_');
            is_apart && is_expression && behind.trim_start().starts_with('(')
                || before.ends_with("%{") && behind.starts_with(':')
        });
        if is_used {
            let found = names::algorithms(algorithm).unwrap_or_default();
            reader.set(&found, name, line);
        }
    }
}

/// What blanks part, unless they are in quotes.
fn words(row: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut rest = row.trim_start();
    while let Some(first) = rest.chars().next() {
        let word;
        if matches!(first, '"' | '\'') {
            let mut before = first;
            let end = rest[1..].find(|c| {
                let ends = c == first && before != '\\';
                before = c;
                ends
            });
            let end = end.map_or(rest.len(), |end| end + 1);
            word = &rest[1..end];
            rest = rest.get(end + 1..).unwrap_or_default();
        } else {
            let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
            (word, rest) = rest.split_at(end);
        }
        words.push(variables(word));
        rest = rest.trim_start();
    }
    words
}

fn directive(reader: &mut Reader, name: &str, known: &str, values: &[String], line: u32) {
    let value = values.join(" ");
    let first = values.first().map_or("", String::as_str);
    let is_on = || switch(first) != Some(false);
    let mut setting = |name: &str, value: &str, tls: bool| {
        reader.setting(&Setting {
            name,
            shown: name,
            value,
            line,
            tls,
            named: false,
            kind: "",
            beside: &alone,
        });
    };
    match known {
        "include" | "includeoptional" => reader.includes(&value, line),
        "sslengine" | "sslproxyengine" | "nssengine" | "nssproxyengine" | "gnutlsenable"
        | "gnutlsproxyengine" | "tlsproxyengine"
            if is_on() =>
        {
            reader.tls(name, line);
        }
        "sslengine" | "sslproxyengine" | "nssengine" | "nssproxyengine" | "gnutlsenable"
        | "gnutlsproxyengine" | "tlsproxyengine" => {}
        "sslcertificatefile"
        | "sslcertificatekeyfile"
        | "sslrequiressl"
        | "tlscertificate"
        | "tlsengine" => {
            reader.tls(name, line);
        }
        "tlsprotocol" | "tlsproxyprotocol" | "nssprotocol" => {
            setting(name, &value, true);
        }
        "sslciphersuite" | "sslproxyciphersuite" => {
            // The versions that the list is for can come first.
            let list = match values {
                [_, list, ..] => list,
                _ => &value,
            };
            setting(name, list, true);
        }
        // Of a server behind this one. Only what is written is told, and not that Apache checks no certificate by itself.
        // `optional_no_ca` takes one that nobody known has signed.
        "sslproxyverify" if ["none", "optionalnoca"].contains(&&*low(first)) => {
            reader.checked(Checks::Off, name, line, Evidence::Config);
        }
        "sslproxycheckpeername" if switch(first) == Some(false) => {
            reader.checked(Checks::HostnameOff, name, line, Evidence::Config);
        }
        "sslproxyverify" | "sslproxycheckpeername" if is_open(first) => {
            reader.missed(name, line, MAYBE);
        }
        "sslopensslconfcmd" => {
            if let Some((command, value)) = values.split_first() {
                setting(command, &value.join(" "), true);
            }
        }
        // The rest of the program's own list stays on.
        "tlsciphersprefer" | "tlsproxyciphersprefer" => {
            let list = CipherList::of(&value);
            reader.cipher_list(&list, name, line, Evidence::Config);
            reader.missed(name, line, LEFT);
        }
        "tlscipherssuppress" | "tlsproxycipherssuppress" | "gnutlspriorities" => {
            reader.tls(name, line);
            reader.missed(name, line, LEFT);
        }
        "sessioncryptocipher" | "authdigestalgorithm" => algorithm(reader, name, first, line),
        "authtype" if first.eq_ignore_ascii_case("digest") => algorithm(reader, name, "MD5", line),
        "mdprivatekeys" => private_keys(reader, name, values, line),
        "ldaptrustedmode" => encrypted(reader, name, first, line),
        "authldapurl" => {
            if first.starts_with("ldaps:") {
                reader.tls(name, line);
            } else if let Some(mode) = values.get(1) {
                encrypted(reader, name, mode, line);
            }
        }
        "oidccryptopassphrase" => reader.missed(name, line, KEYED),
        // They are told at the end.
        "sessioncryptopassphrase" | "sessioncryptopassphrasefile" | "sessioncryptodriver" => {}
        _ if known.starts_with("oidc") => setting(name, &value, false),
        "define" | "setenv" | "phpvalue" | "phpadminvalue" | "phpflag" | "phpadminflag" => {
            if let Some((name, value)) = values.split_first() {
                setting(name, &value.join(" "), false);
            }
        }
        // ModSecurity can hash what it compares.
        "secrule" | "secaction" => {
            for part in value.split(',').map(str::trim) {
                match part.strip_prefix("t:") {
                    Some("sha1") => algorithm(reader, "t:sha1", "SHA-1", line),
                    Some("md5") => algorithm(reader, "t:md5", "MD5", line),
                    _ => {}
                }
            }
        }
        _ if HOW.iter().any(|start| known.starts_with(start)) => {}
        _ if reader.go_curves(name, &value, name, line) => {}
        _ if names_any(name) || known.starts_with("nsscipher") => {
            reader.missed(name, line, UNKNOWN);
        }
        _ => {}
    }
}

fn protocols(
    words: &[String],
) -> (
    TlsVersions,
    std::collections::BTreeSet<&'static str>,
    Option<&'static str>,
) {
    let mut allowed = std::collections::BTreeSet::new();
    let mut mentioned = std::collections::BTreeSet::new();
    let mut complete = !words.is_empty();
    let mut excluded = 0;
    let mut missed = None;
    for word in words {
        let (action, protocol) = if let Some(rest) = word.strip_prefix(['+', '-']) {
            (word.as_bytes().first().copied(), rest)
        } else {
            (None, word.as_str())
        };
        if is_open(protocol) || protocol.contains(TEMPLATE_OUTPUT) {
            allowed.clear();
            excluded = 0;
            complete = false;
            missed = Some(CHOSEN);
            continue;
        }
        if protocol.eq_ignore_ascii_case("all") {
            complete = action == Some(b'-');
            excluded = 0;
            if action != Some(b'+') {
                allowed.clear();
            }
            continue;
        }
        let version = match protocol.to_ascii_lowercase().as_str() {
            "sslv2" => Some("SSL 2.0"),
            "sslv3" => Some("SSL 3.0"),
            "tlsv1" => Some("1.0"),
            "tlsv1.1" => Some("1.1"),
            "tlsv1.2" => Some("1.2"),
            "tlsv1.3" => Some("1.3"),
            _ => None,
        };
        let Some(version) = version else {
            return (TlsVersions::named(allowed).open(), mentioned, Some(UNKNOWN));
        };
        if version == "SSL 2.0" && action != Some(b'-') {
            mentioned.insert(version);
            return (TlsVersions::named(allowed).open(), mentioned, Some(UNKNOWN));
        }
        // mod_ssl replaces the mask at every bare name and edits it for +/-.
        // https://github.com/apache/httpd/blob/2.4.66/modules/ssl/ssl_engine_config.c#L1346
        match action {
            Some(b'-') => {
                allowed.remove(version);
                mentioned.remove(version);
                if let Some(version) = tls_version(version) {
                    excluded |= 1 << version;
                }
            }
            Some(b'+') => {
                allowed.insert(version);
                mentioned.insert(version);
                if let Some(version) = tls_version(version) {
                    excluded &= !(1 << version);
                }
            }
            _ => {
                complete = true;
                excluded = 0;
                allowed.clear();
                allowed.insert(version);
                mentioned.insert(version);
            }
        }
    }
    let (facts, reason) = if complete {
        if allowed.is_empty() {
            (TlsVersions::List(0), None)
        } else {
            (TlsVersions::list(allowed.iter().copied()), None)
        }
    } else {
        let facts = if allowed.is_empty() {
            TlsVersions::Open(0)
        } else {
            TlsVersions::named(allowed)
        };
        (facts.with_exclusions(excluded), Some(LEFT))
    };
    (facts, mentioned, missed.or(reason))
}

fn algorithm(reader: &mut Reader, name: &str, value: &str, line: u32) {
    let value = value
        .strip_suffix("-sess")
        .filter(|value| *value == "MD5")
        .unwrap_or(value);
    match names::algorithms(value) {
        Some(algorithms) => reader.set(&algorithms, name, line),
        None if is_open(value) => reader.missed(name, line, CHOSEN),
        None => reader.missed(name, line, UNKNOWN),
    }
}

/// How LDAP is asked.
fn encrypted(reader: &mut Reader, name: &str, mode: &str, line: u32) {
    match &*mode.to_ascii_uppercase() {
        "SSL" | "TLS" | "STARTTLS" => {
            reader.tls(name, line);
        }
        _ if is_open(mode) => reader.missed(name, line, CHOSEN),
        _ => {}
    }
}

/// `MDPrivateKeys RSA 3072`, `MDPrivateKeys secp256r1 rsa3072`
fn private_keys(reader: &mut Reader, name: &str, values: &[String], line: u32) {
    let mut values = values.iter().peekable();
    while let Some(value) = values.next() {
        let is_size = |next: &&String| next.bytes().all(|byte| byte.is_ascii_digit());
        let size = values.next_if(|next| value.eq_ignore_ascii_case("rsa") && is_size(next));
        if value.eq_ignore_ascii_case("default") {
            reader.missed(name, line, KEYED);
            continue;
        }
        let found: Option<Algorithms> = match size {
            Some(size) => names::algorithms(&format!("RSA{size}")),
            None => names::algorithms(value),
        };
        match found {
            Some(algorithms) => reader.set(&algorithms, name, line),
            None if is_open(value) => reader.missed(name, line, CHOSEN),
            None => reader.missed(name, line, UNKNOWN),
        }
    }
}
