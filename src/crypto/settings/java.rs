//! Settings of Java itself (`java.security`, and what `-D` sets), and those that
//! programs in Java are given in the same way: Spring, Kafka and others.

use super::{
    super::{
        algorithms::{named, size},
        checks::Checks,
        Evidence,
    },
    meaning::{
        alone, is_open, low, names_any, switch, Reader, Setting, CHOSEN, LEFT, OPEN, OPEN_NAMED,
        UNKNOWN,
    },
    names::{self, Algorithms},
    HIDDEN,
};
use std::collections::HashSet;

pub(super) mod arguments;

/// What Java and others in it take from properties, by how a name ends, that
/// uses nothing: what is refused, how much one key may encrypt, whose
/// implementation is taken, and what a log has in it.
const NOTHING: &[&str] = &[
    "alpncharset",
    "cadistrustpolicies",
    "disabledalgorithms",
    "disabledciphersuites",
    "disabledmechanisms",
    "disabledprotocols",
    "excludedciphersuites",
    "excludedprotocols",
    "javaxnetdebug",
    // Whether the state of certificates is told, and not whether there are any.
    "healthsslenabled",
    "infosslenabled",
    "keylimits",
    "keystoreprovider",
    "keystoretype",
    "keystoretypecompat",
    "legacyalgorithms",
    "rejectclientinitiatedrenegotiation",
    "securevalidationpolicy",
    "truststoreprovider",
    "truststoretype",
];

/// Who checks certificates and gives keys, which Java calls algorithms too.
const MANAGERS: &[&str] = &[
    "ibmpkix",
    "ibmx509",
    "newsunx509",
    "pkix",
    "sunpkix",
    "sunx509",
];

/// Ways to sign in with SASL that have no cryptography of their own.
const PLAIN: &[&str] = &["anonymous", "external", "oauthbearer", "plain"];

/// Fewer texts than this don't make a file one of texts for people.
const MIN_SAID: usize = 5;

/// How deep the names of properties are looked at.
const MAX_PARTS: usize = 20;

/// `name=value` in lines, as Java reads and writes them.
pub(super) fn properties(reader: &mut Reader, text: &str) {
    let mut rows = rows(text);
    // What a program says to people names cryptography without using it.
    let signature = super::signature_names::in_signature_context;
    let said = rows
        .iter()
        .filter(|(_, name, value)| !signature(name) && is_prose(value))
        .count();
    if is_bundle(reader.file.path) {
        rows.retain(|(_, _, value)| !is_prose(value) && !value.contains(' '));
    } else if said >= MIN_SAID && said * 2 > rows.len() {
        rows.retain(|(_, name, value)| signature(name) || !is_prose(value));
    }
    // `server.ssl.enabled=false` is for all that begins like it.
    let off: HashSet<&str> = rows
        .iter()
        .filter(|(_, _, value)| switch(value.trim()) == Some(false))
        .filter_map(|(_, name, _)| name.strip_suffix("enabled"))
        .filter(|group| {
            let last = group.trim_end_matches('.').rsplit('.').next();
            group.ends_with('.') && matches!(last, Some("ssl" | "tls"))
        })
        .collect();
    let is_realm = low(reader.file.path).contains("realm");
    for (line, name, value) in &rows {
        // `user: MD5:5f4dcc3b,admin`, as Jetty keeps who may sign in.
        let kept = [("MD5:", "MD5"), ("CRYPT:", "DES")];
        let kept = kept.iter().find(|(start, _)| value.starts_with(start));
        if let Some((_, algorithm)) = kept.filter(|_| is_realm) {
            let algorithms = names::algorithms(algorithm).unwrap_or_default();
            reader.set(&algorithms, "password", *line);
            continue;
        }
        let mut groups = name.match_indices('.').take(MAX_PARTS);
        if off.is_empty() || !groups.any(|(at, _)| off.contains(&name[..=at])) {
            property(reader, name, value, *line);
        }
    }
}

/// Whether a file has the texts of a program in one language by its name:
/// `LocalStrings_fr.properties`, `messages.properties`.
fn is_bundle(path: &str) -> bool {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let low = name.to_ascii_lowercase();
    let low = low.strip_suffix(".properties").unwrap_or(&low);
    let is_code = |code: &str| code.len() == 2 && code.bytes().all(|b| b.is_ascii_lowercase());
    let is_translated = low.split('_').skip(1).any(is_code);
    is_translated || low.contains("messages") || low.contains("localstrings")
}

/// Whether a value is a text for people, and nothing that a program looks for:
/// it has a place for something, letters that settings don't have, or words.
fn is_prose(value: &str) -> bool {
    if value.contains("{0}") || value.chars().any(|c| !c.is_ascii() && c.is_alphabetic()) {
        return true;
    }
    let is_word = |word: &&str| {
        let word = word.trim_end_matches(['.', ',', ':', '!', '?']);
        !word.is_empty() && word.bytes().all(|b| b.is_ascii_lowercase())
    };
    let is_option =
        |word: &str| word.len() > 1 && word.starts_with(['-', '/']) || word.contains('=');
    let words = || value.split_whitespace();
    words().count() > 2 && words().filter(is_word).count() > 1 && !words().any(is_option)
}

/// One of them, which `-D` sets too.
pub(super) fn property(reader: &mut Reader, name: &str, value: &str, line: u32) {
    // Log4j has the names of what writes a log here.
    if name.starts_with("log4j.") {
        return;
    }
    if value.trim().is_empty() {
        if low(name).ends_with("endpointidentificationalgorithm") {
            reader.checked(Checks::HostnameOff, name, line, Evidence::Config);
        }
        return;
    }
    if !super::signature_names::in_signature_context(name) && is_prose(value) {
        if names_any(name) || names_any(value) {
            reader.missed(name, line, UNKNOWN);
        }
        return;
    }
    let value = filled(value);
    if name == "java.security.properties" {
        return reader.includes(value.trim_start_matches('='), line);
    }
    // `server.ssl.ciphers[0]`
    let one = match name
        .strip_suffix(']')
        .and_then(|name| name.rsplit_once('['))
    {
        Some((all, number)) if number.bytes().all(|b| b.is_ascii_digit()) => all,
        _ => name,
    };
    let is_group = |part: &str| matches!(part, "ssl" | "tls" | "https" | "starttls");
    reader.scoped_setting(
        &Setting {
            name: one,
            shown: name,
            value: &value,
            line,
            tls: one.split('.').any(is_group),
            named: false,
            kind: "",
            beside: &alone,
        },
        super::meaning::qualified_signature_group(one),
    );
}

/// Whether a word of a command sets a property: `-Dhttps.protocols=TLSv1.2`.
pub(super) fn option(word: &str) -> Option<(&str, &str)> {
    let word = word.trim_start_matches(['"', '\'']);
    let word = word.strip_prefix("-J").unwrap_or(word);
    let (name, value) = word.strip_prefix("-D")?.split_once('=')?;
    let is_part = |b: u8| b.is_ascii_alphanumeric() || b"._-".contains(&b);
    let is_java = name.bytes().all(is_part) && name.contains('.') && !name.starts_with('.');
    is_java.then(|| (name, value.trim_end_matches(['"', '\''])))
}

/// One VM argument per line. Elasticsearch can prefix it with a Java version range.
pub(super) fn vm_options(reader: &mut Reader, text: &str) {
    if reader.file.budget.spend(text.len()).is_none() {
        return reader.missed("", 1, super::meaning::TOO_MUCH);
    }
    let mut options = std::collections::BTreeMap::new();
    let mut unqualified = std::collections::BTreeMap::new();
    for (line, row) in (1..).zip(text.lines()) {
        let row = row.trim();
        if row.is_empty() || row.starts_with('#') {
            continue;
        }
        let (range, argument) = arguments::version_prefix(row);
        if let Some((name, value)) = option(argument) {
            if range.is_empty() {
                unqualified.insert(name, line);
            }
            options.insert((name, range), (value, line));
        } else if names_any(row) {
            reader.missed("", line, UNKNOWN);
        }
    }
    for ((name, range), (value, line)) in options {
        if !range.is_empty() && unqualified.get(name).is_some_and(|&later| later > line) {
            continue;
        }
        if low(name) == "jdktlsnamedgroups" && value.trim_matches(['\'', '"']).is_empty() {
            reader.missed(name, line, LEFT);
        } else {
            property(reader, name, value, line);
        }
    }
}

/// What a setting has that is only written in this way for Java. `path` is its
/// name with those it is in, in small letters and digits.
pub(super) fn setting(reader: &mut Reader, of: &Setting, path: &str, value: &str) -> bool {
    let Setting { shown, line, .. } = *of;
    let ends = |ends: &[&str]| ends.iter().any(|end| path.ends_with(end));
    let low = value.to_ascii_lowercase();
    if value.starts_with("ENC(") && value.ends_with(')') || value.starts_with("{cipher}") {
        // Jasypt, and Spring's server for settings.
        reader.missed(shown, line, HIDDEN);
        return true;
    }
    // Those of what writes a log, and whose implementations there are.
    if ["logginglevel", "securityprovider"]
        .iter()
        .any(|start| path.starts_with(start))
    {
        return true;
    }
    if ends(NOTHING) || ends(&["algorithm"]) && MANAGERS.contains(&&*low) {
        return true;
    }
    if let Some(checks) = checks(path, &low) {
        if checks != Checks::Unseen {
            reader.checked(checks, shown, line, Evidence::Config);
        }
        return true;
    }
    let is_asked = [
        "sslclientauth",
        "tlsclientauth",
        "sslneedclientauth",
        "sslwantclientauth",
    ];
    if ends(&is_asked) {
        // Whether the other side has a certificate too.
        return matches!(&*low, "need" | "want" | "none" | "required" | "requested")
            || switch(value).is_some();
    }
    if ends(&["sslbundle"]) && !is_open(value) {
        reader.tls(shown, line);
        return true;
    }
    if ends(&["securityprotocolmap"]) {
        // `EXTERNAL:SASL_SSL,CONTROLLER:PLAINTEXT`
        for one in low.split(',') {
            match one.rsplit(':').next().unwrap_or(one).trim() {
                "ssl" | "sasl_ssl" => {
                    reader.tls(shown, line);
                }
                "plaintext" | "sasl_plaintext" | "" => {}
                other => reader.missed(shown, line, reason(other)),
            }
        }
        return true;
    }
    if ends(&["saslenabledmechanisms", "saslmechanism", "saslmechanisms"]) {
        for one in value.split([',', ' ']).filter(|one| !one.is_empty()) {
            match names::algorithms(one) {
                Some(algorithms) => reader.set(&algorithms, shown, line),
                None if PLAIN.contains(&&*one.to_ascii_lowercase()) => {}
                None => reader.missed(shown, line, reason(one)),
            }
        }
        return true;
    }
    if path.contains("random") {
        if let Some(algorithms) = random(path, &low) {
            reader.set(&algorithms, shown, line);
            return true;
        }
    }
    if ends(&["tlsephemeraldhkeysize"]) {
        match low.parse().ok().and_then(size) {
            Some(bits) => {
                let dh = names::algorithms("DH").unwrap_or_default();
                let dh: Algorithms = dh.iter().map(|dh| dh.with(Some(bits))).collect();
                reader.set(&dh, shown, line);
            }
            None if is_open(value) => reader.missed(shown, line, CHOSEN),
            None => reader.missed(shown, line, LEFT),
        }
        return true;
    }
    if ends(&["tlsnamedgroups"]) {
        reader.groups_of(value, shown, line);
        return true;
    }
    if ends(&["sslalgorithm", "tlsalgorithm"]) {
        // RabbitMQ's client calls the version so.
        if let Some(version) = names::version(value, true) {
            reader.tls(shown, line).versions.insert(version);
            return true;
        }
    }
    if ends(&["encryptrsaalgorithm"]) {
        let padding = match &*low {
            "oaep" => "RSAES-OAEP",
            "default" => "RSAES-PKCS1",
            _ => return false,
        };
        let padding: Algorithms = named(padding).into_iter().collect();
        reader.set(&padding, shown, line);
        return true;
    }
    false
}

/// What the names that only Java has say of the check of certificates.
fn checks(path: &str, low: &str) -> Option<Checks> {
    let ends = |ends: &[&str]| ends.iter().any(|end| path.ends_with(end));
    let (wanted, checks) = if ends(&[
        "disablehostnameverification",
        "disableendpointidentification",
    ]) {
        (true, Checks::HostnameOff)
    } else if ends(&["sslverifyhostname"]) {
        (false, Checks::HostnameOff)
    } else if ends(&["tlstrustall", "ssltrustall"]) {
        (true, Checks::Off)
    } else if ends(&["sslvalidateservercertificate"]) {
        (false, Checks::Off)
    } else if ends(&["endpointidentificationalgorithm"]) {
        // The rule for the name, and not an algorithm.
        return match low {
            "https" | "ldaps" => Some(Checks::Unseen),
            "none" | "disabled" => Some(Checks::HostnameOff),
            _ => None,
        };
    } else {
        return None;
    };
    match switch(low)? == wanted {
        true => Some(checks),
        false => Some(Checks::Unseen),
    }
}

fn reason(value: &str) -> &'static str {
    match is_open(value) {
        true => CHOSEN,
        false => UNKNOWN,
    }
}

/// Where random numbers come from. Those of the system have no algorithm here.
fn random(path: &str, low: &str) -> Option<Algorithms> {
    let of = |name: &str| named(name).into_iter().collect::<Algorithms>();
    if path.ends_with("randomdrbgconfig") {
        // `Hash_DRBG,SHA-512,256,pr_and_reseed`
        let mut found = of("DRBG");
        let parts = low.split(',').map(str::trim);
        for part in parts.filter(|part| part.contains("sha") || part.contains("aes")) {
            found.extend(names::algorithms(part)?);
        }
        return Some(found);
    }
    // `NativePRNGBlocking:SUN,DRBG:SUN`, of which the first one there is taken.
    let first = low.split(',').next()?;
    if first.starts_with("file:") {
        return Some(Vec::new());
    }
    match first.split(':').next()?.trim() {
        "sha1prng" => Some(of("SHA1PRNG")),
        "drbg" => Some(of("DRBG")),
        "default" | "windows-prng" => Some(Vec::new()),
        first if first.starts_with("nativeprng") => Some(Vec::new()),
        _ => None,
    }
}

/// `PBEWithHmacSHA256AndAES_256`, `PBEWithMD5AndDES`, by letters and digits.
pub(super) fn password(plain: &str) -> Option<Algorithms> {
    // `HmacPBESHA256`, which protects a whole key store.
    if let Some(digest) = plain.strip_prefix("HMACPBE") {
        return names::algorithms(&format!("HMAC{digest}"));
    }
    let (digest, cipher) = plain.strip_prefix("PBEWITH")?.split_once("AND")?;
    let scheme = match digest.starts_with("HMAC") {
        true => "PBES2",
        false => "PBES1",
    };
    let digest = names::algorithms(digest)?;
    if !digest
        .iter()
        .all(|algorithm| matches!(algorithm.primitive, Some("hash" | "mac")))
    {
        return None;
    }
    // Bouncy Castle: `PBEWITHSHA256AND256BITAES-CBC-BC`
    let cipher = cipher.strip_suffix("BC").unwrap_or(cipher);
    let cipher = cipher.strip_suffix("CBC").unwrap_or(cipher);
    let cipher = names::algorithms(match cipher {
        "DES" => "DES-CBC",
        "DESEDE" | "TRIPLEDES" | "3KEYTRIPLEDES" => "DES-EDE3-CBC",
        "RC240" | "40BITRC2" => "RC2-40",
        "RC2128" | "128BITRC2" => "RC2-128",
        "RC440" | "40BITRC4" => "RC4-40",
        "RC4128" | "128BITRC4" => "RC4-128",
        "AES128" | "128BITAES" => "AES-128-CBC",
        "192BITAES" => "AES-192-CBC",
        "AES256" | "256BITAES" => "AES-256-CBC",
        _ => return None,
    })?;
    let scheme = named(scheme).into_iter().collect::<Algorithms>();
    Some([scheme, digest, cipher].concat())
}

/// `${name:default}`, `#{expression}`, `{{ template }}` and `@name@` of Maven are
/// chosen when it is built or runs.
pub(super) fn filled(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(at) = rest.find(['$', '#', '{', '@']) {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let is_group = ["${", "#{", "{{"]
            .iter()
            .any(|start| rest.starts_with(start));
        let end = match is_group {
            true => closes(rest),
            false => between(rest),
        };
        let Some(end) = end else {
            out.push_str(&rest[..1]);
            rest = &rest[1..];
            if is_group {
                // Nothing closes it, or anything after it.
                break;
            }
            continue;
        };
        out.push(match names_any(&rest[..end]) {
            true => OPEN_NAMED,
            false => OPEN,
        });
        rest = &rest[end..];
    }
    out.push_str(rest);
    out
}

/// Where the bracket ends that this begins with.
fn closes(text: &str) -> Option<usize> {
    let mut open = 0;
    for (at, letter) in text.bytes().enumerate() {
        match letter {
            b'{' => open += 1,
            b'}' if open == 1 => return Some(at + 1),
            b'}' => open -= 1,
            _ => {}
        }
    }
    None
}

/// `@project.version@`
fn between(text: &str) -> Option<usize> {
    let inner = text.strip_prefix('@')?;
    let end = inner.find(|c: char| !c.is_ascii_alphanumeric() && !".-_".contains(c))?;
    (end > 0 && inner[end..].starts_with('@')).then_some(end + 2)
}

/// The number of the line, the name and the value.
fn rows(text: &str) -> Vec<(u32, String, String)> {
    let mut rows = Vec::new();
    let mut lines = (1..).zip(text.lines());
    while let Some((line, first)) = lines.next() {
        let mut row = first.trim_start();
        if row.is_empty() || row.starts_with(['#', '!']) {
            continue;
        }
        let mut whole = String::new();
        loop {
            let slashes = row.len() - row.trim_end_matches('\\').len();
            if slashes % 2 == 0 {
                whole.push_str(row);
                break;
            }
            whole.push_str(&row[..row.len() - 1]);
            let Some((_, next)) = lines.next() else {
                break;
            };
            row = next.trim_start();
        }
        let (name, value) = apart(&whole);
        rows.push((line, name, value));
    }
    rows
}

/// A name ends at the first `=`, `:` or blank without a `\` before it.
fn apart(row: &str) -> (String, String) {
    let mut before = false;
    let end = row.find(|letter: char| {
        let is_end = !before && (matches!(letter, '=' | ':') || letter.is_whitespace());
        before = letter == '\\' && !before;
        is_end
    });
    let (name, rest) = row.split_at(end.unwrap_or(row.len()));
    let rest = rest.trim_start();
    let rest = rest.strip_prefix(['=', ':']).unwrap_or(rest);
    (plain(name), plain(rest.trim_start()))
}

/// `\:` and `\u003d` are letters.
fn plain(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut letters = text.chars();
    while let Some(letter) = letters.next() {
        if letter != '\\' {
            out.push(letter);
            continue;
        }
        match letters.next() {
            Some('t') => out.push('\t'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('f') => out.push(' '),
            Some('u') => {
                let code: String = letters.clone().take(4).collect();
                let code = u32::from_str_radix(&code, 16).ok();
                if let Some(letter) = code.and_then(char::from_u32).filter(|c| *c > OPEN_NAMED) {
                    out.push(letter);
                    letters.nth(3);
                }
            }
            Some(letter) => out.push(letter),
            None => {}
        }
    }
    out
}

/// `java.security`, by its name or by what only it has.
pub(super) fn is_security(name: &str, bytes: &[u8]) -> bool {
    let has = |part: &str| bytes.windows(part.len()).any(|at| at == part.as_bytes());
    name == "java.security"
        || ["security.provider.", "jdk.", "securerandom."]
            .iter()
            .any(|p| has(p))
}
