//! What a template puts into a text can't be known from the template. Each place
//! where it does is marked, so that whatever is read afterwards can say so.

use super::{
    super::Evidence,
    meaning::{is_crypto, Reader, CHOSEN, OPEN, OPEN_NAMED, UNKNOWN},
    names::{self, Algorithms},
    Format,
};

pub(super) const BRANCH_START: char = '\u{2}';
pub(super) const BRANCH_END: char = '\u{3}';
pub(super) const TEMPLATE_OUTPUT: char = '\u{4}';

/// The text with a mark for whatever Helm, Jinja or GitHub put into it, and what
/// the functions of the template do themselves. `None` if one of them never ends.
pub(super) fn fill(
    reader: &mut Reader,
    text: &str,
    is_jinja: bool,
    format: Option<Format>,
) -> Option<String> {
    let mut out = String::with_capacity(text.len());
    let (mut rest, mut line) = (text, 1);
    let settings = matches!(format, Some(Format::Apache | Format::Nginx));
    let mut captured = 0_usize;
    while let Some(at) = rest.find('{') {
        let (before, tail) = rest.split_at(at);
        let count = lines(before);
        line += count;
        if captured == 0 {
            out.push_str(before);
        } else {
            out.extend((0..count).map(|_| '\n'));
        }
        let end = match tail.as_bytes().get(1) {
            Some(b'{') => "}}",
            Some(b'%') => "%}",
            Some(b'#') if is_jinja => "#}",
            _ => {
                if captured == 0 {
                    out.push('{');
                }
                rest = &tail[1..];
                continue;
            }
        };
        let length = match end {
            "#}" => tail[2..].find(end)?,
            _ => closed(&tail[2..], end)?,
        };
        let action = &tail[2..2 + length];
        if out.ends_with('$') {
            out.pop();
        }
        let does = action.trim_start_matches('-').trim_start();
        let keyword = does
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .next();
        match end {
            "%}" if settings && matches!(keyword, Some("macro" | "call")) => {
                if captured == 0 && keyword == Some("call") {
                    out.push(TEMPLATE_OUTPUT);
                }
                captured += 1;
            }
            "%}" if settings && matches!(keyword, Some("endmacro" | "endcall")) => {
                captured = captured.saturating_sub(1);
            }
            _ if captured != 0 => {}
            "}}" => {
                for (function, algorithms) in calls(does) {
                    for algorithm in algorithms {
                        reader.found(algorithm, None, function, line, Evidence::OwnCall);
                    }
                }
                out.extend(match filters(reader, does, line) {
                    // What is made from it is told, and what it is stays open.
                    true => Some(OPEN),
                    false => mark(does),
                });
            }
            "#}" => {}
            "%}" => {
                out.extend(match (format, keyword) {
                    (Some(Format::Apache), Some("if" | "for")) => Some(BRANCH_START),
                    (Some(Format::Apache), Some("endif" | "endfor")) => Some(BRANCH_END),
                    (Some(Format::Apache | Format::Nginx), Some("include")) => {
                        Some(TEMPLATE_OUTPUT)
                    }
                    (Some(Format::Apache), _) => None,
                    _ => does.starts_with("el").then_some(OPEN),
                });
            }
            _ => {}
        }
        // The lines after it keep their numbers.
        let count = lines(action);
        out.extend((0..count).map(|_| '\n'));
        line += count;
        rest = &tail[length + 4..];
    }
    if captured != 0 {
        return None;
    }
    out.push_str(rest);
    Some(out)
}

/// The same for what Ruby puts into a text, as Chef and Puppet have it: `<%= a %>`.
pub(super) fn fill_ruby(text: &str, branches: bool) -> Option<String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find("<%") {
        let (before, tail) = rest.split_at(at);
        out.push_str(before);
        let length = tail.find("%>")?;
        let does = &tail[2..length];
        match does.strip_prefix('=') {
            Some(value) => out.push(if is_crypto(value) { OPEN_NAMED } else { OPEN }),
            None if branches => {
                let code = does.trim().trim_matches('-').trim();
                let keyword = code
                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .next();
                out.extend(match keyword {
                    Some("if" | "unless" | "case" | "for" | "while" | "until" | "begin") => {
                        Some(BRANCH_START)
                    }
                    Some("end") => Some(BRANCH_END),
                    _ => None,
                });
            }
            None if does.trim_start_matches('-').trim_start().starts_with("els") => out.push(OPEN),
            None => {}
        }
        out.extend((0..lines(does)).map(|_| '\n'));
        rest = &tail[length + 2..];
    }
    out.push_str(rest);
    Some(out)
}

/// What Ansible's filters do with a value: `{{ a | password_hash('sha512') }}`.
/// `false` if there is none.
fn filters(reader: &mut Reader, does: &str, line: u32) -> bool {
    const KNOWN: &[(&str, &str, bool)] = &[
        // What it does by itself, and whether its first value can say another.
        ("password_hash", "sha512", true),
        ("hash", "sha1", true),
        ("checksum", "sha1", false),
        ("sha1", "sha1", false),
        ("md5", "md5", false),
        ("vault", VAULT, false),
        ("unvault", VAULT, false),
    ];
    if !does.contains(['|', '(']) {
        return false;
    }
    let mut is_any = false;
    for part in apart(does).into_iter().skip(1) {
        let part = part.trim();
        let end = part
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.'))
            .unwrap_or(part.len());
        let (name, given) = part.split_at(end);
        let name = name.rsplit('.').next().unwrap_or(name);
        let Some((name, own, can_say)) = KNOWN.iter().find(|known| known.0 == name) else {
            continue;
        };
        is_any = true;
        let given = given.trim_start().strip_prefix('(').filter(|_| *can_say);
        let given = given.map(|given| {
            let first = given.split([',', ')']).next().unwrap_or_default().trim();
            let first = first.strip_prefix("hashtype").map_or(first, |first| {
                first.trim_start().trim_start_matches('=').trim_start()
            });
            (
                first.trim_matches(['"', '\'']),
                first.starts_with(['"', '\'']),
            )
        });
        let wanted = match given {
            None | Some(("", _)) => own,
            // The way of `crypt` that has this name.
            Some(("blowfish", true)) => "bcrypt",
            Some((wanted, true)) => wanted,
            Some((_, false)) => {
                reader.missed(name, line, CHOSEN);
                continue;
            }
        };
        let found: Vec<_> = wanted.split(' ').map(names::algorithms).collect();
        for algorithms in found {
            match algorithms {
                Some(algorithms) => {
                    for algorithm in algorithms {
                        reader.found(algorithm, None, name, line, Evidence::OwnCall);
                    }
                }
                None => reader.missed(name, line, UNKNOWN),
            }
        }
    }
    // `lookup('password', '/a length=15 encrypt=sha512_crypt')`
    if does.contains("lookup") && does.contains("password") {
        if let Some((_, behind)) = does.split_once("encrypt=") {
            let is_end = |c: char| !(c.is_ascii_alphanumeric() || c == '_');
            let kind = behind.split(is_end).next().unwrap_or_default();
            let kind = kind.strip_suffix("_crypt").unwrap_or(kind);
            is_any = true;
            match names::algorithms(kind) {
                Some(algorithms) => {
                    for algorithm in algorithms {
                        reader.found(algorithm, None, "password", line, Evidence::OwnCall);
                    }
                }
                None => reader.missed("password", line, UNKNOWN),
            }
        }
    }
    is_any
}

/// What Ansible's vault does, in its only version that is written today.
pub(super) const VAULT: &str = "AES-256-CTR HMAC-SHA-256 PBKDF2";

/// The parts of an action between its `|`, which can also be in a text.
fn apart(does: &str) -> Vec<&str> {
    let (mut parts, mut start, mut quote) = (Vec::new(), 0, None);
    for (at, byte) in does.bytes().enumerate() {
        match quote {
            Some(open) if byte == open => quote = None,
            Some(_) => {}
            None if matches!(byte, b'"' | b'\'') => quote = Some(byte),
            None if byte == b'|' => {
                parts.push(&does[start..at]);
                start = at + 1;
            }
            None => {}
        }
    }
    parts.push(&does[start..]);
    parts
}

fn lines(text: &str) -> u32 {
    text.bytes().filter(|byte| *byte == b'\n').count() as u32
}

/// How long an action is. Its texts can have the end in them.
fn closed(text: &str, end: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let head = text.trim_start_matches('-').trim_start();
    if head.starts_with("/*") {
        let start = text.find("*/")?;
        return Some(start + text[start..].find(end)?);
    }
    // Jinja and GitHub have texts in these too: `{{ '{{ .Image }}' }}`. Elsewhere
    // it can be in a comment, so no end is looked for far away.
    if let Some(at) = far(text, end) {
        return Some(at);
    }
    let mut quote = None;
    for (at, byte) in bytes.iter().enumerate() {
        match quote {
            Some(open) if *byte == open && (open == b'`' || bytes[at - 1] != b'\\') => quote = None,
            Some(_) => {}
            None if matches!(byte, b'"' | b'`') => quote = Some(*byte),
            None if bytes[at..].starts_with(end.as_bytes()) => return Some(at),
            None => {}
        }
    }
    None
}

/// The same where a text can be in single quotes too.
fn far(text: &str, end: &str) -> Option<usize> {
    const FAR: usize = 1 << 12;
    let mut quote = None;
    for (at, byte) in text.bytes().enumerate().take(FAR) {
        match quote {
            Some(open) if byte == open => quote = None,
            Some(_) => {}
            None if matches!(byte, b'"' | b'`' | b'\'') => quote = Some(byte),
            None if text.as_bytes()[at..].starts_with(end.as_bytes()) => return Some(at),
            None => {}
        }
    }
    None
}

/// The text without what a template does in it, to tell what it is.
pub(super) fn without(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    loop {
        let begin = rest.match_indices(['{', '<']).find_map(|(at, _)| {
            let end = match rest.as_bytes()[at..].get(..2)? {
                b"{{" => "}}",
                b"{%" => "%}",
                b"{#" => "#}",
                b"<%" => "%>",
                _ => return None,
            };
            Some((at, end))
        });
        let Some((at, end)) = begin else { break };
        out.push_str(&rest[..at]);
        let Some(length) = rest[at..].find(end) else {
            rest = "";
            break;
        };
        out.push('x');
        rest = &rest[at + length + 2..];
    }
    out.push_str(rest);
    out
}

/// What stands for an action.
fn mark(does: &str) -> Option<char> {
    let first = does.split(|c: char| !c.is_ascii_alphanumeric()).next();
    match first.unwrap_or_default() {
        "if" | "end" | "range" | "with" | "define" | "block" => return None,
        // What is before and behind it are two values, and one of them holds.
        "else" => return Some(OPEN),
        _ => {}
    }
    if does.starts_with("/*") || does.starts_with('$') && does.contains(":=") {
        return None;
    }
    match first {
        // It stops with this message.
        Some("fail") => return None,
        // What it stands for is told where that is written.
        Some("include" | "template" | "tpl") => return Some(OPEN),
        _ => {}
    }
    let mut rest = does.replace("@sha256", "");
    for (function, _) in FUNCTIONS {
        rest = rest.replace(function, "");
    }
    Some(if is_crypto(&rest) { OPEN_NAMED } else { OPEN })
}

/// The functions of Sprig, which Helm has, and of GitHub's workflows.
const FUNCTIONS: &[(&str, &str)] = &[
    ("sha1sum", "SHA-1"),
    ("sha256sum", "SHA-256"),
    ("sha512sum", "SHA-512"),
    ("hashFiles", "SHA-256"),
    ("bcrypt", "bcrypt"),
    ("htpasswd", "bcrypt"),
    ("derivePassword", "scrypt"),
    ("encryptAES", "AES-256-CBC"),
    ("decryptAES", "AES-256-CBC"),
    ("genCA", "RSA-2048"),
    ("genSelfSignedCert", "RSA-2048"),
    ("genSignedCert", "RSA-2048"),
    ("genPrivateKey", ""),
];

fn calls(does: &str) -> Vec<(&'static str, Algorithms)> {
    if does.starts_with("/*")
        || !FUNCTIONS
            .iter()
            .any(|(function, _)| does.contains(function))
    {
        return Vec::new();
    }
    let mut found = Vec::new();
    let mut quoted = false;
    let is_word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let parts: Vec<_> = does.split('"').collect();
    for (at, part) in parts.iter().enumerate() {
        if !quoted {
            let mut before = ' ';
            for word in part.split_inclusive(|c| !is_word(c)) {
                let name = word.trim_end_matches(|c| !is_word(c));
                let known = FUNCTIONS.iter().find(|(function, _)| *function == name);
                if let Some((function, algorithm)) = known.filter(|_| before != '.') {
                    // The kind of key is the text behind it.
                    let algorithm = match (*algorithm, parts.get(at + 1)) {
                        ("", Some(kind)) => kind,
                        (algorithm, _) => algorithm,
                    };
                    let algorithms = names::algorithms(algorithm).unwrap_or_default();
                    found.push((*function, algorithms));
                }
                before = word.chars().last().unwrap_or(' ');
            }
        }
        quoted = !quoted;
    }
    found
}
