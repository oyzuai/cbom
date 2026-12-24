//! What a template puts into a text can't be known from the template. Each place
//! where it does is marked, so that whatever is read afterwards can say so.

use super::{
    super::Evidence,
    meaning::{is_crypto, Reader, OPEN, OPEN_NAMED},
    names::{self, Algorithms},
};

/// The text with a mark for whatever Helm, Jinja or GitHub put into it, and what
/// the functions of the template do themselves. `None` if one of them never ends.
pub(super) fn fill(reader: &mut Reader, text: &str) -> Option<String> {
    let mut out = String::with_capacity(text.len());
    let (mut rest, mut line) = (text, 1);
    while let Some(at) = rest.find('{') {
        let (before, tail) = rest.split_at(at);
        line += lines(before);
        out.push_str(before);
        let end = match tail.as_bytes().get(1) {
            Some(b'{') => "}}",
            Some(b'%') => "%}",
            _ => {
                out.push('{');
                rest = &tail[1..];
                continue;
            }
        };
        let length = closed(&tail[2..], end)?;
        let action = &tail[2..2 + length];
        if out.ends_with('$') {
            out.pop();
        }
        let does = action.trim_start_matches('-').trim_start();
        match end {
            "}}" => {
                for (function, algorithms) in calls(does) {
                    for algorithm in algorithms {
                        reader.found(algorithm, None, function, line, Evidence::OwnCall);
                    }
                }
                out.extend(mark(does));
            }
            _ => out.extend(does.starts_with("el").then_some(OPEN)),
        }
        // The lines after it keep their numbers.
        let count = lines(action);
        out.extend((0..count).map(|_| '\n'));
        line += count;
        rest = &tail[length + 4..];
    }
    out.push_str(rest);
    Some(out)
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
