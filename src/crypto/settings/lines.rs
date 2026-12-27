//! Line-based settings, including OpenSSL and SSH.

use super::{
    super::{algorithms::ssh, Evidence},
    meaning::{
        alone, is_crypto, low, names_any, ssh_list, Reader, Setting, SettingPath, OPEN, OPEN_NAMED,
        OTHER_SETTINGS, TOO_MUCH, UNKNOWN,
    },
    Format,
};
use std::{borrow::Cow, collections::HashSet};

const MAX_ROWS: usize = 1 << 16;

/// The fallback has no rules for any one program. Check the whole file before
/// giving the table of meanings any settings.
pub(super) fn plain(reader: &mut Reader, text: &str, format: Format) {
    if reader.file.budget.spend(text.len()).is_none() {
        return reader.missed("", 1, TOO_MUCH);
    }
    let text = text.trim_start_matches('\u{feff}');
    if matches!(format, Format::Ini | Format::Env) {
        if text.lines().take(MAX_ROWS + 1).count() > MAX_ROWS
            || reader.file.budget.spend(text.len()).is_none()
        {
            return reader.missed("", 1, TOO_MUCH);
        }
        let mut rows = joined(text);
        let unread = text
            .lines()
            .next_back()
            .is_some_and(|row| row.ends_with('\\'))
            .then(|| rows.pop().map_or(1, |(line, _)| line));
        assignments(
            reader,
            rows.iter().map(|(line, row)| (*line, &**row)),
            format,
            unread,
        );
    } else if super::is_wireguard(text.as_bytes()) {
        reader.missed("", 1, OTHER_SETTINGS);
    } else {
        assignments(reader, (1..).zip(text.lines()), format, None);
    }
}

fn assignments<'t>(
    reader: &mut Reader,
    input: impl Iterator<Item = (u32, &'t str)>,
    format: Format,
    trailing: Option<u32>,
) {
    let mut section = "";
    let mut sections = HashSet::new();
    let mut rows = Vec::new();
    let mut unsigned = None;
    let mut signed = false;
    let mut unread = None;
    let compatible = matches!(format, Format::Ini | Format::Env);
    for (line, row) in input {
        let Some(row) = plain_text(row.trim()) else {
            unread.get_or_insert(line);
            continue;
        };
        if row.is_empty() {
            continue;
        }
        if let Some(heading) = row.strip_prefix('[').and_then(|row| row.strip_suffix(']')) {
            let heading = heading.trim();
            if !plain_name(heading) {
                unread.get_or_insert(line);
                section = "";
                continue;
            }
            if compatible {
                if reader.file.budget.spend(32 + heading.len()).is_none() {
                    return reader.missed("", line, TOO_MUCH);
                }
                sections.insert(heading);
            }
            section = heading;
            continue;
        }
        let row = if format == Format::Env {
            without_export(row)
        } else {
            row
        };
        let (name, rest) = assignment(row);
        let with_sign = rest.strip_prefix(['=', ':']);
        let value = with_sign.unwrap_or(rest).trim();
        if !plain_name(name)
            || with_sign.is_none() && !one_value(value)
            || matches!(
                name.to_ascii_lowercase().as_str(),
                "include" | "includedir" | "include_dir" | "include_if_exists" | "include-toplevel"
            )
            || value.starts_with('[')
        {
            unread.get_or_insert(line);
            continue;
        }
        if rows.len() == MAX_ROWS || reader.file.budget.spend(64).is_none() {
            return reader.missed("", line, TOO_MUCH);
        }
        if with_sign.is_some() {
            signed = true;
        } else {
            unsigned.get_or_insert(line);
        }
        rows.push((section, name, value, line, with_sign.is_some()));
    }
    let unread = unread
        .into_iter()
        .chain(unsigned.filter(|_| signed))
        .chain(trailing)
        .min();
    if let Some(line) = unread {
        reader.missed("", line, OTHER_SETTINGS);
        if !compatible {
            return;
        }
    }
    for (section, name, value, line, with_sign) in rows {
        if unread.is_some() && !with_sign || sections.contains(value) {
            continue;
        }
        if reader
            .file
            .budget
            .spend(2 * (section.len() + name.len()))
            .is_none()
        {
            return reader.missed("", line, TOO_MUCH);
        }
        let (prefix, name) = name.rsplit_once('.').unwrap_or(("", name));
        let parents = section.split('.').chain(prefix.split('.'));
        let path = parents
            .filter(|part| !part.is_empty())
            .fold(SettingPath::default(), SettingPath::inside);
        let literal = enclosed(value, '\'');
        let value = literal.or_else(|| enclosed(value, '"')).unwrap_or(value);
        if compatible && with_sign {
            let command = COMMANDS.contains(&&*low(name));
            reader.compatible_line(path, name, value, line, command, literal.is_some());
            continue;
        }
        let value = if literal.is_none() && value.contains('$') {
            Cow::Owned(variables(value))
        } else {
            Cow::Borrowed(value)
        };
        reader.generic(path, name, &value, line);
    }
}

fn assignment(row: &str) -> (&str, &str) {
    let at = row.find(['=', ':', ' ', '\t']).unwrap_or(row.len());
    (&row[..at], row[at..].trim_start())
}

fn without_export(row: &str) -> &str {
    let Some(rest) = row
        .strip_prefix("export")
        .filter(|rest| rest.starts_with([' ', '\t']))
    else {
        return row;
    };
    let rest = rest.trim_start();
    let (name, value) = assignment(rest);
    if plain_name(name) && value.starts_with('=') {
        rest
    } else {
        row
    }
}

fn plain_name(name: &str) -> bool {
    name.len() <= super::super::MAX_NAME
        && name.split('.').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
        })
}

fn enclosed(value: &str, quote: char) -> Option<&str> {
    value.strip_prefix(quote)?.strip_suffix(quote)
}

fn one_value(value: &str) -> bool {
    if matches!(value.as_bytes(), [b'\'', .., b'\''] | [b'"', .., b'"']) {
        return true;
    }
    !value.is_empty()
        && !value.contains([' ', '\t'])
        && value
            .split_once(['=', ':'])
            .is_none_or(|(name, _)| !plain_name(name))
}

/// Comment marks start a line or follow whitespace outside a quoted value.
/// A brace outside a quote is only allowed in a simple variable reference.
fn plain_text(text: &str) -> Option<&str> {
    let mut bytes = text.bytes().enumerate().peekable();
    let mut quote = None;
    let mut before = b' ';
    while let Some((at, byte)) = bytes.next() {
        match quote {
            Some(b'"') if byte == b'\\' => {
                bytes.next()?;
            }
            Some(end) if byte == end => quote = None,
            Some(_) => {}
            None if before.is_ascii_whitespace()
                && (matches!(byte, b'#' | b';')
                    || byte == b'/' && text[at..].starts_with("//")) =>
            {
                return Some(text[..at].trim_end());
            }
            None if matches!(byte, b'\'' | b'"') => quote = Some(byte),
            None if byte == b'{' && before == b'$' => {
                while bytes
                    .peek()
                    .is_some_and(|(_, b)| b.is_ascii_alphanumeric() || *b == b'_')
                {
                    bytes.next();
                }
                if !matches!(bytes.next(), Some((_, b'}'))) {
                    return None;
                }
            }
            None if matches!(byte, b'{' | b'}' | b';' | b'\\' | b'`') => return None,
            None => {}
        }
        before = byte;
    }
    quote.is_none().then_some(text)
}

/// The names that OpenSSL's own commands have in its settings.
const COMMANDS: &[&str] = &[
    "ciphers",
    "cipherstring",
    "ciphersuites",
    "clientsignaturealgorithms",
    "curves",
    "groups",
    "maxprotocol",
    "minprotocol",
    "protocol",
    "signaturealgorithms",
];

/// `[section]` and `name = value`, as OpenSSL and MySQL write them.
pub(super) fn openssl(reader: &mut Reader, text: &str) {
    let rows = joined(text);
    let sections: HashSet<&str> = rows
        .iter()
        .filter_map(|(_, row)| row.trim().strip_prefix('[')?.split(']').next())
        .map(str::trim)
        .collect();
    for (line, row) in &rows {
        let row = row.trim();
        // OpenSSL has the first, with or without `=`, and MySQL the others.
        let include = [".include", "!includedir", "!include"]
            .iter()
            .find_map(|word| row.strip_prefix(word))
            .filter(|path| path.starts_with([' ', '\t', '=']));
        if let Some(path) = include {
            let path = path.trim_start_matches([' ', '\t', '=']);
            reader.includes(&variables(uncommented(path)), *line);
            continue;
        }
        if row.is_empty() || row.starts_with(['#', ';', '[', '.']) {
            continue;
        }
        let Some((name, value)) = row.split_once('=') else {
            if names_any(row) {
                // It could be the rest of a password, so none of it is told.
                reader.missed("", *line, UNKNOWN);
            }
            continue;
        };
        let name = name.trim();
        // `1.commonName` has a number so that there can be several.
        let name = name.split_once('.').map_or(name, |(number, rest)| {
            match number.bytes().all(|byte| byte.is_ascii_digit()) {
                true => rest,
                false => name,
            }
        });
        let value = uncommented(value).trim();
        if sections.contains(value) {
            continue;
        }
        let value = variables(value);
        let is_command = COMMANDS.contains(&&*low(name));
        reader.setting(&Setting {
            name,
            shown: name,
            value: &value,
            line: *line,
            tls: is_command,
            named: false,
            kind: "",
            beside: &alone,
        });
    }
}

/// The value without what is said about it behind a `#`.
fn uncommented(value: &str) -> &str {
    let mut before = ' ';
    let end = value.char_indices().find(|(_, letter)| {
        let begins = *letter == '#' && matches!(before, ' ' | '\t');
        before = *letter;
        begins
    });
    &value[..end.map_or(value.len(), |(at, _)| at)]
}

/// Lines with those that a `\` at their end continues, and the number of the first.
pub(super) fn joined(text: &str) -> Vec<(u32, Cow<'_, str>)> {
    let mut rows: Vec<(u32, Cow<str>)> = Vec::new();
    let mut goes_on = false;
    for (number, row) in (1..).zip(text.lines()) {
        let (part, more) = match row.strip_suffix('\\') {
            Some(part) => (part, true),
            None => (row, false),
        };
        match rows.last_mut().filter(|_| goes_on) {
            Some((_, whole)) => whole.to_mut().push_str(part),
            None => rows.push((number, part.into())),
        }
        goes_on = more;
    }
    rows
}

/// `$dir`, `${dir}` and `$ENV::HOME`.
pub(super) fn variables(value: &str) -> String {
    let mut out = String::new();
    let mut rest = value;
    while let Some(at) = rest.find('$') {
        out.push_str(&rest[..at]);
        let name = rest[at + 1..].trim_start_matches(['{', '(']);
        let is_part = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == ':';
        let end = name.find(|c| !is_part(c)).unwrap_or(name.len());
        out.push(if is_crypto(&name[..end]) {
            OPEN_NAMED
        } else {
            OPEN
        });
        rest = name[end..].trim_start_matches(['}', ')']);
    }
    out.push_str(rest);
    out
}

/// `sshd_config` and `ssh_config`.
pub(super) fn ssh_settings(reader: &mut Reader, text: &str) {
    let mut is_first = true;
    for (line, row) in (1..).zip(text.lines()) {
        let row = row.trim();
        if row.is_empty() || row.starts_with('#') {
            continue;
        }
        let end = row.find([' ', '\t', '=']).unwrap_or(row.len());
        let (name, value) = row.split_at(end);
        if is_first {
            // Whatever it sets, it is for this.
            reader.found(ssh(), None, name, line, Evidence::Config);
            is_first = false;
        }
        let value = value.trim_start_matches([' ', '\t', '=']);
        let value = uncommented(value).trim().trim_matches('"');
        match &*low(name) {
            "ciphers"
            | "macs"
            | "kexalgorithms"
            | "hostkeyalgorithms"
            | "hostbasedkeytypes"
            | "hostbasedacceptedalgorithms"
            | "hostbasedacceptedkeytypes"
            | "pubkeyacceptedalgorithms"
            | "pubkeyacceptedkeytypes"
            | "casignaturealgorithms"
            | "gssapikexalgorithms" => ssh_list(reader, name, value, line, Evidence::Config),
            "fingerprinthash" => match super::names::algorithms(value) {
                Some(hash) => reader.set(&hash, name, line),
                None => reader.missed(name, line, UNKNOWN),
            },
            "hostkeyalias" => {}
            "include" => {
                for path in value.split_whitespace() {
                    reader.includes(path, line);
                }
            }
            _ if names_any(name) => reader.missed(name, line, UNKNOWN),
            _ => {}
        }
    }
}

/// `name:hash`, as Apache and Unix keep passwords.
pub(super) fn passwords(reader: &mut Reader, text: &str) {
    for (line, row) in (1..).zip(text.lines()) {
        let mut parts = row.split(':');
        let (Some(name), Some(hash)) = (parts.next(), parts.next()) else {
            continue;
        };
        // Whoever has none of these can't sign in with a password.
        let hash = hash.trim().trim_start_matches('!');
        if name.starts_with('#') || matches!(hash, "" | "*" | "x") {
            continue;
        }
        match hash.starts_with(['$', '{']) {
            true => reader.setting(&Setting {
                name: "password",
                shown: "password",
                value: hash,
                line,
                tls: false,
                named: false,
                kind: "",
                beside: &alone,
            }),
            // The oldest way of `crypt`, which has no mark, or a digest.
            false => reader.missed("password", line, UNKNOWN),
        }
    }
}
