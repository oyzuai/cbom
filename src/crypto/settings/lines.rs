//! Line-based settings, including OpenSSL and SSH.

use super::{
    super::{algorithms::ssh, Evidence},
    meaning::{
        alone, begins_kept, has_kept, is_crypto, lists_packages, low, may_be_kept, names_any,
        ssh_list, Reader, Setting, SettingPath, OPEN, OPEN_NAMED, OTHER_SETTINGS, TOO_MUCH,
        UNKNOWN,
    },
    Format,
};
use std::{
    borrow::Cow,
    collections::{BTreeMap, HashSet},
};

const MAX_ROWS: usize = 1 << 16;

/// The fallback has no rules for any one program. Check the whole file before
/// giving the table of meanings any settings.
pub(super) fn plain(reader: &mut Reader, text: &str, format: Format) {
    if reader.file.budget.spend(2 * text.len()).is_none() {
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
            .then(|| {
                rows.pop()
                    .map_or((1, false), |(line, row)| (line, relevant(&row)))
            });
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
    trailing: Option<(u32, bool)>,
) {
    let mut section = "";
    let mut sections = HashSet::new();
    let mut rows = Vec::new();
    let mut unsigned = None;
    let mut signed = false;
    let mut unread = None;
    let mut unsupported = trailing.is_some();
    let mut depth = 0;
    let is_project = reader.is_project();
    let mut in_packages = false;
    // Also one that can't be read otherwise, such as `testenv:lint`.
    let mut under = "";
    let mut section_lists = false;
    let compatible = matches!(format, Format::Ini | Format::Env);
    for (line, row) in input {
        // More lines of a list are indented.
        let is_more = row.starts_with([' ', '\t']);
        let (row, valid) = plain_text(row.trim(), &mut depth);
        if is_project && !row.is_empty() {
            in_packages = is_more && in_packages
                || !row.starts_with('[')
                    && (section_lists
                        || lists_packages(
                            reader.file.name(),
                            under.split('.').chain([assignment(row).0]),
                        ));
            if in_packages {
                continue;
            }
        }
        if !valid {
            unsupported = true;
            if unread.is_none() && relevant(row) {
                unread = Some(line);
            }
            continue;
        }
        if row.is_empty() {
            continue;
        }
        if let Some(heading) = row.strip_prefix('[').and_then(|row| row.strip_suffix(']')) {
            let heading = heading.trim();
            under = heading;
            section_lists = is_project && lists_packages(reader.file.name(), heading.split('.'));
            if !plain_name(heading) {
                unsupported = true;
                if unread.is_none() && relevant(row) {
                    unread = Some(line);
                }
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
            unsupported = true;
            if unread.is_none() && relevant(row) {
                unread = Some(line);
            }
            continue;
        }
        if rows.len() == MAX_ROWS || reader.file.budget.spend(64).is_none() {
            return reader.missed("", line, TOO_MUCH);
        }
        if with_sign.is_some() {
            signed = true;
        } else if unsigned.is_none() && relevant(row) {
            unsigned = Some(line);
        }
        rows.push((section, name, value, line, with_sign.is_some()));
    }
    let signed_only = signed || unsupported;
    if let Some(line) = unread
        .into_iter()
        .chain(unsigned.filter(|_| signed_only))
        .chain(trailing.and_then(|(line, relevant)| relevant.then_some(line)))
        .min()
    {
        reader.missed("", line, OTHER_SETTINGS);
    }
    for (section, original, value, line, with_sign) in rows {
        if signed_only && !with_sign || sections.contains(value) {
            continue;
        }
        if reader
            .file
            .budget
            .spend(2 * (section.len() + original.len()))
            .is_none()
        {
            return reader.missed("", line, TOO_MUCH);
        }
        let (prefix, name) = original.rsplit_once('.').unwrap_or(("", original));
        let parents = section.split('.').chain(prefix.split('.'));
        let path = parents
            .filter(|part| !part.is_empty())
            .fold(SettingPath::default(), SettingPath::inside);
        let literal = enclosed(value, '\'');
        let value = literal.or_else(|| enclosed(value, '"')).unwrap_or(value);
        if compatible && with_sign {
            let command = COMMANDS.contains(&&*low(name));
            reader.compatible_line(path, original, value, line, command, literal.is_some());
            continue;
        }
        if value.contains(['$', '{']) && reader.password_hash(value, &path.shown(name), line) {
            continue;
        }
        let filled = if literal.is_none() && value.contains('$') {
            Cow::Owned(variables(value))
        } else {
            Cow::Borrowed(value)
        };
        let said = reader.said;
        reader.generic(path, name, &filled, line);
        reader.unknown_password(said, value, &path.shown(name), line);
    }
}

fn relevant(row: &str) -> bool {
    let (name, rest) = assignment(row);
    let name = name.rsplit('.').next().unwrap_or(name);
    if holds_kept(row) {
        return true;
    }
    // A malformed assignment can still have an identifiable credential name.
    if rest.starts_with(['=', ':']) && plain_name(name) && super::meaning::is_secret(&low(name)) {
        return may_be_kept(rest[1..].trim(), true);
    }
    names_any(row)
}

/// Whether what is kept of a password is in a line, wherever that is.
fn holds_kept(row: &str) -> bool {
    let value = assignment(row).1.trim_start_matches(['=', ':']).trim();
    may_be_kept(value, false) || has_kept(row)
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
fn plain_text<'t>(text: &'t str, depth: &mut usize) -> (&'t str, bool) {
    let mut bytes = text.bytes().enumerate().peekable();
    let mut quote = None;
    let mut before = b' ';
    let mut valid = *depth == 0;
    while let Some((at, byte)) = bytes.next() {
        match quote {
            Some(b'"') if byte == b'\\' => {
                if bytes.next().is_none() {
                    valid = false;
                }
            }
            Some(end) if byte == end => quote = None,
            Some(_) => {}
            None if before.is_ascii_whitespace()
                && (matches!(byte, b'#' | b';')
                    || byte == b'/' && text[at..].starts_with("//")) =>
            {
                return (text[..at].trim_end(), valid);
            }
            None if matches!(byte, b'\'' | b'"') => quote = Some(byte),
            None if byte == b'{' && before == b'$' => {
                while bytes
                    .peek()
                    .is_some_and(|(_, b)| b.is_ascii_alphanumeric() || *b == b'_')
                {
                    bytes.next();
                }
                if matches!(bytes.peek(), Some((_, b'}'))) {
                    bytes.next();
                } else {
                    valid = false;
                    *depth += 1;
                }
            }
            // `{SSHA}` and what is kept of a password after it.
            None if byte == b'{' && begins_kept(&text[at..]) => {
                bytes.by_ref().find(|(_, byte)| *byte == b'}');
            }
            None if byte == b'{' => {
                valid = false;
                *depth += 1;
            }
            None if byte == b'}' => {
                valid = false;
                *depth = depth.saturating_sub(1);
            }
            None if byte == b';' && at + 1 == text.len() && holds_kept(text) => {
                return (&text[..at], valid);
            }
            None if matches!(byte, b';' | b'\\' | b'`') => valid = false,
            None => {}
        }
        before = byte;
    }
    (text, valid && quote.is_none())
}

const MAX_ROWS: usize = 1 << 16;

/// The fallback has no rules for any one program. Check the whole file before
/// giving the table of meanings any settings.
pub(super) fn plain(reader: &mut Reader, text: &str, format: Format) {
    if reader.file.budget.spend(2 * text.len()).is_none() {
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
            .then(|| {
                rows.pop()
                    .map_or((1, false), |(line, row)| (line, relevant(&row)))
            });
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
    trailing: Option<(u32, bool)>,
) {
    let mut section = "";
    let mut sections = HashSet::new();
    let mut rows = Vec::new();
    let mut unsigned = None;
    let mut signed = false;
    let mut unread = None;
    let mut unsupported = trailing.is_some();
    let mut depth = 0;
    let is_project = reader.is_project();
    let mut in_packages = false;
    // Also one that can't be read otherwise, such as `testenv:lint`.
    let mut under = "";
    let mut section_lists = false;
    let compatible = matches!(format, Format::Ini | Format::Env);
    for (line, row) in input {
        // More lines of a list are indented.
        let is_more = row.starts_with([' ', '\t']);
        let (row, valid) = plain_text(row.trim(), &mut depth);
        if is_project && !row.is_empty() {
            in_packages = is_more && in_packages
                || !row.starts_with('[')
                    && (section_lists
                        || lists_packages(
                            reader.file.name(),
                            under.split('.').chain([assignment(row).0]),
                        ));
            if in_packages {
                continue;
            }
        }
        if !valid {
            unsupported = true;
            if unread.is_none() && relevant(row) {
                unread = Some(line);
            }
            continue;
        }
        if row.is_empty() {
            continue;
        }
        if let Some(heading) = row.strip_prefix('[').and_then(|row| row.strip_suffix(']')) {
            let heading = heading.trim();
            under = heading;
            section_lists = is_project && lists_packages(reader.file.name(), heading.split('.'));
            if !plain_name(heading) {
                unsupported = true;
                if unread.is_none() && relevant(row) {
                    unread = Some(line);
                }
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
            unsupported = true;
            if unread.is_none() && relevant(row) {
                unread = Some(line);
            }
            continue;
        }
        if rows.len() == MAX_ROWS || reader.file.budget.spend(64).is_none() {
            return reader.missed("", line, TOO_MUCH);
        }
        if with_sign.is_some() {
            signed = true;
        } else if unsigned.is_none() && relevant(row) {
            unsigned = Some(line);
        }
        rows.push((section, name, value, line, with_sign.is_some()));
    }
    let signed_only = signed || unsupported;
    if let Some(line) = unread
        .into_iter()
        .chain(unsigned.filter(|_| signed_only))
        .chain(trailing.and_then(|(line, relevant)| relevant.then_some(line)))
        .min()
    {
        reader.missed("", line, OTHER_SETTINGS);
    }
    for (section, original, value, line, with_sign) in rows {
        if signed_only && !with_sign || sections.contains(value) {
            continue;
        }
        if reader
            .file
            .budget
            .spend(2 * (section.len() + original.len()))
            .is_none()
        {
            return reader.missed("", line, TOO_MUCH);
        }
        let (prefix, name) = original.rsplit_once('.').unwrap_or(("", original));
        let parents = section.split('.').chain(prefix.split('.'));
        let path = parents
            .filter(|part| !part.is_empty())
            .fold(SettingPath::default(), SettingPath::inside);
        let literal = enclosed(value, '\'');
        let value = literal.or_else(|| enclosed(value, '"')).unwrap_or(value);
        if compatible && with_sign {
            let command = COMMANDS.contains(&&*low(name));
            reader.compatible_line(path, original, value, line, command, literal.is_some());
            continue;
        }
        if value.contains(['$', '{']) && reader.password_hash(value, &path.shown(name), line) {
            continue;
        }
        let filled = if literal.is_none() && value.contains('$') {
            Cow::Owned(variables(value))
        } else {
            Cow::Borrowed(value)
        };
        let said = reader.said;
        reader.generic(path, name, &filled, line);
        reader.unknown_password(said, value, &path.shown(name), line);
    }
}

fn relevant(row: &str) -> bool {
    let (name, rest) = assignment(row);
    let name = name.rsplit('.').next().unwrap_or(name);
    if holds_kept(row) {
        return true;
    }
    // A malformed assignment can still have an identifiable credential name.
    if rest.starts_with(['=', ':']) && plain_name(name) && super::meaning::is_secret(&low(name)) {
        return may_be_kept(rest[1..].trim(), true);
    }
    names_any(row)
}

/// Whether what is kept of a password is in a line, wherever that is.
fn holds_kept(row: &str) -> bool {
    let value = assignment(row).1.trim_start_matches(['=', ':']).trim();
    may_be_kept(value, false) || has_kept(row)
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
fn plain_text<'t>(text: &'t str, depth: &mut usize) -> (&'t str, bool) {
    let mut bytes = text.bytes().enumerate().peekable();
    let mut quote = None;
    let mut before = b' ';
    let mut valid = *depth == 0;
    while let Some((at, byte)) = bytes.next() {
        match quote {
            Some(b'"') if byte == b'\\' => {
                if bytes.next().is_none() {
                    valid = false;
                }
            }
            Some(end) if byte == end => quote = None,
            Some(_) => {}
            None if before.is_ascii_whitespace()
                && (matches!(byte, b'#' | b';')
                    || byte == b'/' && text[at..].starts_with("//")) =>
            {
                return (text[..at].trim_end(), valid);
            }
            None if matches!(byte, b'\'' | b'"') => quote = Some(byte),
            None if byte == b'{' && before == b'$' => {
                while bytes
                    .peek()
                    .is_some_and(|(_, b)| b.is_ascii_alphanumeric() || *b == b'_')
                {
                    bytes.next();
                }
                if matches!(bytes.peek(), Some((_, b'}'))) {
                    bytes.next();
                } else {
                    valid = false;
                    *depth += 1;
                }
            }
            // `{SSHA}` and what is kept of a password after it.
            None if byte == b'{' && begins_kept(&text[at..]) => {
                bytes.by_ref().find(|(_, byte)| *byte == b'}');
            }
            None if byte == b'{' => {
                valid = false;
                *depth += 1;
            }
            None if byte == b'}' => {
                valid = false;
                *depth = depth.saturating_sub(1);
            }
            None if byte == b';' && at + 1 == text.len() && holds_kept(text) => {
                return (&text[..at], valid);
            }
            None if matches!(byte, b';' | b'\\' | b'`') => valid = false,
            None => {}
        }
        before = byte;
    }
    (text, valid && quote.is_none())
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

/// A TLS directive in a file whose reader already knows its program.
pub(super) fn tls_setting(reader: &mut Reader, name: &str, shown: &str, value: &str, line: u32) {
    let value = variables(value);
    reader.setting(&Setting {
        name,
        shown,
        value: &value,
        line,
        tls: true,
        named: false,
        kind: "",
        beside: &alone,
    });
}

pub(super) fn stunnel(reader: &mut Reader, text: &str) {
    if reader.file.budget.spend(text.len()).is_none()
        || text.lines().take(MAX_ROWS + 1).count() > MAX_ROWS
    {
        return reader.missed("", 1, TOO_MUCH);
    }
    for (line, row) in (1..).zip(text.lines()) {
        let row = row.trim();
        if row.is_empty()
            || row.starts_with([';', '#'])
            || row.starts_with('[') && row.ends_with(']')
        {
            continue;
        }
        let Some((name, value)) = row.split_once('=') else {
            if names_any(row) {
                reader.missed("", line, OTHER_SETTINGS);
            }
            continue;
        };
        let (name, value) = (name.trim(), value.trim());
        let known = low(name);
        match known.as_str() {
            // Its older name.
            "curve" => tls_setting(reader, "curves", name, value, line),
            "curves" | "ciphers" | "ciphersuites" | "sslversion" | "sslversionmin"
            | "sslversionmax" => {
                tls_setting(reader, name, name, value, line);
            }
            "config" => match value.split_once(':') {
                Some((command, value)) if COMMANDS.contains(&low(command).as_str()) => {
                    tls_setting(reader, command.trim(), name, value.trim(), line);
                }
                _ => reader.missed(name, line, UNKNOWN),
            },
            "include" => reader.includes(&variables(value), line),
            "options" if !value.is_empty() => reader.missed(name, line, UNKNOWN),
            _ if names_any(name) => reader.missed(name, line, UNKNOWN),
            _ => {}
        }
    }
}

/// Postfix continues an assignment on lines that start with a space or tab.
pub(super) fn postfix(reader: &mut Reader, text: &str) {
    if reader.file.budget.spend(text.len()).is_none() {
        return reader.missed("", 1, TOO_MUCH);
    }
    let mut assignment = None;
    let mut value = String::new();
    let mut last = BTreeMap::new();
    for (line, row) in (1..).zip(text.lines()) {
        if line as usize > MAX_ROWS {
            // An unread row could override one already seen.
            return reader.missed("", line, TOO_MUCH);
        }
        let part = row.trim();
        if part.is_empty() || part.starts_with('#') {
            continue;
        }
        if row.starts_with([' ', '\t']) && assignment.is_some() {
            value.push(' ');
            value.push_str(part);
            continue;
        }
        if let Some((name, line)) = assignment.take() {
            last.insert(name, (line, std::mem::take(&mut value)));
        }
        if let Some((name, part)) = part.split_once('=') {
            assignment = Some((name.trim(), line));
            value.push_str(part.trim());
        } else if names_any(part) {
            reader.missed("", line, OTHER_SETTINGS);
        }
    }
    if let Some((name, line)) = assignment {
        last.insert(name, (line, value));
    }
    let mut last: Vec<_> = last.into_iter().collect();
    last.sort_unstable_by_key(|(_, (line, _))| *line);
    for (name, (line, value)) in last {
        postfix_setting(reader, name, &value, line);
    }
}

fn postfix_setting(reader: &mut Reader, name: &str, value: &str, line: u32) {
    match name {
        "tls_eecdh_auto_curves"
        | "tls_eecdh_strong_curve"
        | "tls_eecdh_ultra_curve"
        | "tls_ffdhe_auto_groups" => {
            if value.is_empty() {
                reader.missed(name, line, super::meaning::LEFT);
            } else {
                tls_setting(reader, "groups", name, value, line);
            }
        }
        "tls_high_cipherlist"
        | "tls_medium_cipherlist"
        | "tls_low_cipherlist"
        | "tls_export_cipherlist"
        | "tls_null_cipherlist" => {
            tls_setting(reader, name, name, value, line);
        }
        _ if ["smtp_tls_", "smtpd_tls_", "lmtp_tls_"]
            .iter()
            .any(|start| {
                name.strip_prefix(start)
                    .is_some_and(|rest| matches!(rest, "ciphers" | "mandatory_ciphers"))
            }) =>
        {
            reader.missed(name, line, super::meaning::LEFT);
        }
        _ if ["smtp_tls_", "smtpd_tls_", "lmtp_tls_"]
            .iter()
            .any(|start| {
                name.strip_prefix(start)
                    .is_some_and(|rest| matches!(rest, "protocols" | "mandatory_protocols"))
            }) =>
        {
            if value.contains(['!', '>', '<']) {
                reader.missed(name, line, UNKNOWN);
            } else {
                tls_setting(reader, "protocols", name, value, line);
            }
        }
        _ if names_any(name) || names_any(value) => reader.missed(name, line, UNKNOWN),
        _ => {}
    }
}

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
pub(super) fn uncommented(value: &str) -> &str {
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
        if is_first || name.eq_ignore_ascii_case("KexAlgorithms") {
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
