//! Line-based settings, including OpenSSL and SSH.

use super::{
    super::{algorithms::ssh, tls_version, Evidence, TlsBounds},
    meaning::{
        alone, begins_kept, has_kept, is_crypto, is_open, lists_packages, low, may_be_kept,
        names_any, setting_value, ssh_list, ssl_protocol_version, Reader, Setting, SettingPath,
        SshChoice, CHOSEN, LEFT, OPEN, OPEN_NAMED, OTHER_SETTINGS, TOO_MUCH, UNKNOWN,
    },
    Format,
};
use std::{
    borrow::Cow,
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
};

const MAX_ROWS: usize = 1 << 16;

/// The fallback has no rules for any one program. Check the whole file before
/// giving the table of meanings any settings.
pub(super) fn plain(reader: &mut Reader, text: &str, format: Format) {
    if reader.file.budget.spend(2 * text.len()).is_none() {
        return reader.missed("", 1, TOO_MUCH);
    }
    let text = text.trim_start_matches('\u{feff}');
    // A peer may follow a long comment block. This text is already budgeted.
    if super::is_wireguard(text.as_bytes(), MAX_ROWS) {
        return super::vpn::wireguard(reader, text);
    }
    if format == Format::Plain && super::vpn::profile(text) {
        return super::vpn::openvpn(reader, text);
    }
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
    let mut groups = Vec::new();
    let mut curves = None;
    let mut includes = false;
    for (line, row) in (1..).zip(text.lines()) {
        let row = row.trim();
        if row.starts_with('[') && row.ends_with(']') {
            groups.push(curves.take());
            continue;
        }
        if row.is_empty() || row.starts_with([';', '#']) {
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
            "curve" | "curves" => {
                if let Some((value, name, line)) = curves.replace((value, name, line)) {
                    super::tls_groups::group_inventory(reader, &variables(value), name, line);
                }
            }
            "ciphers" | "ciphersuites" | "sslversion" | "sslversionmin" | "sslversionmax" => {
                tls_setting(reader, name, name, value, line);
            }
            "config" => match value.split_once(':') {
                Some((command, value)) if COMMANDS.contains(&low(command).as_str()) => {
                    let command = command.trim();
                    let value = value.trim();
                    if super::tls_groups::is_openssl_command(command) {
                        super::tls_groups::openssl_inventory(reader, &variables(value), name, line);
                    } else {
                        tls_setting(reader, command, name, value, line);
                    }
                }
                _ => reader.missed(name, line, UNKNOWN),
            },
            "include" => {
                includes = true;
                reader.missed_at(name, line, "includes an unresolved stunnel directory");
            }
            "verify" | "verifychain" | "verifypeer" | "requirecert" | "checkhost" | "checkip"
            | "checkemail" | "cafile" | "capath" | "cert" | "key" | "psksecrets"
            | "pskidentity" | "crlfile" | "crlpath" => {
                reader.missed_at(name, line, UNKNOWN);
            }
            "options" if !value.is_empty() => reader.missed(name, line, UNKNOWN),
            _ if names_any(name) => reader.missed(name, line, UNKNOWN),
            _ => {}
        }
    }
    groups.push(curves);
    let inherits = groups.len() == 1 || groups[1..].iter().any(Option::is_none);
    for (section, (value, name, line)) in groups
        .into_iter()
        .enumerate()
        .filter_map(|(section, groups)| groups.map(|groups| (section, groups)))
    {
        if includes || section == 0 && !inherits {
            super::tls_groups::openssl_inventory(reader, &variables(value), name, line);
        } else {
            super::tls_groups::offers(reader, &variables(value), name, line, true);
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
    const MAX_SECTIONS: usize = 4096;
    const MAX_COMMANDS: usize = 8192;
    let rows = joined(text);
    let mut sections = HashMap::from([("default", 0)]);
    let mut headers = VecDeque::new();
    let mut last = HashMap::new();
    let mut section = 0;
    let mut has_sections = false;
    let mut declared_default = false;
    let mut limit = None;
    for (line, row) in &rows {
        let row = row.trim();
        if let Some((name, _)) = row.strip_prefix('[').and_then(|tail| tail.split_once(']')) {
            let next = sections.len();
            let name = name.trim();
            section = *sections.entry(name).or_insert(next);
            declared_default |= name == "default";
            has_sections = true;
            if section > MAX_SECTIONS || headers.len() == MAX_COMMANDS {
                limit = Some(*line);
                break;
            }
            headers.push_back((*line, section));
        } else if let Some((name, _)) = row.split_once('=') {
            let (target, name) = openssl_assignment(name);
            if !row.starts_with(['#', ';', '['])
                && matches!(
                    &*low(command_name(name)),
                    "protocol" | "minprotocol" | "maxprotocol"
                )
            {
                let target = target.map_or(section, |name| {
                    has_sections = true;
                    let next = sections.len();
                    *sections.entry(name).or_insert(next)
                });
                last.insert((target, name), *line);
                if target > MAX_SECTIONS || last.len() > MAX_COMMANDS {
                    limit = Some(*line);
                    break;
                }
            }
        }
    }
    let mut section = 0;
    let mut bounds: BTreeMap<usize, TlsBounds> = BTreeMap::new();
    let mut groups = BTreeMap::new();
    let mut included_at = None;
    for (line, row) in &rows {
        if limit == Some(*line) {
            reader.missed("", *line, TOO_MUCH);
            break;
        }
        let row = row.trim();
        if let Some((_, id)) = headers.pop_front_if(|(header, _)| header == line) {
            section = id;
            continue;
        }
        // OpenSSL has the first, with or without `=`, and MySQL the others.
        let include = [".include", "!includedir", "!include"]
            .iter()
            .find_map(|word| row.strip_prefix(word))
            .filter(|path| path.is_empty() || path.starts_with([' ', '\t', '=']));
        if let Some(path) = include {
            included_at.get_or_insert(*line);
            let path = path.trim_start_matches([' ', '\t', '=']);
            reader.includes(&variables(uncommented(path)), *line);
            continue;
        }
        if row.is_empty() || row.starts_with(['#', ';', '[']) {
            continue;
        }
        let Some((name, value)) = row.split_once('=') else {
            if !row.starts_with('.') && names_any(row) {
                // It could be the rest of a password, so none of it is told.
                reader.missed("", *line, UNKNOWN);
            }
            continue;
        };
        let (target, written_name) = openssl_assignment(name);
        let target = target.map_or(Ok(section), |name| sections.get(name).copied().ok_or(name));
        let literal = setting_value(uncommented(value));
        let command = written_name
            .split_once('.')
            .map_or(written_name, |(_, name)| name);
        if super::tls_groups::is_openssl_command(command) {
            if let Some((previous, name, line)) = groups.insert(target, (literal, command, *line)) {
                super::tls_groups::group_inventory(reader, &variables(previous), name, line);
            }
            continue;
        }
        let name = command_name(written_name);
        let value = variables(literal);
        let key = low(name);
        let effective = target
            .ok()
            .and_then(|id| last.get(&(id, written_name)))
            .is_none_or(|end| line == end);
        if matches!(&*key, "minprotocol" | "maxprotocol") {
            let Ok(section) = target else {
                reader.missed(name, *line, UNKNOWN);
                continue;
            };
            let minimum = key == "minprotocol";
            let pair = bounds.entry(section).or_default();
            if !reader.value_fits(&value) {
                reader.missed(name, *line, TOO_MUCH);
                if effective {
                    pair.add(minimum, None, reader.place(name, *line, Evidence::Config));
                }
                continue;
            }
            let version = ssl_protocol_version(&value, true);
            pair.names.extend(version);
            if !effective {
                continue;
            }
            let place = reader.place(name, *line, Evidence::Config);
            if value.eq_ignore_ascii_case("none") {
                pair.clear(minimum, place);
                continue;
            }
            if version.is_none() {
                reader.missed(name, *line, if is_open(&value) { CHOSEN } else { UNKNOWN });
            }
            pair.add(minimum, version, place);
            continue;
        }
        if key == "protocol" && has_sections {
            let Ok(section) = target else {
                reader.missed(name, *line, UNKNOWN);
                continue;
            };
            let pair = bounds.entry(section).or_default();
            if !reader.value_fits(&value) {
                if effective {
                    pair.unread = true;
                    if pair.place.is_none() {
                        pair.place = Some(reader.place(name, *line, Evidence::Config));
                    }
                }
                reader.missed(name, *line, TOO_MUCH);
                continue;
            }
            let edits = protocol_edits(&value, pair, *line, effective);
            if !effective {
                continue;
            }
            if let Some(complete) = edits.or_else(|| (!pair.names.is_empty()).then_some(false)) {
                if pair.place.is_none() {
                    pair.place = Some(reader.place(name, *line, Evidence::Config));
                }
                if !complete {
                    reader.missed(name, *line, if is_open(&value) { CHOSEN } else { UNKNOWN });
                }
                continue;
            }
        }
        let section_name =
            (literal != "default" || declared_default) && sections.contains_key(literal);
        if !effective || written_name.starts_with('.') || section_name {
            continue;
        }
        let is_command = COMMANDS.contains(&&*key);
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
    for mut pair in bounds.into_values() {
        pair.included = included_at.is_some();
        if let Some(line) = pair.group.filter(|_| {
            pair.ranges
                .iter()
                .zip([1..6, 6..8])
                .any(|(range, mut supported)| {
                    let versions = pair.versions(range, u16::MAX, limit.is_some());
                    supported.any(|version| versions.answer(version).is_none())
                })
        }) {
            reader.missed("Protocol", line, LEFT);
        }
        pair.tell(reader.into, limit.is_some());
    }
    if let Some(line) = included_at.filter(|_| !groups.is_empty()) {
        reader.missed_at(
            ".include",
            line,
            "leaves the effective OpenSSL groups unresolved",
        );
    }
    for (value, name, line) in groups.into_values() {
        let value = variables(value);
        if included_at.is_some() || limit.is_some() {
            super::tls_groups::group_inventory(reader, &value, name, line);
        } else {
            super::tls_groups::offers(reader, &value, name, line, true);
        }
    }
}

fn openssl_assignment(name: &str) -> (Option<&str>, &str) {
    let name = name.trim();
    name.split_once("::")
        .map_or((None, name), |(section, key)| (Some(section), key))
}

fn command_name(name: &str) -> &str {
    name.split_once('.').map_or(name, |(prefix, rest)| {
        if prefix.bytes().all(|byte| byte.is_ascii_digit()) || COMMANDS.contains(&&*low(rest)) {
            rest
        } else {
            name
        }
    })
}

fn protocol_edits(value: &str, pair: &mut TlsBounds, line: u32, effective: bool) -> Option<bool> {
    let mut recognized = false;
    let mut complete = true;
    for word in value.split(',').map(str::trim) {
        let version = word.strip_prefix(['+', '-']).unwrap_or(word);
        if version.eq_ignore_ascii_case("all") {
            recognized = true;
            if !effective || !complete {
                continue;
            }
            if word.starts_with('-') {
                pair.excluded = 0b1111_1110;
                pair.enabled = 0;
                pair.group = None;
            } else {
                pair.excluded = 0;
                pair.group = Some(line);
            }
            continue;
        }
        let Some((version, index)) = super::names::version(version, false)
            .and_then(|version| Some((version, tls_version(version)?)))
        else {
            complete = false;
            continue;
        };
        recognized = true;
        if !word.starts_with('-') {
            pair.names.insert(version);
        }
        if !effective || !complete {
            continue;
        }
        let bit = 1 << index;
        let sibling = match version {
            "1.0" => "DTLS 1.0",
            "1.2" => "DTLS 1.2",
            "DTLS 1.0" => "1.0",
            "DTLS 1.2" => "1.2",
            _ => version,
        };
        let mask = bit | tls_version(sibling).map_or(0, |index| 1 << index);
        if word.starts_with('-') {
            pair.excluded |= mask;
            pair.enabled &= !mask;
        } else {
            pair.excluded &= !mask;
            pair.enabled |= bit;
        }
    }
    pair.unread |= effective && !complete;
    (recognized || is_open(value)).then_some(complete)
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

fn ssh_rows(text: &str) -> impl Iterator<Item = (u32, &str, &str)> {
    (1..).zip(text.lines()).filter_map(|(line, row)| {
        let row = row.trim();
        if row.is_empty() || row.starts_with('#') {
            return None;
        }
        let end = row.find([' ', '\t', '=']).unwrap_or(row.len());
        let (name, value) = row.split_at(end);
        let value = value.trim_start_matches([' ', '\t', '=']);
        Some((line, name, uncommented(value).trim().trim_matches('"')))
    })
}

/// `sshd_config` and `ssh_config`.
pub(super) fn ssh_settings(reader: &mut Reader, text: &str, fragment: bool) {
    // Look ahead for the first unconditional list, which also covers earlier lines.
    let global = if fragment {
        None
    } else if reader.file.budget.spend(text.len()).is_some() {
        ssh_rows(text)
            .take_while(|(_, name, _)| {
                !["Host", "Match", "Include"]
                    .iter()
                    .any(|word| word.eq_ignore_ascii_case(name))
            })
            .find(|(_, name, _)| name.eq_ignore_ascii_case("KexAlgorithms"))
            .map(|(line, name, value)| {
                (
                    line,
                    ssh_list(
                        reader,
                        name,
                        value,
                        line,
                        Evidence::Config,
                        SshChoice::Selected,
                    ),
                )
            })
    } else {
        reader.missed("", 0, TOO_MUCH);
        None
    };
    let mut is_first = true;
    for (line, name, value) in ssh_rows(text) {
        let covered = global.is_some_and(|(_, complete)| complete);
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
            | "gssapikexalgorithms" => {
                match global {
                    Some((at, _)) if at == line => {}
                    _ => {
                        let choice = if global.is_some() {
                            SshChoice::Shadowed
                        } else {
                            SshChoice::Unresolved
                        };
                        ssh_list(reader, name, value, line, Evidence::Config, choice);
                    }
                }
                reader.found(
                    ssh(),
                    covered.then_some("key-exchange"),
                    name,
                    line,
                    Evidence::Config,
                );
            }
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
        if is_first && !name.eq_ignore_ascii_case("KexAlgorithms") {
            reader.found(
                ssh(),
                covered.then_some("key-exchange"),
                name,
                line,
                Evidence::Config,
            );
        }
        is_first = false;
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
