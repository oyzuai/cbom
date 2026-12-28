//! Settings with one to a line: those of OpenSSL, and those of SSH.

use super::{
    super::{algorithms::ssh, tls_version, Evidence, TlsBounds},
    meaning::{
        alone, is_crypto, is_open, low, names_any, setting_value, ssh_list, Reader, Setting,
        CHOSEN, OPEN, OPEN_NAMED, TOO_MUCH, UNKNOWN,
    },
};
use std::{
    borrow::Cow,
    collections::{BTreeMap, HashMap, VecDeque},
};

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
    const MAX_SECTIONS: usize = 4096;
    const MAX_COMMANDS: usize = 8192;
    let rows = joined(text);
    let mut sections = HashMap::new();
    let mut headers = VecDeque::new();
    let mut last = HashMap::new();
    let mut section = 0;
    let mut limit = None;
    for (line, row) in &rows {
        let row = row.trim();
        if let Some((name, _)) = row.strip_prefix('[').and_then(|tail| tail.split_once(']')) {
            let next = sections.len() + 1;
            section = *sections.entry(name.trim()).or_insert(next);
            if section > MAX_SECTIONS || headers.len() == MAX_COMMANDS {
                limit = Some(*line);
                break;
            }
            headers.push_back((*line, section));
        } else if let Some((name, _)) = row.split_once('=') {
            let name = name.trim();
            if !name.starts_with(['#', ';', '.', '['])
                && matches!(
                    &*low(command_name(name)),
                    "protocol" | "minprotocol" | "maxprotocol"
                )
            {
                last.insert((section, name), *line);
                if last.len() > MAX_COMMANDS {
                    limit = Some(*line);
                    break;
                }
            }
        }
    }
    let mut section = 0;
    let mut bounds: BTreeMap<usize, TlsBounds> = BTreeMap::new();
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
        let written_name = name.trim();
        let name = command_name(written_name);
        let value = setting_value(uncommented(value));
        if sections.contains_key(value)
            || last
                .get(&(section, written_name))
                .is_some_and(|end| line != end)
        {
            continue;
        }
        let value = variables(value);
        let key = low(name);
        if matches!(&*key, "minprotocol" | "maxprotocol") {
            if !reader.value_fits(&value) {
                reader.missed(name, *line, TOO_MUCH);
                bounds.entry(section).or_default().add(
                    key == "minprotocol",
                    None,
                    reader.place(name, *line, Evidence::Config),
                );
                continue;
            }
            let version = super::names::version(&value, true);
            if version.is_none() && !value.eq_ignore_ascii_case("none") {
                reader.missed(name, *line, if is_open(&value) { CHOSEN } else { UNKNOWN });
            }
            bounds.entry(section).or_default().add(
                key == "minprotocol",
                version,
                reader.place(name, *line, Evidence::Config),
            );
            continue;
        }
        if key == "protocol" && !sections.is_empty() {
            let pair = bounds.entry(section).or_default();
            if !reader.value_fits(&value) {
                pair.excluded = 0;
                reader.missed(name, *line, TOO_MUCH);
                continue;
            }
            let (excluded, enabled, complete) = protocol_edits(&value, pair.excluded, pair.enabled);
            if complete || enabled != pair.enabled || is_open(&value) {
                (pair.excluded, pair.enabled) = (excluded, enabled);
                if (excluded != 0 || enabled != 0 || !complete) && pair.place.is_none() {
                    pair.place = Some(reader.place(name, *line, Evidence::Config));
                }
                if !complete {
                    reader.missed(name, *line, if is_open(&value) { CHOSEN } else { UNKNOWN });
                }
                continue;
            }
            pair.excluded = 0;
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
    for pair in bounds.into_values() {
        pair.tell(reader.into, limit.is_some());
    }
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

fn protocol_edits(value: &str, mut excluded: u16, mut enabled: u16) -> (u16, u16, bool) {
    for word in value.split(',').map(str::trim) {
        let version = word.strip_prefix(['+', '-']).unwrap_or(word);
        if version.eq_ignore_ascii_case("all") {
            if word.starts_with('-') {
                excluded = 0b1111_1110;
                enabled = 0;
            } else {
                excluded = 0;
            }
            continue;
        }
        let Some(index) = super::names::version(version, false).and_then(tls_version) else {
            return (0, enabled, false);
        };
        let bit = 1 << index;
        if word.starts_with('-') {
            excluded |= bit;
            enabled &= !bit;
        } else {
            excluded &= !bit;
            enabled |= bit;
        }
    }
    (excluded, enabled, true)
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
