//! Settings with one to a line: those of OpenSSL, and those of SSH.

use super::{
    super::{algorithms::ssh, tls_version, Evidence, TlsBounds},
    meaning::{
        alone, is_crypto, is_open, low, names_any, ssh_list, Reader, Setting, CHOSEN, OPEN,
        OPEN_NAMED, UNKNOWN,
    },
};
use std::{
    borrow::Cow,
    collections::{BTreeMap, HashSet},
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
    let rows = joined(text);
    let sections: HashSet<&str> = rows
        .iter()
        .filter_map(|(_, row)| row.trim().strip_prefix('[')?.split(']').next())
        .map(str::trim)
        .collect();
    let mut section = "";
    let mut bounds: BTreeMap<&str, TlsBounds> = BTreeMap::new();
    for (line, row) in &rows {
        let row = row.trim();
        if let Some((name, _)) = row.strip_prefix('[').and_then(|tail| tail.split_once(']')) {
            section = name.trim();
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
        let key = low(name);
        if matches!(&*key, "minprotocol" | "maxprotocol") {
            let version = super::names::version(&value, true);
            if version.is_none() {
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
            if let Some(excluded) = protocol_exclusions(&value) {
                if excluded != 0 || bounds.contains_key(section) {
                    let pair = bounds.entry(section).or_default();
                    pair.excluded = excluded;
                    if excluded != 0 && pair.place.is_none() {
                        pair.place = Some(reader.place(name, *line, Evidence::Config));
                    }
                }
            } else if let Some(pair) = bounds.get_mut(section) {
                pair.excluded = 0;
            }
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
        pair.tell(reader.into);
    }
}

fn protocol_exclusions(value: &str) -> Option<u16> {
    let mut excluded = 0;
    for word in value.split(',').map(str::trim) {
        let version = word.trim_start_matches(['+', '-']);
        if version.eq_ignore_ascii_case("all") {
            excluded = 0;
            continue;
        }
        let bit = 1 << tls_version(super::names::version(version, false)?)?;
        if word.starts_with('-') {
            excluded |= bit;
        } else {
            excluded &= !bit;
        }
    }
    Some(excluded)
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
