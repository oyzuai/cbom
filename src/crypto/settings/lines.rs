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
use std::{borrow::Cow, collections::HashSet};

/// The names that OpenSSL's own commands have in its settings.
pub(super) const COMMANDS: &[&str] = &[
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

/// `[section]` and `name = value`, as OpenSSL and MySQL write them.
pub(super) fn openssl(reader: &mut Reader, text: &str) {
    let rows = joined(text);
    let sections: HashSet<&str> = rows
        .iter()
        .filter_map(|(_, row)| row.trim().strip_prefix('[')?.split(']').next())
        .map(str::trim)
        .collect();
    let mut section = "default";
    let mut groups = BTreeMap::new();
    let mut included_at = None;
    for (line, row) in &rows {
        let row = row.trim();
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
        if let Some((name, _)) = row.strip_prefix('[').and_then(|row| row.split_once(']')) {
            section = name.trim();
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
        let (group_section, command) = name.split_once("::").unwrap_or((section, name));
        let command = command.split_once('.').map_or(command, |(_, name)| name);
        let value = uncommented(value).trim();
        if super::tls_groups::is_openssl_command(command) {
            let value = ['"', '\'']
                .iter()
                .find_map(|quote| value.strip_prefix(*quote)?.strip_suffix(*quote))
                .unwrap_or(value);
            if let Some((previous, name, line)) =
                groups.insert(group_section, (value, command, *line))
            {
                super::tls_groups::group_inventory(reader, &variables(previous), name, line);
            }
            continue;
        }
        // `1.commonName` has a number so that there can be several.
        let name = name.split_once('.').map_or(name, |(number, rest)| {
            match number.bytes().all(|byte| byte.is_ascii_digit()) {
                true => rest,
                false => name,
            }
        });
        if name.eq_ignore_ascii_case("MinProtocol") || name.eq_ignore_ascii_case("MaxProtocol") {
            let literal = ['"', '\'']
                .into_iter()
                .find_map(|quote| value.strip_prefix(quote)?.strip_suffix(quote))
                .unwrap_or(value);
            reader.openssl_bound(
                name,
                *line,
                &variables(literal),
                name.eq_ignore_ascii_case("MinProtocol"),
            );
            continue;
        }
        if sections.contains(value) {
            continue;
        }
        let is_command = COMMANDS.contains(&&*low(name));
        reader.setting(&Setting {
            name,
            shown: name,
            value: &variables(value),
            line: *line,
            tls: is_command,
            named: false,
            kind: "",
            beside: &alone,
        });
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
        if included_at.is_some() {
            super::tls_groups::group_inventory(reader, &value, name, line);
        } else {
            super::tls_groups::offers(reader, &value, name, line, true);
        }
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
            _ if reader.go_curves(name, value, name, line) => {}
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
