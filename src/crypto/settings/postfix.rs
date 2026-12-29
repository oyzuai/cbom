//! Postfix's logical rows and per-service overrides.

use super::{
    lines::tls_setting,
    meaning::{
        is_place, low, names_any, Reader, BROKEN, CHOSEN, LEFT, OTHER_SETTINGS, TOO_MUCH, UNKNOWN,
    },
    names,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    mem,
};

const MAX_ROWS: usize = 1 << 16;

#[derive(Default)]
struct Row {
    text: String,
    lines: Vec<(usize, u32)>,
}

impl Row {
    fn at(&self, offset: usize) -> u32 {
        let index = self.lines.partition_point(|(start, _)| *start <= offset);
        self.lines[index - 1].1
    }

    fn add(&mut self, line: u32, text: &str) {
        if !self.text.is_empty() {
            self.text.push(' ');
        }
        self.lines.push((self.text.len(), line));
        self.text.push_str(text);
    }
}

pub(super) fn read(reader: &mut Reader, text: &str, master: bool) {
    if reader.file.budget.spend(text.len()).is_none()
        || text.lines().take(MAX_ROWS + 1).count() > MAX_ROWS
    {
        return reader.missed("", 1, TOO_MUCH);
    }
    let mut rows = Vec::new();
    let mut row = Row::default();
    for (line, physical) in (1..).zip(text.trim_start_matches('\u{feff}').lines()) {
        let part = physical.trim();
        if part.is_empty() || part.starts_with('#') {
            continue;
        }
        if !physical.starts_with([' ', '\t']) && !row.text.is_empty() {
            rows.push(mem::take(&mut row));
        }
        row.add(line, part);
    }
    if !row.text.is_empty() {
        rows.push(row);
    }
    if master {
        for row in &rows {
            service(reader, row);
        }
    } else {
        let mut settings = Settings::new();
        for row in &rows {
            if let Some((name, value)) = assignment(&row.text) {
                settings.insert(name, (row.at(0), value));
            } else if names_any(&row.text) {
                reader.missed("", row.at(0), OTHER_SETTINGS);
            }
        }
        read_settings(reader, &settings, false);
    }
}

type Settings<'t> = BTreeMap<&'t str, (u32, &'t str)>;

fn assignment(text: &str) -> Option<(&str, &str)> {
    let (name, value) = text.split_once('=')?;
    let name = name.trim();
    valid_name(name).then_some((name, value.trim()))
}

fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn argument<'t>(rest: &mut &'t str) -> Result<Option<&'t str>, ()> {
    *rest = rest.trim_start();
    if rest.is_empty() {
        return Ok(None);
    }
    let end = if rest.starts_with('{') {
        let mut depth = 0;
        let end = rest.bytes().enumerate().find_map(|(index, byte)| {
            match byte {
                b'{' => depth += 1,
                b'}' => depth -= 1,
                _ => {}
            }
            (depth == 0).then_some(index + 1)
        });
        let end = end.ok_or(())?;
        if !rest[end..].is_empty() && !rest[end..].starts_with(char::is_whitespace) {
            return Err(());
        }
        end
    } else {
        rest.find(char::is_whitespace).unwrap_or(rest.len())
    };
    let (arg, tail) = rest.split_at(end);
    *rest = tail;
    Ok(Some(arg))
}

fn service(reader: &mut Reader, row: &Row) {
    let mut rest = row.text.as_str();
    // Service name, transport, five process fields, and command.
    if (0..7).any(|_| !matches!(argument(&mut rest), Ok(Some(_)))) {
        return reader.missed("", row.at(0), BROKEN);
    }
    let command_line = row.at(row.text.len() - rest.trim_start().len());
    let Ok(Some(command)) = argument(&mut rest) else {
        return reader.missed("", command_line, BROKEN);
    };
    if !matches!(command, "tlsmgr" | "tlsproxy") && names_any(command) {
        reader.missed("", command_line, OTHER_SETTINGS);
    }
    let mut settings = Settings::new();
    loop {
        let line = row.at(row.text.len() - rest.trim_start().len());
        let arg = match argument(&mut rest) {
            Ok(Some(arg)) => arg,
            Ok(None) => break,
            Err(()) => return reader.missed("", line, BROKEN),
        };
        if arg == "--" || arg.starts_with("argv=") {
            let first = arg.strip_prefix("argv=").unwrap_or_default();
            if names_any(first) || names_any(rest) {
                reader.missed("service command", line, OTHER_SETTINGS);
            }
            break;
        }
        let Some(flags) = arg.strip_prefix('-') else {
            if names_any(arg) {
                reader.missed("", line, OTHER_SETTINGS);
            }
            continue;
        };
        let flags = flags.trim_start_matches(|ch| "cdDlSuvVz".contains(ch));
        let Some(attached) = flags.strip_prefix('o') else {
            if matches!(flags, "i" | "m" | "n" | "r" | "s" | "t")
                && !matches!(argument(&mut rest), Ok(Some(_)))
            {
                return reader.missed("", line, BROKEN);
            }
            if names_any(arg) {
                reader.missed("", line, OTHER_SETTINGS);
            }
            continue;
        };
        let end = if attached.is_empty() {
            match argument(&mut rest) {
                Ok(Some(value)) => value,
                _ => return reader.missed("-o", line, BROKEN),
            }
        } else {
            attached
        };
        let end = end
            .strip_prefix('{')
            .and_then(|end| end.strip_suffix('}'))
            .unwrap_or(end);
        let Some((name, value)) = assignment(end) else {
            return reader.missed("-o", line, BROKEN);
        };
        settings.insert(name, (line, value));
    }
    read_settings(reader, &settings, true);
}

fn reference(value: &str) -> Option<&str> {
    let value = value.strip_prefix('$')?;
    let name = value
        .strip_prefix('{')
        .and_then(|name| name.strip_suffix('}'))
        .unwrap_or(value);
    valid_name(name).then_some(name)
}

/// Only a whole, simple reference can be resolved locally. The expansion stays
/// in this file and is charged for each use.
fn resolve<'t>(
    reader: &mut Reader,
    settings: &Settings<'t>,
    value: &'t str,
) -> Result<&'t str, &'static str> {
    if !value.contains(['$', super::OPEN, super::OPEN_NAMED]) {
        return Ok(value);
    }
    let (_, value) = settings
        .get(reference(value).ok_or(CHOSEN)?)
        .ok_or(CHOSEN)?;
    reader.file.budget.spend(value.len()).ok_or(TOO_MUCH)?;
    if value.contains(['$', super::OPEN, super::OPEN_NAMED]) {
        return Err(CHOSEN);
    }
    Ok(value)
}

fn read_settings(reader: &mut Reader, settings: &Settings<'_>, service: bool) {
    let mut ordered: Vec<_> = settings.iter().collect();
    ordered.sort_unstable_by_key(|(_, (line, _))| *line);
    let mut aliases = BTreeSet::new();
    let mut other = Vec::new();
    for (&name, &(line, value)) in ordered {
        let (family, parameter) = parameter(name);
        if matches!(
            name,
            "smtp_sasl_mechanism_filter"
                | "lmtp_sasl_mechanism_filter"
                | "smtp_requiretls_policy"
                | "lmtp_requiretls_policy"
        ) || !family.is_empty() && parameter == "policy_maps"
        {
            if !value.is_empty() {
                reader.missed(name, line, "sets a Postfix policy that is not followed");
            }
            continue;
        }
        let choice = match parameter {
            "use_tls" | "enforce_tls" if !family.is_empty() => {
                if value.eq_ignore_ascii_case("no") {
                    continue;
                }
                match tls_level(settings, family, service) {
                    Some(level) => match resolve(reader, settings, level) {
                        Ok("") => {}
                        Ok(_) => continue,
                        Err(reason) => {
                            reader.missed(name, line, reason);
                            continue;
                        }
                    },
                    None => {
                        reader.missed(
                            name,
                            line,
                            "uses a Postfix TLS switch whose security level is open",
                        );
                        continue;
                    }
                }
                true
            }
            "security_level"
            | "level"
            | "wrappermode"
            | "protocols"
            | "mandatory_protocols"
            | "fingerprint_digest"
            | "ciphers"
            | "mandatory_ciphers"
            | "cipherlist"
            | "eecdh_grade"
            | "dh1024_param_file"
            | "dh512_param_file" => !family.is_empty(),
            "tls_high_cipherlist"
            | "tls_medium_cipherlist"
            | "tls_low_cipherlist"
            | "tls_export_cipherlist"
            | "tls_null_cipherlist"
            | "tls_eecdh_auto_curves"
            | "tls_eecdh_strong_curve"
            | "tls_eecdh_ultra_curve"
            | "tls_ffdhe_auto_groups" => true,
            "cert_file" | "key_file" | "chain_files" | "CAfile" | "CApath" | "dcert_file"
            | "dkey_file" | "eccert_file" | "eckey_file" | "trust_anchor_file" => {
                if !family.is_empty()
                    && !value.is_empty()
                    && !(family == "smtpd_" && parameter == "cert_file" && value == "none")
                {
                    reader.missed_at(name, line, "names TLS material that was not read");
                }
                continue;
            }
            "session_cache_database"
            | "session_cache_timeout"
            | "loglevel"
            | "loglevel_parameter"
            | "tls_random_source"
            | "tls_random_exchange_name"
            | "cyrus_sasl_config_path" => continue,
            _ => false,
        };
        if choice {
            match resolve(reader, settings, value) {
                Ok(resolved) => {
                    aliases.extend(reference(value));
                    setting(reader, name, parameter, resolved, line);
                }
                Err(reason) => reader.missed(name, line, reason),
            }
        } else {
            other.push((name, value, line));
        }
    }
    for (name, value, line) in other {
        if !aliases.contains(name)
            && !reader.go_curves(name, value, name, line)
            && (names_any(name) || !is_place(&low(name), value) && names_any(value))
        {
            reader.missed(name, line, UNKNOWN);
        }
    }
}

fn tls_level<'t>(settings: &Settings<'t>, family: &str, service: bool) -> Option<&'t str> {
    let (name, inherited) = match family {
        "postscreen_" => (
            "postscreen_tls_security_level",
            Some("smtpd_tls_security_level"),
        ),
        "tlsproxy_" => (
            "tlsproxy_tls_security_level",
            Some("smtpd_tls_security_level"),
        ),
        "tlsproxy_client_" => (
            "tlsproxy_client_security_level",
            Some("smtp_tls_security_level"),
        ),
        "smtpd_" => ("smtpd_tls_security_level", None),
        "smtp_" => ("smtp_tls_security_level", None),
        _ => ("lmtp_tls_security_level", None),
    };
    if let Some(&(_, value)) = settings.get(name) {
        return Some(value);
    }
    if service {
        return None;
    }
    if let Some(&(_, value)) = inherited.and_then(|name| settings.get(name)) {
        return Some(value);
    }
    (family == "smtpd_" || inherited == Some("smtpd_tls_security_level")).then_some("")
}

fn parameter(name: &str) -> (&str, &str) {
    for family in [
        "tlsproxy_client_",
        "tlsproxy_",
        "postscreen_",
        "smtpd_",
        "smtp_",
        "lmtp_",
    ] {
        if let Some(suffix) = name.strip_prefix(family) {
            if let Some(suffix) = suffix.strip_prefix("tls_") {
                return (family, suffix);
            }
            if family == "tlsproxy_client_" || matches!(suffix, "use_tls" | "enforce_tls") {
                return (family, suffix);
            }
        }
    }
    ("", name)
}

fn setting(reader: &mut Reader, name: &str, parameter: &str, value: &str, line: u32) {
    if value.split_ascii_whitespace().any(|word| {
        word.starts_with('/')
            || word.split_once(':').is_some_and(|(kind, _)| {
                matches!(
                    kind,
                    "file"
                        | "inline"
                        | "pcre"
                        | "regexp"
                        | "hash"
                        | "lmdb"
                        | "texthash"
                        | "static"
                        | "proxy"
                        | "cidr"
                )
            })
    }) && !matches!(parameter, "dh512_param_file" | "dh1024_param_file")
    {
        return reader.missed(name, line, "reads a Postfix value from an external source");
    }
    match parameter {
        "eecdh_grade" => match value {
            "" | "none" => {}
            "strong" | "ultra" => reader.missed(name, line, "selects a Postfix ECDH curve policy"),
            _ => reader.missed(name, line, UNKNOWN),
        },
        "dh512_param_file" | "dh1024_param_file" => {
            if !value.is_empty() {
                reader.missed(name, line, "uses DH parameters from a file");
            }
        }
        "security_level" | "level" => match value.to_ascii_lowercase().as_str() {
            "none" | "" => {}
            "may" | "encrypt" | "dane" | "dane-only" | "fingerprint" | "verify" | "secure" => {
                reader.tls(name, line);
            }
            _ => reader.missed(name, line, UNKNOWN),
        },
        "use_tls" | "enforce_tls" | "wrappermode" => match value.to_ascii_lowercase().as_str() {
            "yes" => {
                reader.tls(name, line);
            }
            "no" => {}
            _ => reader.missed(name, line, UNKNOWN),
        },
        "protocols" | "mandatory_protocols" => protocols(reader, name, value, line),
        "fingerprint_digest" => match names::algorithms(value) {
            Some(algorithms)
                if algorithms
                    .iter()
                    .all(|algorithm| algorithm.primitive == Some("hash")) =>
            {
                reader.set(&algorithms, name, line);
            }
            _ => reader.missed(name, line, UNKNOWN),
        },
        "ciphers" | "mandatory_ciphers" => reader.missed(name, line, LEFT),
        "tls_eecdh_auto_curves"
        | "tls_eecdh_strong_curve"
        | "tls_eecdh_ultra_curve"
        | "tls_ffdhe_auto_groups" => {
            if value.is_empty() {
                reader.missed(name, line, LEFT);
            } else {
                tls_setting(reader, "groups", name, value, line);
            }
        }
        _ => tls_setting(reader, "cipherlist", name, value, line),
    }
}

const VERSIONS: [(&str, &str, u32); 6] = [
    ("SSLv2", "SSL 2.0", 0x0200),
    ("SSLv3", "SSL 3.0", 0x0300),
    ("TLSv1", "1.0", 0x0301),
    ("TLSv1.1", "1.1", 0x0302),
    ("TLSv1.2", "1.2", 0x0303),
    ("TLSv1.3", "1.3", 0x0304),
];

fn index(word: &str, hex: bool) -> Option<usize> {
    let number = hex
        .then(|| {
            u32::from_str_radix(word.trim_start_matches("0x").trim_start_matches("0X"), 16).ok()
        })
        .flatten();
    VERSIONS
        .iter()
        .position(|(name, _, code)| word.eq_ignore_ascii_case(name) || number == Some(*code))
}

fn protocols(reader: &mut Reader, name: &str, value: &str, line: u32) {
    let mut on = [false; VERSIONS.len()];
    let mut off = [false; VERSIONS.len()];
    let (mut min, mut max) = (None, None);
    for word in value
        .split(|c: char| c.is_ascii_whitespace() || matches!(c, ',' | ':'))
        .filter(|s| !s.is_empty())
    {
        let (kind, version) = match word.strip_prefix(">=") {
            Some(version) => (">=", version),
            None => match word.strip_prefix("<=") {
                Some(version) => ("<=", version),
                None => match word.strip_prefix('!') {
                    Some(version) => ("!", version),
                    None => ("", word),
                },
            },
        };
        let Some(at) = index(version, kind != "!") else {
            return reader.missed(name, line, UNKNOWN);
        };
        match kind {
            ">=" => min = Some(at),
            "<=" => max = Some(at),
            "!" => off[at] = true,
            _ => on[at] = true,
        }
    }
    let explicit = on.contains(&true);
    if !explicit && min.is_none() && max.is_none() && !off.contains(&true) {
        return;
    }
    let floor = min.unwrap_or(0);
    let ceiling = max.unwrap_or(VERSIONS.len() - 1);
    if floor > ceiling {
        return reader.missed(name, line, UNKNOWN);
    }
    let versions = (floor..=ceiling)
        .filter(|&at| (!explicit || on[at]) && !off[at])
        .map(|at| VERSIONS[at].1);
    let mut versions = versions.peekable();
    if versions.peek().is_some() {
        reader.tls(name, line).versions.extend(versions);
    }
    if !explicit && max.is_none() {
        reader.missed(
            name,
            line,
            "sets a TLS version range without an upper bound",
        );
    }
}
