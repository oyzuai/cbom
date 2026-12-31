//! Fedora crypto-policies. A profile is a selector, never an algorithm list.
//! Keep the small inputs until all selectors in this artifact are known.
//! Raw configuration stays in memory, outside the serialized layer cache.

use super::{java, lines, names, vpn, Budget, Cryptography, File, Reader, UNKNOWN};
use std::collections::{BTreeMap, BTreeSet};

pub(in crate::crypto) struct Pending {
    path: String,
    text: String,
    work: usize,
}

fn profile(name: &str) -> bool {
    matches!(name, "DEFAULT" | "LEGACY" | "FIPS" | "FUTURE")
}

fn selector(text: &str) -> Option<&str> {
    let mut rows = text
        .lines()
        .map(|s| s.split('#').next().unwrap_or_default().trim())
        .filter(|s| !s.is_empty());
    let name = rows.next()?;
    let mut parts = name.split(':');
    (name.len() <= 80
        && rows.next().is_none()
        && profile(parts.next()?)
        && parts.all(|m| {
            matches!(
                m,
                "SHA1"
                    | "NO-SHA1"
                    | "AD-SUPPORT"
                    | "AD-SUPPORT-LEGACY"
                    | "OSPP"
                    | "NO-HMAC-SHA1"
                    | "NO-PQ"
                    | "TEST-PQ"
                    | "GOST"
                    | "ECDHE-ONLY"
                    | "NO-CAMELLIA"
                    | "NO-ENFORCE-EMS"
                    | "PQ"
            )
        }))
    .then_some(name)
}

fn split(path: &str) -> Option<(&str, &str, &str)> {
    let (root, rest) = path.rsplit_once("crypto-policies/")?;
    let prefix = |s: &str| {
        root.strip_suffix(s)
            .filter(|r| r.is_empty() || r.ends_with('/'))
    };
    if let Some(root) = prefix("etc/") {
        if rest == "config" {
            return Some((root, "", ""));
        }
        let backend = rest.strip_prefix("back-ends/")?.strip_suffix(".config")?;
        return (!backend.is_empty() && !backend.contains('/')).then_some((root, "", backend));
    }
    let (policy, file) = rest.split_once('/')?;
    let backend = file.strip_suffix(".txt")?;
    (profile(policy) && !backend.is_empty() && !backend.contains('/')).then_some((
        prefix("usr/share/")?,
        policy,
        backend,
    ))
}

pub(in crate::crypto) fn remember(into: &mut Cryptography, file: &File) -> bool {
    if !file.path.contains("crypto-policies/") || split(file.path).is_none() {
        return false;
    }
    if !super::is_text(file.bytes) {
        into.missed(file.path, "has a non-text system crypto policy");
        return false;
    }
    let size = file.bytes.len();
    let work = (128 << 10) + size.saturating_mul(32);
    if size > 32 << 10
        || into.policies.len() >= 512
        || file.budget.spend(work).is_none()
        || !into.keep(size + file.path.len() + 128)
    {
        into.missed(
            file.path,
            "has more system crypto policy settings than could be read",
        );
    } else if let Ok(text) = std::str::from_utf8(file.bytes) {
        into.policies.push(Pending {
            path: file.path.to_owned(),
            text: text.to_owned(),
            work,
        });
    } else {
        into.missed(file.path, "has an unreadable system crypto policy");
    }
    true
}

pub(in crate::crypto) fn finish(into: &mut Cryptography) {
    let pending = std::mem::take(&mut into.policies);
    let mut selected = BTreeMap::new();
    let mut written = BTreeSet::new();
    for item in &pending {
        let (root, profile, backend) = split(&item.path).unwrap();
        if backend.is_empty() {
            let name = selector(&item.text);
            if name.is_none() {
                into.missed(&item.path, "has an unknown system crypto policy")
            }
            if selected.insert(root, (name, &item.path)).is_some() {
                selected.insert(root, (None, &item.path));
                into.missed(&item.path, "has multiple system crypto policy selectors");
            }
        } else if profile.is_empty() {
            written.insert((root, backend));
        }
    }
    let mut seen = BTreeSet::new();
    for item in &pending {
        let (root, profile, backend) = split(&item.path).unwrap();
        if backend.is_empty() {
            continue;
        }
        let policy = selected.get(root).and_then(|(name, _)| *name);
        if !profile.is_empty() && (policy != Some(profile) || written.contains(&(root, backend))) {
            continue;
        }
        let label = format!("system crypto policy {}", policy.unwrap_or("(unknown)"));
        if profile.is_empty() {
            seen.insert(root);
        }
        let caller = if profile.is_empty() {
            label
        } else {
            format!("{label} packaged template (activation unknown)")
        };
        let budget = Budget::of(item.work);
        let file = File {
            path: &item.path,
            bytes: item.text.as_bytes(),
            budget: &budget,
        };
        let mut reader = Reader {
            into,
            file: &file,
            before: 0,
            flat: false,
            caller: Some(caller),
            source: None,
            depth: 0,
            installed: false,
            said: 0,
            next_key: 0,
            reason_limit: None,
        };
        read(&mut reader, backend, &item.text);
    }
    for (root, (name, path)) in selected {
        if let Some(name) = name {
            if !seen.contains(root) {
                into.missed(path,format!("selects system crypto policy {name} but its active back-end files are unavailable"));
            } else {
                into.note(path, format!("selects system crypto policy {name}"));
            }
        }
    }
}

fn read(reader: &mut Reader, backend: &str, text: &str) {
    if text.lines().count() > 512 || text.lines().any(|row| row.len() > 8192) {
        return reader.missed("", 1, "has too many system crypto policy settings");
    }
    match backend {
        "opensslcnf" => lines::openssl(reader, text),
        "openssl" => lines::openssl(reader, &format!("CipherString = {}", text.trim())),
        "openssh" | "opensshserver" | "libssh" => {
            // The SSH reader also uses the first directive as evidence.
            // Only pass names from generated lists, never arbitrary text.
            let mut checked = String::new();
            for (line, row) in (1..).zip(text.lines()) {
                let name = row
                    .trim()
                    .split([' ', '\t', '='])
                    .next()
                    .unwrap_or_default();
                match name.to_ascii_lowercase().as_str() {
                    "ciphers"
                    | "macs"
                    | "gssapikexalgorithms"
                    | "kexalgorithms"
                    | "hostkeyalgorithms"
                    | "hostbasedacceptedalgorithms"
                    | "pubkeyacceptedalgorithms"
                    | "casignaturealgorithms" => checked.push_str(row),
                    "" => {}
                    _ if name.starts_with('#') => {}
                    _ => reader.missed("SSH", line, UNKNOWN),
                }
                checked.push('\n');
            }
            lines::ssh_settings(reader, &checked, true);
        }
        "krb5" => vpn::kerberos(reader, text),
        "javasystem" => java::properties(reader, text),
        "java" => {
            java::properties(reader, text);
            for (line, row) in (1..).zip(text.lines()) {
                let Some((key, value)) = row.split_once('=') else {
                    continue;
                };
                match key.trim() {
                    key @ ("jdk.certpath.disabledAlgorithms"
                    | "jdk.tls.disabledAlgorithms"
                    | "jdk.disabled.namedCurves") => exclusions(reader, key, value, line),
                    "jdk.tls.legacyAlgorithms" if !value.trim().is_empty() => {
                        reader.missed("Java", line, UNKNOWN)
                    }
                    _ => {}
                }
            }
        }
        "gnutls" | "nss" | "bind" => lists(reader, backend, text),
        "libreswan" => {
            return reader.missed(
                "",
                1,
                "has a Libreswan system crypto policy that is not read",
            )
        }
        _ => {
            return reader.missed(
                "",
                1,
                "has a system crypto policy back end that is not read",
            )
        }
    }
    if reader.said == 0 {
        reader.missed("", 1, "has no recognized system crypto policy algorithms")
    }
}

fn lists(reader: &mut Reader, backend: &str, text: &str) {
    let mut section = "";
    for (line, row) in (1..).zip(text.lines()) {
        let row = row.trim();
        if row.is_empty() || row.starts_with('#') {
            continue;
        }
        match backend {
            "gnutls" => {
                if row.starts_with('[') {
                    section = row;
                    continue;
                }
                if section != "[overrides]" {
                    continue;
                }
                let (key, value) = row.split_once('=').unwrap_or_default();
                let key = key.trim();
                match key {
                    "secure-hash"
                    | "secure-sig"
                    | "secure-sig-for-cert"
                    | "tls-enabled-cipher"
                    | "tls-enabled-kx"
                    | "enabled-curve" => one(reader, key, value.trim(), line),
                    "tls-enabled-group" => {
                        match value.trim().strip_prefix("GROUP-").and_then(names::group) {
                            Some(group) => {
                                reader.named_group(group, key, line, super::super::Evidence::Config)
                            }
                            None => reader.missed(key, line, UNKNOWN),
                        }
                    }
                    "enabled-version" => match names::version(value.trim(), false) {
                        Some(version) => {
                            reader.tls(key, line).versions.insert(version);
                        }
                        None => reader.missed(key, line, UNKNOWN),
                    },
                    "tls-enabled-mac" if value.trim() != "AEAD" => {
                        one(reader, key, &format!("HMAC-{}", value.trim()), line)
                    }
                    "tls-enabled-mac" | "min-verification-profile" => {}
                    _ => reader.missed("GnuTLS", line, UNKNOWN),
                }
            }
            "nss" => {
                let Some(config) = row
                    .strip_prefix("config=\"")
                    .and_then(|s| s.strip_suffix('"'))
                else {
                    continue;
                };
                for rule in config.split_ascii_whitespace() {
                    if rule == "disallow=ALL" {
                        continue;
                    }
                    let Some(list) = rule.strip_prefix("allow=") else {
                        reader.missed("NSS", line, UNKNOWN);
                        continue;
                    };
                    for (index, token) in list.split(':').enumerate() {
                        if index >= 256 {
                            return reader.missed("NSS", line, UNKNOWN);
                        }
                        // NSS puts protocol bounds in the same allow list as algorithms.
                        // Preserve the lower bound without assuming an upper version.
                        if token.contains('=') {
                            let (key, version) = match token {
                                "tls-version-min=tls1.0" => ("NSS tls-version-min", "1.0"),
                                "tls-version-min=tls1.2" => ("NSS tls-version-min", "1.2"),
                                "tls-version-min=tls1.3" => ("NSS tls-version-min", "1.3"),
                                "dtls-version-min=dtls1.0" => ("NSS dtls-version-min", "DTLS 1.0"),
                                "dtls-version-min=dtls1.2" => ("NSS dtls-version-min", "DTLS 1.2"),
                                _ => {
                                    reader.missed("NSS", line, UNKNOWN);
                                    continue;
                                }
                            };
                            reader
                                .tls_versions(
                                    key,
                                    line,
                                    super::super::TlsVersions::bound(version, true),
                                )
                                .versions
                                .insert(version);
                            continue;
                        }
                        let (value, scope) = token.split_once('/').unwrap_or((token, ""));
                        let symbol = match scope {
                            "" => "NSS allow",
                            "ssl" => "NSS allow (ssl)",
                            "ssl-key-exchange" => "NSS allow (ssl-key-exchange)",
                            "smime-key-exchange" => "NSS allow (smime-key-exchange)",
                            "pkcs12" => "NSS allow (pkcs12)",
                            "pkcs12,smime" => "NSS allow (pkcs12,smime)",
                            "ssl-key-exchange,pkcs12" => "NSS allow (ssl-key-exchange,pkcs12)",
                            "pkcs12-legacy" => "NSS allow (pkcs12-legacy)",
                            "pkcs12-legacy,smime" => "NSS allow (pkcs12-legacy,smime)",
                            "pkcs12-legacy,smime-legacy" => {
                                "NSS allow (pkcs12-legacy,smime-legacy)"
                            }
                            _ => {
                                reader.missed("NSS", line, UNKNOWN);
                                continue;
                            }
                        };
                        one(reader, symbol, value, line);
                    }
                }
            }
            _ => match row {
                "disable-algorithms \".\" {" => section = "BIND disable-algorithms",
                "disable-ds-digests \".\" {" => section = "BIND disable-ds-digests",
                "};" => section = "",
                _ if !section.is_empty() && row.ends_with(';') => {
                    exclusions(reader, section, row.trim_end_matches(';'), line)
                }
                _ => reader.missed("BIND", line, UNKNOWN),
            },
        }
    }
}

fn one(reader: &mut Reader, key: &str, value: &str, line: u32) {
    if reader.file.budget.spend(128).is_none() {
        return reader.missed(key, line, UNKNOWN);
    }
    match names::algorithms(value) {
        Some(list) => reader.set(&list, key, line),
        None => reader.missed(key, line, UNKNOWN),
    }
}

// Refused algorithms are configuration notes. They do not provide evidence
// that any program uses one of them.
fn exclusions(reader: &mut Reader, key: &str, values: &str, line: u32) {
    let mut names = BTreeSet::new();
    for (i, value) in values.split(',').enumerate() {
        if i >= 256 || reader.file.budget.spend(128).is_none() {
            return reader.missed(key, line, UNKNOWN);
        }
        let value = value.trim();
        match value {
            "RSAMD5" | "RSASHA1" | "NSEC3RSASHA1" | "NSEC3DSA" | "ECCGOST" | "GOST" | "DSA"
                if key.starts_with("BIND") =>
            {
                names.insert(value);
            }
            _ => match names::algorithms(value) {
                Some(list) => names.extend(list.into_iter().map(|alg| alg.name)),
                None => reader.missed(key, line, UNKNOWN),
            },
        }
    }
    if !names.is_empty() {
        let label = reader.caller.as_deref().unwrap_or_default();
        let excluded = names.into_iter().collect::<Vec<_>>().join(", ");
        reader.into.note(
            reader.file.path,
            format!("{label} lists these components in {key} exclusions ({excluded})"),
        );
        reader.said += 1;
    }
}
