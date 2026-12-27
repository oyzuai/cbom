//! Joins an OpenSSL TLS import to the library in its own bundle, when known.

use super::{Names, WORK};
use crate::crypto::{
    algorithms::tls,
    knowledge::key_exchange::{Library, MACHINE, PROGRAM},
    shown, Cryptography, File,
};
use crate::{mark, turned, Look, SPENT};
use aho_corasick::AhoCorasick;
use std::collections::BTreeMap;

const MOST: usize = 100;
const SSL: &str = "libssl.so.3";
const CRYPTO: &str = "libcrypto.so.3";

#[derive(Default)]
pub(in crate::crypto) struct Inventory {
    libraries: BTreeMap<String, String>,
    crypto: BTreeMap<String, String>,
    packages: BTreeMap<String, (String, String)>,
    users: BTreeMap<String, Option<&'static str>>,
}

pub(in crate::crypto) fn package(into: &mut Cryptography, file: &File) -> Look {
    let Some((package, part)) = file.path.rsplit_once(".deb!/") else {
        return Ok(());
    };
    if !part.starts_with("control.tar") || !matches!(file.name(), "control" | "./control") {
        return Ok(());
    }
    if file.bytes.len() > 32 << 10 {
        return Err(WORK.into());
    }
    file.budget.spend(file.bytes.len()).ok_or(SPENT)?;
    let Ok(text) = std::str::from_utf8(file.bytes) else {
        return Ok(());
    };
    let field = |name: &str| {
        let mut lines = text.lines().filter_map(|line| line.strip_prefix(name));
        lines
            .next()
            .map(str::trim)
            .filter(|_| lines.next().is_none())
    };
    if !matches!(field("Package:"), Some("libssl3" | "libssl3t64")) {
        return Ok(());
    }
    let version = field("Version:")
        .and_then(|field| field.rsplit(':').next())
        .and_then(|field| field.split('-').next())
        .and_then(exact_version)
        .ok_or("does not give a concrete version of OpenSSL")?;
    let known = &mut into.native.openssl.packages;
    if known.len() == MOST {
        return Err(WORK.into());
    }
    known.insert(shown(package), (shown(version), shown(file.path)));
    Ok(())
}

fn exact_version(text: &str) -> Option<&str> {
    let digits = |part: &str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
    (text.len() <= 24 && text.split('.').count() == 3 && text.split('.').all(digits))
        .then_some(text)
}

fn banner<'a>(file: &File<'a>) -> Option<&'a str> {
    static MARK: [u8; 9] = turned(b"\0OpenSSL ");
    let search = AhoCorasick::new([mark(&MARK)]).ok()?;
    file.budget.spend(file.bytes.len())?;
    let mut version = None;
    for found in search.find_iter(file.bytes) {
        file.budget.spend(32)?;
        let text = &file.bytes[found.end()..];
        let end = text
            .iter()
            .take(32)
            .position(|byte| matches!(byte, b' ' | 0));
        let next = end
            .and_then(|end| std::str::from_utf8(&text[..end]).ok())
            .and_then(exact_version);
        if let Some(next) = next {
            if version.replace(next).is_some_and(|old| old != next) {
                return None;
            }
        }
    }
    version
}

pub(super) fn read(into: &mut Cryptography, file: &File, names: &Names, control: Option<bool>) {
    let uses_tls = |set: &std::collections::BTreeSet<String>| {
        [
            "SSL_CTX_new",
            "SSL_CTX_new_ex",
            "SSL_connect",
            "SSL_accept",
            "SSL_do_handshake",
        ]
        .iter()
        .any(|symbol| set.contains(*symbol))
    };
    let inventory = &mut into.native.openssl;
    if names.itself.as_deref() == Some(CRYPTO) {
        if inventory.crypto.len() == MOST {
            into.missed(file.path, WORK);
        } else {
            let version = banner(file).unwrap_or_default();
            inventory.crypto.insert(shown(file.path), shown(version));
        }
    } else if names.itself.as_deref() == Some(SSL) && uses_tls(&names.offers) {
        if inventory.libraries.len() == MOST {
            into.missed(file.path, WORK);
        } else {
            let version = banner(file).unwrap_or_default();
            inventory.libraries.insert(shown(file.path), shown(version));
        }
    } else if names.needs.iter().any(|library| library == SSL) && uses_tls(&names.calls) {
        if inventory.users.len() == MOST {
            into.missed(file.path, WORK);
            return;
        }
        let changes_groups = names.calls.iter().any(|name| {
            [
                "SSL_CTX_set1_groups",
                "SSL_set1_groups",
                "SSL_CTX_set1_curves",
                "SSL_set1_curves",
            ]
            .iter()
            .any(|prefix| name.as_str() == *prefix || name.strip_prefix(prefix) == Some("_list"))
        });
        let status = if changes_groups || control == Some(true) {
            Some(PROGRAM)
        } else if control.is_none() || names.calls.contains("SSL_CONF_cmd") {
            Some("program's TLS groups could not be checked")
        } else {
            None
        };
        inventory.users.insert(shown(file.path), status);
    }
}

fn parent(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(parent, _)| parent)
}

impl Inventory {
    pub(super) fn finish(self, into: &mut Cryptography) {
        let version = |path: &str, banner: &str| {
            if !banner.is_empty() {
                return Some((banner.to_owned(), path.to_owned(), "OpenSSL version text"));
            }
            let mut siblings = self
                .crypto
                .iter()
                .filter(|(file, _)| parent(file) == parent(path));
            if let Some((file, version)) = siblings
                .next()
                .filter(|(_, version)| !version.is_empty() && siblings.next().is_none())
            {
                return Some((version.clone(), file.clone(), "OpenSSL version text"));
            }
            let (package, member) = path.rsplit_once(".deb!/")?;
            let (version, from) = self.packages.get(package)?;
            member
                .starts_with("data.tar")
                .then(|| (version.clone(), from.clone(), "Debian package control"))
        };
        let record = |into: &mut Cryptography,
                      path: &str,
                      found: Option<(String, String, &'static str)>,
                      status| {
            let (version, from, source): (String, String, &str) = found.unwrap_or_default();
            Library {
                name: "OpenSSL",
                version: &version,
                version_from: &from,
                version_source: source,
                provider: None,
                provider_candidates: &[],
                protocols: None,
                role: None,
            }
            .record(into, tls(), path, status);
        };
        for (path, banner) in &self.libraries {
            record(into, path, version(path, banner), None);
        }
        for (path, status) in self.users {
            let mut nearby = self
                .libraries
                .iter()
                .filter(|(lib, _)| parent(lib) == parent(&path));
            let first = nearby.next();
            let found = first
                .filter(|_| nearby.next().is_none())
                .and_then(|(lib, banner)| version(lib, banner));
            let status = if status != Some(PROGRAM) && self.libraries.is_empty() {
                Some(MACHINE)
            } else {
                status
            };
            record(into, &path, found, status);
        }
    }
}
