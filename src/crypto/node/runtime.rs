//! The Node.js that runs the scripts, where it is in the artifact too. What TLS
//! offers is up to the OpenSSL inside it.

use super::super::{
    algorithms::tls,
    knowledge::{checked, parsed, Offers},
    Cryptography, File,
};
use crate::{mark, turned};
use aho_corasick::AhoCorasick;
use serde_json::Value;
use std::{collections::BTreeMap, fmt, sync::LazyLock};

/// `24.5.0`
#[derive(
    Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, serde::Serialize, serde::Deserialize,
)]
pub(in crate::crypto) struct Version([u32; 3]);

impl Version {
    fn read(version: &str) -> Option<Self> {
        let mut numbers = version.split('.').map(|number| number.parse().ok());
        let version = [numbers.next()??, numbers.next()??, numbers.next()??];
        numbers.next().is_none().then_some(Self(version))
    }
}

impl fmt::Display for Version {
    fn fmt(&self, out: &mut fmt::Formatter) -> fmt::Result {
        let [line, minor, patch] = self.0;
        write!(out, "Node.js {line}.{minor}.{patch}")
    }
}

/// Each Node.js that is there, and where.
pub(in crate::crypto) type Runtimes = BTreeMap<Version, String>;

/// There are few in any artifact, and each is looked at again in the end.
pub(in crate::crypto) const MOST: usize = 100;

static OFFERS: LazyLock<Offers<Version>> = LazyLock::new(|| {
    static KNOWLEDGE: LazyLock<Value> =
        LazyLock::new(|| parsed(include_str!("../../../knowledge/node.json")));
    Offers::of(&KNOWLEDGE, Version::read)
});

static CHECKED: LazyLock<Vec<Version>> = LazyLock::new(|| {
    let known = checked("node").map(|one| Version::read(one).expect("this is a version"));
    known.collect()
});

/// The version in the address of its own source, which a released Node.js has in it:
/// `/download/release/v24.5.0/node-v24.5.0`.
fn version(program: &[u8]) -> Option<Version> {
    let address = AhoCorasick::new(["/download/release/v"]).ok()?;
    let start = address.find(program)?.end();
    let rest = &program[start..program.len().min(start + 64)];
    let (version, rest) = rest.split_at(rest.iter().position(|byte| *byte == b'/')?);
    let is_its_own = rest.strip_prefix(b"/node-v")?.starts_with(version);
    let version = std::str::from_utf8(version).ok()?;
    is_its_own.then(|| Version::read(version))?
}

/// Whether a program is a Node.js, or has one in it, with OpenSSL built in. Where it
/// takes the one of the system, that one decides what is offered.
pub(in crate::crypto) fn read(into: &mut Cryptography, file: &File) {
    let Some(version) = version(file.bytes) else {
        return;
    };
    static THREE: [u8; 10] = turned(b"OpenSSL 3.");
    static FOUR: [u8; 10] = turned(b"OpenSSL 4.");
    // What has BoringSSL calls that `OpenSSL 1.1.1 (compatible; BoringSSL)`.
    let has_openssl = AhoCorasick::new([mark(&THREE), mark(&FOUR)]);
    if has_openssl.is_ok_and(|names| names.is_match(file.bytes)) {
        if into.nodes.len() < MOST || into.nodes.contains_key(&version) {
            let path = || file.path.to_owned();
            into.nodes.entry(version).or_insert_with(path);
        } else {
            into.missed(file.path, "is one Node.js more than are looked at");
        }
    }
}

/// When all files are read, so that the scripts and their Node.js are both known.
pub(in crate::crypto) fn finish(into: &mut Cryptography) {
    const SCRIPTS: &[&str] = &[".js", ".mjs", ".cjs", ".ts", ".mts", ".cts"];
    let nodes = std::mem::take(&mut into.nodes);
    for (version, path) in &nodes {
        let same = CHECKED.iter().find(|one| one.0[0] == version.0[0]);
        let newest = CHECKED.iter().max();
        match (same, newest) {
            (Some(same), _) if version > same => into.note(
                path,
                format!("is {version}, and of that line only {same} and older were checked"),
            ),
            (None, Some(newest)) if version > newest => into.missed(
                path,
                format!("is {version}, and only {newest} and older were checked"),
            ),
            (None, _) => into.note(path, format!("is {version}, and that line isn't checked")),
            _ => {}
        }
    }
    let Some(finding) = into.findings.get_mut(&tls()) else {
        return;
    };
    let mut paths = finding.places.all.keys().map(|(place, _)| &place.location);
    let is_script = |path: &&String| SCRIPTS.iter().any(|end| path.ends_with(end));
    let Some(path) = paths.find(is_script).cloned() else {
        return;
    };
    let mut unknown = None;
    for version in nodes.keys() {
        let groups = OFFERS.groups(version);
        if groups.is_empty() {
            unknown = Some(version);
        }
        finding.groups.extend(groups);
    }
    if let Some(version) = unknown {
        into.note(
            &path,
            format!("uses TLS, and what {version} offers isn't known"),
        );
    } else if nodes.is_empty() {
        into.note(
            &path,
            "uses the TLS of the Node.js or browser that runs it, which isn't in here, so what that offers isn't known",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_node_is_told_by_the_address_of_its_source() {
        let of = |text: &str| version(text.as_bytes()).map(|version| version.to_string());
        let address = "https://nodejs.org/download/release/v24.5.0/node-v24.5.0.tar.gz";
        assert_eq!(of(address).as_deref(), Some("Node.js 24.5.0"));
        for other in [
            "",
            "https://nodejs.org/download/release/",
            "/download/release/v24.5.0/node-v24.6.0",
            "/download/release/v24.5/node-v24.5",
            "/download/release/v24.5.0.1/node-v24.5.0.1",
            "/download/release/v24.5.99999999999/node-v24.5.99999999999",
            "/download/release/v24.5.0",
        ] {
            assert_eq!(of(other), None, "{other}");
        }
    }

    #[test]
    fn what_tls_offers_goes_by_the_release() {
        for (version, count, is_hybrid) in [
            ("17.9.1", 0, false),
            ("18.20.8", 10, false),
            ("20.20.2", 10, false),
            ("22.19.0", 10, false),
            ("22.20.0", 8, true),
            ("23.11.1", 10, false),
            ("24.4.1", 10, false),
            ("24.5.0", 8, true),
            ("25.0.0", 8, true),
            ("26.15.1", 8, true),
        ] {
            let offers = OFFERS.groups(&Version::read(version).unwrap());
            assert_eq!(offers.len(), count, "{version}: {offers:?}");
            assert_eq!(offers.contains(&"X25519MLKEM768"), is_hybrid, "{version}");
        }
    }
}
