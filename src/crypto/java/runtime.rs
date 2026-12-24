//! The Java that runs the classes, where it is in the artifact too. A class only
//! says for which Java it was compiled, and what TLS offers is up to the one that
//! runs it.

use super::super::{
    algorithms::tls,
    knowledge::{checked, list, parsed, text},
    Cryptography, File,
};
use serde_json::Value;
use std::{collections::BTreeMap, sync::LazyLock};

/// `25.0.5`, by its numbers. Java 8 calls itself 1.8.0.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub(in crate::crypto) struct Version(Vec<u32>);

impl Version {
    /// Reads `25.0.5.1+2`, `28-ea` and `1.8.0_512`.
    fn read(version: &str) -> Option<Self> {
        let numbers = version.split(['+', '-', '_']).next()?;
        let numbers: Option<Vec<u32>> = numbers
            .split('.')
            .take(8)
            .map(|number| number.parse().ok())
            .collect();
        let mut numbers = numbers?;
        if numbers.len() > 1 && numbers[0] == 1 {
            numbers.remove(0);
        }
        // 26 and 26.0.0 are one.
        while numbers.len() > 1 && numbers.last() == Some(&0) {
            numbers.pop();
        }
        Some(Self(numbers))
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, out: &mut std::fmt::Formatter) -> std::fmt::Result {
        let numbers: Vec<_> = self.0.iter().map(u32::to_string).collect();
        write!(out, "Java {}", numbers.join("."))
    }
}

/// Each Java that is there, and where.
pub(in crate::crypto) type Runtimes = BTreeMap<Version, String>;

/// A key exchange that TLS offers when nobody chooses, and from which release up
/// to which other one, which doesn't.
struct Offer {
    group: &'static str,
    within: Vec<(Version, Option<Version>)>,
}

static OFFERS: LazyLock<Vec<Offer>> = LazyLock::new(|| {
    static KNOWLEDGE: LazyLock<Value> =
        LazyLock::new(|| parsed(include_str!("../../../knowledge/java.json")));
    let version = |value| Version::read(text(value)).expect("this is a version");
    let offers = list(&KNOWLEDGE["offers"]);
    offers
        .map(|offer| Offer {
            group: text(&offer["group"]),
            within: list(&offer["in"])
                .map(|span| {
                    let end = &span[1];
                    (version(&span[0]), (!end.is_null()).then(|| version(end)))
                })
                .collect(),
        })
        .collect()
});

static CHECKED: LazyLock<Vec<Version>> = LazyLock::new(|| {
    let known = checked("java").map(|one| Version::read(one).expect("this is a version"));
    known.collect()
});

fn groups(version: &Version) -> impl Iterator<Item = &'static str> + use<'_> {
    let is_in = move |(from, until): &(Version, Option<Version>)| {
        version >= from && until.as_ref().is_none_or(|until| version < until)
    };
    let offers = OFFERS
        .iter()
        .filter(move |offer| offer.within.iter().any(is_in));
    offers.map(|offer| offer.group)
}

/// Whether this is what a Java says about itself, in the file `release`.
pub(in crate::crypto) fn read(into: &mut Cryptography, file: &File) -> bool {
    /// There are few in any artifact, and each is looked at again in the end.
    const MOST: usize = 100;
    if file.name() != "release" {
        return false;
    }
    let text = String::from_utf8_lossy(&file.bytes[..file.bytes.len().min(1 << 16)]);
    let version = text.lines().find_map(|line| {
        let version = line.trim_end().strip_prefix("JAVA_VERSION=\"")?;
        Version::read(version.strip_suffix('"')?)
    });
    let Some(version) = version else {
        return false;
    };
    if into.runtimes.len() < MOST {
        let path = || file.path.to_owned();
        into.runtimes.entry(version).or_insert_with(path);
    }
    true
}

/// A class for a Java that nobody has looked at may use what is new in it.
pub(super) fn compiled(into: &mut Cryptography, file: &File) {
    let major = file.bytes.get(6..8);
    let major = major.map_or(0, |two| u32::from(u16::from_be_bytes([two[0], two[1]])));
    let Some(newest) = CHECKED.iter().max() else {
        return;
    };
    // Java 1.1 has 45.
    let version = major.saturating_sub(44);
    if version > newest.0[0] {
        let note =
            format!("was compiled for Java {version}, and only {newest} and older were checked");
        into.note(file.path, note);
    }
}

/// When all files are read, so that the program and its Java are both known.
pub(in crate::crypto) fn finish(into: &mut Cryptography) {
    let runtimes = std::mem::take(&mut into.runtimes);
    for (version, path) in &runtimes {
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
    let mut paths = finding.places.all.keys().map(|place| &place.location);
    let Some(path) = paths.find(|path| path.ends_with(".class")) else {
        return;
    };
    let path = path.to_owned();
    if runtimes.is_empty() {
        into.note(
            &path,
            "uses the TLS of the Java that runs it, which isn't in here, so what that offers isn't known",
        );
        return;
    }
    let mut unknown = None;
    for version in runtimes.keys() {
        finding.groups.extend(groups(version));
        if groups(version).next().is_none() {
            unknown = Some(version);
        }
    }
    if let Some(version) = unknown {
        into.note(
            &path,
            format!("uses TLS, and what {version} offers isn't known"),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_read_and_held_against_each_other() {
        let version = |text| Version::read(text).unwrap();
        for (older, newer) in [
            ("1.8.0_512", "11"),
            ("17.0.21", "17.0.21.1+2"),
            ("25.0.4.1+1", "25.0.5+8"),
            ("26.0.2", "27+35"),
        ] {
            assert!(version(older) < version(newer), "{older} {newer}");
        }
        assert_eq!(version("27.0.0"), version("27-ea"));
        assert_eq!(version("1.8.0_512").to_string(), "Java 8");
        for text in ["", "a", "25.", "25..1", "99999999999"] {
            assert_eq!(Version::read(text), None, "{text}");
        }
    }

    #[test]
    fn what_tls_offers_goes_by_the_release() {
        let offers = |text: &str| groups(&Version::read(text).unwrap()).collect::<Vec<_>>();
        for (version, count, is_hybrid) in [
            ("1.8.0_512", 0, false),
            ("11.0.33", 10, false),
            ("25.0.4.1", 10, false),
            ("25.0.5", 11, true),
            ("26.0.2.1", 10, false),
            ("27", 9, true),
        ] {
            let offers = offers(version);
            assert_eq!(offers.len(), count, "{version}: {offers:?}");
            assert_eq!(offers.contains(&"X25519MLKEM768"), is_hybrid, "{version}");
        }
    }
}
