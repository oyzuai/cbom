//! The Java that runs the classes, where it is in the artifact too. A class only
//! says for which Java it was compiled, and what TLS offers is up to the one that
//! runs it.

use super::super::{
    algorithms::tls,
    knowledge::{
        checked,
        key_exchange::{self, Library, MACHINE, PROGRAM},
    },
    shown, Cryptography, File,
};
use crate::{mark, turned, Look, SPENT};
use std::{collections::BTreeMap, sync::LazyLock};

static GROUPS: [u8; 19] = turned(b"jdk.tls.namedGroups");

pub(super) fn groups(name: &str) -> bool {
    name.as_bytes() == mark(&GROUPS)
}

pub(in crate::crypto) fn options(into: &mut Cryptography, file: &File) -> Look {
    let name = file.name();
    if name != "jvm.options" && !name.ends_with(".vmoptions") {
        return Ok(());
    }
    file.budget.spend(file.bytes.len()).ok_or(SPENT)?;
    let Ok(options) = std::str::from_utf8(file.bytes) else {
        return Ok(());
    };
    into.java_options_set_groups |= options.lines().any(|line| {
        line.trim()
            .strip_prefix("-D")
            .and_then(|option| option.split_once('='))
            .is_some_and(|(name, _)| groups(name))
    });
    Ok(())
}

/// `25.0.5`, by its numbers. Java 8 calls itself 1.8.0.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug, serde::Serialize, serde::Deserialize)]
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
pub(in crate::crypto) type Runtimes = BTreeMap<String, (String, Version)>;

/// There are few in any artifact, and each is looked at again in the end.
pub(in crate::crypto) const MOST: usize = 100;

static CHECKED: LazyLock<Vec<Version>> = LazyLock::new(|| {
    let known = checked("java").map(|one| Version::read(one).expect("this is a version"));
    known.collect()
});

/// Whether this is what a Java says about itself, in the file `release`.
pub(in crate::crypto) fn read(into: &mut Cryptography, file: &File) -> bool {
    if file.name() != "release" {
        return false;
    }
    let bytes = &file.bytes[..file.bytes.len().min(1 << 16)];
    if file.budget.spend(bytes.len()).is_none() {
        into.missed(file.path, SPENT);
        return true;
    }
    let text = String::from_utf8_lossy(bytes);
    let mut versions = text.lines().filter_map(|line| {
        let version = line.trim_end().strip_prefix("JAVA_VERSION=\"")?;
        version.strip_suffix('"')
    });
    let Some(raw) = versions.next().filter(|raw| raw.len() <= 64) else {
        return false;
    };
    let Some(version) = Version::read(raw) else {
        return false;
    };
    if bytes.len() != file.bytes.len() || versions.next().is_some() {
        into.missed(file.path, "does not give one complete JDK release version");
    }
    if into.runtimes.len() < MOST || into.runtimes.contains_key(file.path) {
        into.runtimes
            .insert(file.path.to_owned(), (shown(raw), version));
    } else {
        into.missed(file.path, "has more JDK release files than could be kept");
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
    for (path, (_, version)) in &runtimes {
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
    let Some(finding) = into.findings.get(&tls()) else {
        return;
    };
    let mut paths = finding.places.all.keys().map(|(place, _)| &place.location);
    let Some(path) = paths.find(|path| path.ends_with(".class")) else {
        return;
    };
    let path = path.to_owned();
    let choice = if into.java_sets_groups {
        into.missed(&path, "sets JSSE named groups that are not followed");
        Some(PROGRAM)
    } else if into.java_options_set_groups {
        Some("set by configuration")
    } else {
        None
    };
    let record = |into: &mut Cryptography, version, version_from, location, status| {
        Library {
            name: "SunJSSE",
            version,
            version_from,
            version_source: "JDK release file",
            provider: None,
            provider_candidates: &[],
            protocols: None,
            role: None,
        }
        .record(into, tls(), location, status);
    };
    match runtimes.len() {
        0 => {
            into.note(&path, "uses the TLS of the Java that runs it, which isn't in here, so what that offers isn't known");
            record(into, "", "", &path, choice.or(Some(MACHINE)));
        }
        1 => {
            let (from, (raw, version)) = runtimes.first_key_value().expect("one runtime");
            if key_exchange::known("SunJSSE", raw).is_none() {
                into.note(
                    &path,
                    format!("uses TLS, and what {version} offers isn't known"),
                );
            }
            record(into, raw, from, &path, choice);
        }
        _ => {
            into.note(
                &path,
                "uses TLS, and which of the bundled Java runtimes it uses isn't known",
            );
            if let Some((_, version)) = runtimes
                .values()
                .find(|(raw, _)| key_exchange::known("SunJSSE", raw).is_none())
            {
                into.note(
                    &path,
                    format!("uses TLS, and what {version} offers isn't known"),
                );
            }
            for (from, (raw, _)) in &runtimes {
                record(into, raw, from, from, choice);
            }
        }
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
        let offers = |text: &str| key_exchange::row("SunJSSE", text);
        for (version, count, is_hybrid) in [
            ("1.8.0_512", 0, false),
            ("11.0.33", 10, false),
            ("25.0.4", 10, false),
            ("25.0.4.1", 10, false),
            ("25.0.5", 11, true),
            ("25.0.5.1", 11, true),
            ("26.0.2.1", 10, false),
            ("27", 9, true),
        ] {
            let offers = offers(version).and_then(|row| row["groups"].as_array());
            let offers = offers.map_or(&[][..], Vec::as_slice);
            assert_eq!(offers.len(), count, "{version}: {offers:?}");
            assert_eq!(
                offers.iter().any(|group| group == "X25519MLKEM768"),
                is_hybrid,
                "{version}"
            );
        }
    }
}
