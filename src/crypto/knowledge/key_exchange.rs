//! Upstream offers and the checked release that supports each one.

use super::{list, text};
use crate::crypto::{algorithms::tls, shown, Algorithm, Cryptography};
use serde_json::{json, Value};
use std::sync::LazyLock;

static DATA: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/key-exchange-defaults.turned"));
static TABLE: LazyLock<Value> = LazyLock::new(|| {
    let bytes: Vec<_> = std::hint::black_box(DATA)
        .iter()
        .map(|byte| !byte)
        .collect();
    serde_json::from_slice(&bytes).expect("the tests read the table")
});

pub(in crate::crypto) const MOST: usize = 100;
const UNKNOWN: &str = "default isn't known";
pub(in crate::crypto) const PROGRAM: &str = "set by the program, not followed";
pub(in crate::crypto) const DEFAULT: &str = "offers by default";
pub(in crate::crypto) const UNCONFIRMED: &str =
    "offers by default (a program choice couldn't be ruled out)";
pub(in crate::crypto) const BUILD: &str = "offers with build settings";
pub(in crate::crypto) const BUILD_UNCONFIRMED: &str =
    "offers with build settings (a program choice couldn't be ruled out)";
pub(in crate::crypto) const MACHINE: &str = "that of the machine it runs on";
pub(in crate::crypto) const BUILD_DEPENDENT: &str = "depends on how it was built";
const UNVERSIONED_GO: &str = "offers by default (earlier Go groups, release unknown)";

pub(in crate::crypto) fn row(library: &str, version: &str) -> Option<&'static Value> {
    let entries = &TABLE[library];
    if let Some(ranges) = entries.as_array() {
        ranges.iter().find(|row| {
            list(&row["versions"])
                .map(text)
                .any(|checked| checked == version)
        })
    } else {
        let row = &entries[version];
        row.is_object().then_some(row)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Release {
    numbers: [u32; 5],
    stage: u8,
    build: u32,
}

impl Release {
    fn read(version: &str) -> Option<Self> {
        if version.len() > 64 {
            return None;
        }
        let version = version.strip_prefix('v').unwrap_or(version);
        // `1.27.5-X:boringcrypto` and `1.27.5 (Red Hat 1.27.5-1.el9)` are 1.27.5.
        let main = version.split(['+', ' ']).next()?;
        let main = main.split_once("-X:").map_or(main, |(main, _)| main);
        let end = main.find(|c: char| !(c.is_ascii_digit() || c == '.'));
        let (numbers, suffix) = main.split_at(end.unwrap_or(main.len()));
        let mut release = Self {
            numbers: [0; 5],
            stage: 3,
            build: 0,
        };
        for (index, number) in numbers.split('.').enumerate() {
            *release.numbers.get_mut(index)? = number.parse().ok()?;
        }
        if !suffix.is_empty() {
            let (stage, number) = [("-ea", 0), ("beta", 1), ("rc", 2), ("-rc", 2), ("p", 3)]
                .into_iter()
                .find_map(|(mark, stage)| {
                    suffix.strip_prefix(mark).map(|number| (stage, number))
                })?;
            release.stage = stage;
            if !number.is_empty() {
                release.build = number.parse().ok()?;
            }
        }
        Some(release)
    }
}

fn selection(library: &str, version: &str) -> Option<(&'static Value, Option<&'static str>)> {
    if let Some(exact) = row(library, version) {
        return Some((exact, None));
    }
    if library == "crypto/tls" && version.is_empty() {
        return TABLE.get("Go without a version").map(|row| (row, None));
    }
    let wanted = Release::read(version)?;
    let width = if library == "SunJSSE" { 1 } else { 2 };
    let mut best = None;
    let mut consider = |version: &'static str, row: &'static Value| {
        if let Some(release) = Release::read(version) {
            if release.numbers[..width] == wanted.numbers[..width]
                && release <= wanted
                && best.is_none_or(|(older, _, _)| release > older)
            {
                best = Some((release, row, version));
            }
        }
    };
    if let Some(by_release) = TABLE[library].as_object() {
        for (version, row) in by_release {
            consider(version, row);
        }
    } else {
        for row in list(&TABLE[library]) {
            for version in list(&row["versions"]).map(text) {
                consider(version, row);
            }
        }
    }
    best.map(|(_, row, version)| (row, Some(version)))
}

pub(in crate::crypto) fn known(library: &str, version: &str) -> Option<&'static Value> {
    selection(library, version).map(|(row, _)| row)
}

pub(in crate::crypto) struct Library<'a> {
    pub name: &'static str,
    pub version: &'a str,
    pub version_from: &'a str,
    pub version_source: &'static str,
    pub provider: Option<&'static str>,
    pub provider_candidates: &'a [&'static str],
    pub protocols: Option<&'a [&'static str]>,
    pub role: Option<&'static str>,
}

pub(in crate::crypto) struct BuildSettings<'a> {
    pub names: &'a [&'a str],
    pub groups: Option<&'a [&'static str]>,
    pub program_choices: &'a [&'a str],
    pub possible_program_choices: &'a [&'a str],
    pub omitted_program_choices: usize,
}

impl Library<'_> {
    pub(in crate::crypto) fn record(
        self,
        into: &mut Cryptography,
        protocol: Algorithm,
        location: &str,
        status: Option<&'static str>,
    ) {
        self.record_build(into, protocol, location, status, None);
    }

    pub(in crate::crypto) fn record_build(
        self,
        into: &mut Cryptography,
        protocol: Algorithm,
        location: &str,
        status: Option<&'static str>,
        build: Option<BuildSettings<'_>>,
    ) {
        let selected = selection(self.name, self.version);
        let row = selected.and_then(|(row, _)| {
            let row = self.provider.map_or(row, |provider| &row[provider]);
            row["groups"].is_array().then_some(row)
        });
        let status = status.unwrap_or(match (row, self.name, self.version) {
            (None, _, _) => UNKNOWN,
            (Some(_), "crypto/tls", "") => UNVERSIONED_GO,
            (Some(_), _, _) => DEFAULT,
        });
        let mut out = json!({
            "library": self.name,
            "location": shown(location),
            "status": status,
        });
        if !self.version.is_empty() {
            out["version"] = json!(shown(self.version));
            out["version-from"] = json!(shown(self.version_from));
            out["version-source"] = json!(self.version_source);
        } else if self.name == "crypto/tls" || self.name == "rustls" {
            out["version-status"] = json!("version isn't known");
        }
        if let Some(provider) = self.provider {
            out["provider"] = json!(provider);
        }
        if !self.provider_candidates.is_empty() {
            out["provider-candidates"] = json!(self.provider_candidates);
        }
        if let Some(role) = self.role {
            out["role"] = json!(role);
        }
        if let Some(build) = build.as_ref().filter(|build| !build.names.is_empty()) {
            out["settings"] = json!(build
                .names
                .iter()
                .map(|name| shown(name))
                .collect::<Vec<_>>());
        }
        if let Some(build) = &build {
            for (field, choices) in [
                ("program-choices", build.program_choices),
                ("possible-program-choices", build.possible_program_choices),
            ] {
                if !choices.is_empty() {
                    out[field] = json!(choices.iter().map(|name| shown(name)).collect::<Vec<_>>());
                }
            }
            if build.omitted_program_choices != 0 {
                out["program-choices-omitted"] = json!(build.omitted_program_choices);
            }
        }
        let groups: Option<Vec<_>> = match (status, row, build) {
            (BUILD | BUILD_UNCONFIRMED, Some(_), Some(build)) => build.groups.map(<[_]>::to_vec),
            (DEFAULT | UNCONFIRMED | UNVERSIONED_GO, Some(_), Some(build))
                if build.groups.is_some() =>
            {
                build.groups.map(<[_]>::to_vec)
            }
            (DEFAULT | UNCONFIRMED | UNVERSIONED_GO, Some(row), _) => {
                let groups = if self.role == Some("server") && row["server-groups"].is_array() {
                    &row["server-groups"]
                } else {
                    &row["groups"]
                };
                Some(list(groups).map(text).collect())
            }
            (BUILD_DEPENDENT, Some(row), _) if row["alternate-groups"].is_array() => {
                Some(list(&row["groups"]).map(text).collect())
            }
            _ => None,
        };
        if let Some((_, Some(checked))) = selected {
            out["checked-release"] = json!(checked);
            if groups.is_some() {
                let doubt = if matches!(status, UNCONFIRMED | BUILD_UNCONFIRMED) {
                    ", and a program choice couldn't be ruled out"
                } else {
                    ""
                };
                let offer = match status {
                    BUILD | BUILD_UNCONFIRMED => BUILD,
                    BUILD_DEPENDENT => BUILD_DEPENDENT,
                    _ => DEFAULT,
                };
                out["status"] = json!(format!(
                    "{offer} (as in {checked}, this release wasn't checked{doubt})"
                ));
            }
        }
        if let (Some(row), Some(groups)) = (row, &groups) {
            out["groups"] = json!(groups);
            if let Some(versions) = self.protocols {
                out["protocols"] = json!(versions);
            } else if row["protocols"].is_array() {
                out["protocols"] = row["protocols"].clone();
            }
            out["source"] = row["sources"][0].clone();
            if row["mlkem-from-go-1.24"] == true {
                out["source"] = row["sources"]
                    .as_array()
                    .and_then(|sources| sources.last())
                    .cloned()
                    .unwrap_or_else(|| out["source"].clone());
            }
            for key in [
                "alternate-groups",
                "ordering-feature",
                "ordering-feature-default",
            ] {
                if let Some(value) = row.get(key) {
                    out[key] = value.clone();
                }
            }
            if row["tls13-only"].is_array() {
                out["tls13-only"] = json!(list(&row["tls13-only"])
                    .map(text)
                    .filter(|group| groups.contains(group))
                    .collect::<Vec<_>>());
            }
            if protocol == tls() {
                out["x25519mlkem768"] = json!(groups.contains(&"X25519MLKEM768"));
            }
        }
        let key = (location.to_owned(), self.name);
        let finding = into.findings.entry(protocol).or_default();
        if finding.key_exchange_defaults.len() == MOST
            && !finding.key_exchange_defaults.contains_key(&key)
        {
            into.missed(
                location,
                "has more key exchange defaults than could be listed",
            );
        } else {
            finding.key_exchange_defaults.insert(key, out);
            if protocol == tls() {
                finding.groups.extend(groups.into_iter().flatten());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_listed_releases_have_defaults() {
        for version in ["1.20", "1.24.0", "1.24.1", "1.27.4", "1.27.5", "1.28rc1"] {
            assert!(row("crypto/tls", version).is_some(), "{version}");
        }
        for version in ["", "1.22.99", "1.27.6", "1.28rc2"] {
            assert!(row("crypto/tls", version).is_none(), "{version}");
        }
        for version in ["11.0.1", "11.0.6", "11.0.9", "12.0.2", "24.0.2"] {
            assert!(row("SunJSSE", version).is_some(), "{version}");
        }
        assert!(row("SunJSSE", "11.0.9.2").is_none());
        assert!(row("golang.org/x/crypto", "v0.20.0").is_some());
        assert!(row("golang.org/x/crypto", "v0.62.0").is_some());
        assert!(row("golang.org/x/crypto", "v0.62.1").is_none());
    }

    #[test]
    fn fallback_stays_in_the_line_and_walks_back_from_early_access() {
        for (library, version, older) in [
            ("SunJSSE", "21.0.5-ea", "21.0.4"),
            ("SunJSSE", "17.0.99", "17.0.21.1"),
            ("SunJSSE", "26.0.3", "26.0.2.1"),
            ("OpenSSL", "3.5.99", "3.5.10"),
            ("rustls", "0.23.99", "0.23.49"),
            ("crypto/tls", "1.27.5-X:boringcrypto", "1.27.5"),
            ("crypto/tls", "1.27.5 (Red Hat 1.27.5-1.el9)", "1.27.5"),
            ("crypto/tls", "1.26.1 X:nospinbitmutex", "1.26.1"),
        ] {
            assert_eq!(
                selection(library, version).unwrap().1,
                Some(older),
                "{version}"
            );
        }
        for (library, version) in [
            ("SunJSSE", "21-ea"),
            ("SunJSSE", "99.0.1"),
            ("OpenSSL", "3.9.1"),
            ("rustls", "0.22.99"),
            ("crypto/tls", "1.28beta1"),
        ] {
            assert!(selection(library, version).is_none(), "{version}");
        }
    }

    #[test]
    fn default_ranges_are_ordered_disjoint_and_list_the_checked_tags() {
        fn order(release: &str) -> (Vec<u32>, bool, u32) {
            if let Some(portable) = release.strip_prefix("V_") {
                return (
                    portable
                        .split('_')
                        .map(|part| part.trim_start_matches('P').parse().unwrap())
                        .collect(),
                    true,
                    0,
                );
            }
            let release = release
                .trim_start_matches("openssl-")
                .trim_start_matches("jdk-")
                .trim_start_matches("go")
                .trim_start_matches('v');
            let release = release.strip_suffix("-ga").unwrap_or(release);
            let (numbers, candidate) = release
                .split_once("rc")
                .map_or((release, None), |(a, b)| (a, Some(b)));
            let (numbers, build) = numbers
                .split_once('+')
                .map_or((numbers, None), |(a, b)| (a, Some(b)));
            let extra = candidate
                .or(build)
                .map(str::parse)
                .transpose()
                .unwrap()
                .unwrap_or(0);
            (
                numbers
                    .split('.')
                    .map(|part| part.parse().unwrap())
                    .collect(),
                candidate.is_none() && build.is_none(),
                extra,
            )
        }
        for library in [
            "crypto/tls",
            "SunJSSE",
            "OpenSSL",
            "OpenSSH",
            "golang.org/x/crypto",
        ] {
            let mut previous = None;
            let mut seen = std::collections::BTreeSet::new();
            for range in list(&TABLE[library]) {
                let tags: Vec<_> = list(&range["tags"]).map(text).collect();
                let first = order(tags[0]);
                let last = order(tags[tags.len() - 1]);
                assert_eq!(text(&range["first"]), tags[0]);
                assert_eq!(text(&range["last"]), tags[tags.len() - 1]);
                assert!(previous.is_none_or(|end| end < first), "{library}: {range}");
                assert!(tags.windows(2).all(|pair| order(pair[0]) < order(pair[1])));
                previous = Some(last);
                let blobs = range["blobs"].as_object().unwrap();
                assert!(!blobs.is_empty());
                assert!(blobs
                    .values()
                    .map(text)
                    .all(|id| id.len() == 40 && id.bytes().all(|byte| byte.is_ascii_hexdigit())));
                for version in list(&range["versions"]).map(text) {
                    assert!(seen.insert(version), "{library}: {version}");
                    assert_eq!(row(library, version), Some(range));
                }
            }
        }
    }

    #[test]
    fn defaults_agree_with_the_release_watch() {
        fn groups(value: &Value) -> std::collections::BTreeSet<&str> {
            value
                .as_array()
                .unwrap()
                .iter()
                .map(|group| group.as_str().unwrap())
                .collect()
        }
        let fixtures = [
            (
                "crypto/tls",
                include_str!("../../../watch/measured/go-1.26.json"),
            ),
            (
                "crypto/tls",
                include_str!("../../../watch/measured/go-1.27.json"),
            ),
            (
                "crypto/tls",
                include_str!("../../../watch/measured/go-1.28.json"),
            ),
            (
                "SunJSSE",
                include_str!("../../../watch/measured/java-11.json"),
            ),
            (
                "SunJSSE",
                include_str!("../../../watch/measured/java-17.json"),
            ),
            (
                "SunJSSE",
                include_str!("../../../watch/measured/java-21.json"),
            ),
            (
                "SunJSSE",
                include_str!("../../../watch/measured/java-25.json"),
            ),
            (
                "SunJSSE",
                include_str!("../../../watch/measured/java-27.json"),
            ),
            (
                "OpenSSL",
                include_str!("../../../watch/measured/openssl-3.6.json"),
            ),
            (
                "OpenSSL",
                include_str!("../../../watch/measured/openssl-4.0.json"),
            ),
            (
                "OpenSSL",
                include_str!("../../../watch/measured/openssl-4.1.json"),
            ),
        ];
        for (library, measured) in fixtures {
            let measured: Value = serde_json::from_str(measured).unwrap();
            let version = measured["version"].as_str().unwrap();
            let version = version.split('+').next().unwrap();
            let row =
                row(library, version).unwrap_or_else(|| panic!("missing {library} {version}"));
            assert_eq!(
                groups(&row["groups"]),
                groups(&measured["offers"]["nothing"]["groups"]),
                "{library} {version}"
            );
        }
    }
}
