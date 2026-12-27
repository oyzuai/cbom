//! Upstream offers for the precise release named by an artifact.

use super::{list, text};
use crate::crypto::{algorithms::tls, shown, Algorithm, Cryptography};
use crate::{mark, turned};
use serde_json::{json, Value};
use std::sync::LazyLock;

const SIZE: usize = include_bytes!("../../../knowledge/key-exchange-defaults.json").len();
// Source URLs look like crate paths to the Rust reader when it scans itself.
static DATA: [u8; SIZE] = turned(include_bytes!(
    "../../../knowledge/key-exchange-defaults.json"
));
static TABLE: LazyLock<Value> =
    LazyLock::new(|| serde_json::from_slice(&mark(&DATA)).expect("the tests read the table"));

const MOST: usize = 100;
const UNKNOWN: &str = "default isn't known";
pub(in crate::crypto) const PROGRAM: &str = "set by the program, not followed";
pub(in crate::crypto) const DEFAULT: &str = "offers by default";
pub(in crate::crypto) const BUILD: &str = "offers with build settings";
pub(in crate::crypto) const MACHINE: &str = "that of the machine it runs on";

pub(in crate::crypto) fn row(library: &str, version: &str) -> Option<&'static Value> {
    let row = &TABLE[library][version];
    row.is_object().then_some(row)
}

pub(in crate::crypto) struct Library<'a> {
    pub name: &'static str,
    pub version: &'a str,
    pub version_from: &'a str,
    pub version_source: &'static str,
    pub provider: Option<&'static str>,
    pub protocols: Option<&'a [&'static str]>,
    pub role: Option<&'static str>,
}

pub(in crate::crypto) struct BuildSettings<'a> {
    pub names: &'a [&'a str],
    pub groups: Option<&'a [&'static str]>,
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
        let row = row(self.name, self.version).and_then(|row| {
            let row = self.provider.map_or(row, |provider| &row[provider]);
            row["groups"].is_array().then_some(row)
        });
        let status = status.unwrap_or(if row.is_some() { DEFAULT } else { UNKNOWN });
        let mut out = json!({
            "library": self.name,
            "location": shown(location),
            "status": status,
        });
        if !self.version.is_empty() {
            out["version"] = json!(shown(self.version));
            out["version-from"] = json!(shown(self.version_from));
            out["version-source"] = json!(self.version_source);
        }
        if let Some(provider) = self.provider {
            out["provider"] = json!(provider);
        }
        if let Some(role) = self.role {
            out["role"] = json!(role);
        }
        if let Some(build) = &build {
            out["settings"] = json!(build
                .names
                .iter()
                .map(|name| shown(name))
                .collect::<Vec<_>>());
        }
        let groups: Option<Vec<_>> = match (status, row, build) {
            (BUILD, Some(_), Some(build)) => build.groups.map(<[_]>::to_vec),
            (DEFAULT, Some(row), _) => {
                let groups = if self.role == Some("server") && row["server-groups"].is_array() {
                    &row["server-groups"]
                } else {
                    &row["groups"]
                };
                Some(list(groups).map(text).collect())
            }
            _ => None,
        };
        if let (Some(row), Some(groups)) = (row, &groups) {
            out["groups"] = json!(groups);
            out["protocols"] = self
                .protocols
                .map_or_else(|| row["protocols"].clone(), |versions| json!(versions));
            out["source"] = row["sources"][0].clone();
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
        let key = (shown(location), self.name);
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
        for version in ["1.24.0", "1.27.5"] {
            assert!(row("crypto/tls", version).is_some(), "{version}");
        }
        for version in ["", "1.24.1", "1.25.0", "1.27.6"] {
            assert!(row("crypto/tls", version).is_none(), "{version}");
        }
        assert!(row("golang.org/x/crypto", "v0.62.0").is_some());
        assert!(row("golang.org/x/crypto", "v0.62.1").is_none());
    }
}
