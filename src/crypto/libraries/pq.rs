//! Exact upstream releases only. A package requirement, distribution backport
//! or build-time provider choice is not evidence of algorithm use.
use super::{Claim, Kind};
use serde_json::{json, Value};
use std::sync::LazyLock;

// The table names native libraries whose banners this program recognizes.
const NOTES: &[u8; include_bytes!("../../../knowledge/pq-releases.json").len()] =
    include_bytes!("../../../knowledge/pq-releases.json");
static TABLE: [u8; NOTES.len()] = crate::turned(NOTES);

static RELEASES: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_slice(&crate::mark(&TABLE)).expect("checked upstream release table")
});

pub(super) fn reviewed(project: &str, version: &str) -> Option<(&'static Value, &'static [Value])> {
    let row = RELEASES.get(project)?;
    let checked = row["checked"].as_array()?;
    let index = checked.iter().position(|entry| entry == version)?;
    Some((row, &checked[..=index]))
}

pub(super) fn annotate(claim: &Claim, component: &mut Value) {
    let Some(version) = component["version"].as_str() else {
        return;
    };
    // Match the package ecosystem too. For instance the Ruby openssl gem and
    // the openssl Rust crate have version numbers of their own.
    let project = match (claim.kind, claim.package.as_str()) {
        (Kind::Maven, "org.bouncycastle/bcprov-jdk18on" | "org.bouncycastle/bcprov-jdk15to18") => {
            "Bouncy Castle"
        }
        (Kind::Cargo, "rustls") => "rustls",
        (Kind::Native, name) => name,
        _ => return,
    };
    let Some((row, checked)) = reviewed(project, version) else {
        return;
    };
    // Keep the references for the original release and just the matching
    // version. Other reviewed releases can carry different provider defaults.
    let mut sources = row["sources"].as_array().cloned().unwrap_or_default();
    if let Some(evidence) = row["releaseSources"][version].as_array() {
        sources.extend_from_slice(evidence);
    }
    let mut detail = json!({"project":project,"scope":row["scope"],"sources":sources});
    for key in ["first", "defaults"] {
        let Some(facts) = row[key].as_object() else {
            return;
        };
        let mut visible = facts.clone();
        visible.retain(|_, since| checked.contains(since));
        detail[key] = Value::Object(visible);
    }
    if let Some(properties) = component["properties"].as_array_mut() {
        properties.push(crate::cyclonedx::property(
            "upstream-pq",
            &detail.to_string(),
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::libraries::{tests::claim, Origin};

    #[test]
    fn upstream_pq_keeps_defaults_separate_and_skips_future_releases() {
        for (name, version, expected) in [
            ("OpenSSL", "3.5.0", true),
            ("OpenSSL", "99.0.0", false),
            ("OtherNativeLibrary", "3.5.0", false),
            ("GnuTLS", "3.8.8", true),
        ] {
            let claim = claim(Kind::Native, name, version, Origin::Banner);
            let mut component = claim.component(false);
            annotate(&claim, &mut component);
            let added = component["properties"]
                .as_array()
                .unwrap()
                .iter()
                .find(|item| item["name"] == "oyzu-cbom:upstream-pq");
            assert_eq!(added.is_some(), expected);
            if let Some(item) = added {
                let detail: Value = serde_json::from_str(item["value"].as_str().unwrap()).unwrap();
                if name == "OpenSSL" {
                    assert_eq!(detail["defaults"]["X25519MLKEM768"], "3.5.0");
                } else {
                    assert!(detail["first"]["ML-DSA"].is_null());
                }
            }
        }
    }
}
