//! Answers as a CycloneDX 1.7 bill of cryptography.
//!
//! Whether an artifact could be read goes where CycloneDX says how complete a
//! list is, in `compositions`: `complete`, `incomplete`, or `unknown` when
//! nothing could be read. What has no field of its own is a property.

use crate::{crypto::MAX_OCCURRENCES, TOOL};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

/// One artifact with the answer of [`crate::walk::artifact`] for it.
pub struct Artifact<'a> {
    pub name: &'a str,
    /// The SHA-256 digest of a file. A folder has none.
    pub sha256: Option<&'a str>,
    pub answer: &'a Value,
    /// A checkout, which doesn't ship itself.
    pub is_source: bool,
}

type Uses<'a> = Vec<(&'a Artifact<'a>, &'a Value)>;

/// The whole bill. The same answers give the same bill.
pub fn bill(artifacts: &[Artifact]) -> Value {
    let mut merged: BTreeMap<String, Uses> = BTreeMap::new();
    let (mut components, mut compositions) = (Vec::new(), Vec::new());
    let mut dependencies = Vec::new();
    for (index, artifact) in artifacts.iter().enumerate() {
        let reference = format!("artifact:{}:{}", index + 1, artifact.name);
        let record = record(artifact.answer);
        let mut component = json!({"type": "file", "bom-ref": reference, "name": artifact.name,
            "properties": coverage(record)});
        if artifact.is_source {
            let properties = component["properties"].as_array_mut();
            properties
                .expect("it was just made")
                .push(property("is-source", "true"));
        }
        if let Some(digest) = artifact.sha256 {
            component["hashes"] = json!([{"alg": "SHA-256", "content": digest}]);
        }
        components.push(component);
        compositions.push(json!({"aggregate": aggregate(record), "dependencies": [reference]}));
        let (mut uses, mut has) = (BTreeSet::new(), BTreeSet::new());
        for finding in findings(artifact.answer) {
            let asset = reference_of(finding);
            // What is only there is provided, not used.
            if words(finding, "occurrences", "evidence").all(|word| word == "library-name") {
                has.insert(asset.clone());
            } else {
                uses.insert(asset.clone());
            }
            merged.entry(asset).or_default().push((artifact, finding));
        }
        let mut dependency = json!({"ref": reference, "dependsOn": uses});
        if !has.is_empty() {
            dependency["provides"] = json!(has);
        }
        dependencies.push(dependency);
    }
    let known: BTreeSet<&str> = merged.keys().map(String::as_str).collect();
    components.extend(merged.iter().map(|(id, uses)| asset(id, uses, &known)));
    let mut phases = vec![json!({"phase": "post-build"})];
    if artifacts.iter().any(|artifact| artifact.is_source) {
        phases.insert(0, json!({"phase": "pre-build"}));
    }
    json!({"$schema": "http://cyclonedx.org/schema/bom-1.7.schema.json",
        "bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
        "metadata": {"tools": {"components": [{"type": "application", "name": TOOL,
            "version": env!("CARGO_PKG_VERSION")}]}, "lifecycles": phases},
        "components": components, "dependencies": dependencies, "compositions": compositions})
}

/// What the `cryptography` detector could see of an artifact.
pub(crate) fn record(answer: &Value) -> &Value {
    let detectors = answer["detectors"].as_array().into_iter().flatten();
    let mut ours = detectors.filter(|record| record["name"] == "cryptography");
    ours.next().unwrap_or(&Value::Null)
}

pub(crate) fn findings(answer: &Value) -> impl Iterator<Item = &Value> {
    let findings = answer["findings"]["cryptography"].as_array();
    findings.into_iter().flatten()
}

fn aggregate(record: &Value) -> &'static str {
    match record["state"].as_str() {
        Some("covered") => "complete",
        Some("partial") => "incomplete",
        _ => "unknown",
    }
}

/// The state in words, and every part that wasn't read, as properties.
pub fn coverage(record: &Value) -> Vec<Value> {
    let state = record["state"].as_str().unwrap_or("not-covered");
    let mut out = vec![property("coverage", state)];
    out.extend(
        record["reason"]
            .as_str()
            .map(|why| property("coverage-reason", why)),
    );
    let parts = record["parts"].as_array().into_iter().flatten();
    out.extend(
        parts
            .filter_map(Value::as_str)
            .map(|part| property("not-read", part)),
    );
    out
}

fn words<'a>(finding: &'a Value, list: &str, key: &'a str) -> impl Iterator<Item = &'a str> {
    let places = finding[list].as_array().into_iter().flatten();
    places.filter_map(move |place| place[key].as_str())
}

fn reference_of(finding: &Value) -> String {
    let word = |key: &str| finding[key].as_str().unwrap_or("?").to_lowercase();
    match finding["kind"].as_str() {
        Some("certificate") => format!("crypto:certificate:{}", word("fingerprint")),
        Some("key") if finding["encrypted"] == true => {
            format!("crypto:key:{}:encrypted", word("name").replace(' ', "-"))
        }
        kind => format!(
            "crypto:{}:{}",
            kind.unwrap_or("?"),
            word("name").replace(' ', "-")
        ),
    }
}

fn asset(id: &str, uses: &Uses, known: &BTreeSet<&str>) -> Value {
    let first = uses[0].1;
    let all = |key: &str| -> BTreeSet<&str> {
        let lists = uses
            .iter()
            .filter_map(|(_, finding)| finding[key].as_array());
        lists.flatten().filter_map(Value::as_str).collect()
    };
    let mut properties = Vec::new();
    let evidence: BTreeSet<_> = uses
        .iter()
        .flat_map(|(_, finding)| words(finding, "occurrences", "evidence"))
        .collect();
    properties.extend(evidence.iter().map(|word| property("evidence", word)));
    let ships: BTreeSet<_> = uses
        .iter()
        .flat_map(|(_, finding)| words(finding, "occurrences", "ships"))
        .collect();
    properties.extend(ships.iter().map(|word| property("ships", word)));
    // In another artifact something else may use it.
    if uses
        .iter()
        .all(|(_, finding)| finding["part_of"].is_array())
    {
        properties.extend(all("part_of").iter().map(|word| property("part-of", word)));
    }
    let crypto = match first["kind"].as_str() {
        Some("protocol") => {
            if let Some(from) = first["groups_from"].as_str() {
                properties.push(property("groups-from", from));
            }
            let kind = first["name"].as_str().unwrap_or_default().to_lowercase();
            let mut protocol = json!({"type": kind});
            // There is room for one version, and it would be the one in use.
            // What code names is what it allows.
            let versions = all("versions");
            properties.extend(
                versions
                    .iter()
                    .map(|word| property("version-allowed", word)),
            );
            let (groups, suites) = (all("groups"), all("suites"));
            let mut listed: Vec<_> = suites.iter().map(|name| json!({"name": name})).collect();
            if !groups.is_empty() {
                listed.push(json!({"tlsGroups": groups}));
            }
            if !listed.is_empty() {
                protocol["cipherSuites"] = json!(listed);
            }
            json!({"assetType": "protocol", "protocolProperties": protocol})
        }
        Some("certificate") => certificate(first, known),
        Some("key") => {
            let material = json!({"type": first["type"]});
            let mut material = related(material, [&first["algorithm"]], known);
            if first["encrypted"] == true {
                properties.push(property("encrypted", "true"));
                material["securedBy"] = json!({"mechanism": "Password"});
            }
            json!({"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": material})
        }
        _ => {
            let mut algorithm = Map::new();
            for (key, from) in [
                ("primitive", "primitive"),
                ("algorithmFamily", "family"),
                ("parameterSetIdentifier", "parameter"),
                ("mode", "mode"),
            ] {
                if !first[from].is_null() {
                    algorithm.insert(key.to_owned(), first[from].clone());
                }
            }
            if let Some(curve) = first["parameter"].as_str().and_then(curve) {
                algorithm.insert("ellipticCurve".to_owned(), json!(curve));
            }
            // There is room for one.
            let paddings = all("paddings");
            if paddings.len() == 1 {
                algorithm.insert("padding".to_owned(), json!(paddings.first()));
            } else {
                properties.extend(paddings.iter().map(|word| property("padding", word)));
            }
            let functions = all("functions");
            if !functions.is_empty() {
                algorithm.insert("cryptoFunctions".to_owned(), json!(functions));
            }
            json!({"assetType": "algorithm", "algorithmProperties": algorithm})
        }
    };
    let mut occurrences = Vec::new();
    for (artifact, finding) in uses {
        let places = finding["occurrences"].as_array().into_iter().flatten();
        for place in shown(places) {
            let mut context = place["evidence"].as_str().unwrap_or_default().to_owned();
            if let Some(caller) = place["caller"].as_str() {
                context = format!("{context} from {caller}");
            }
            if let Some(source) = place["source"].as_str() {
                context = format!("{context} at {source}");
            }
            if let Some(answer) = shipping(place) {
                context = format!("{context}; {answer}");
            }
            let mut occurrence = json!({"location": place["location"],
                "symbol": place["symbol"], "additionalContext": context});
            if let Some(line) = place["line"].as_u64() {
                occurrence["line"] = json!(line);
            }
            occurrences.push(occurrence);
        }
        let (seen, listed) = (finding["seen"].as_u64(), finding["occurrences"].as_array());
        if let (Some(seen), Some(listed)) = (seen, listed) {
            let listed = listed.len().min(MAX_OCCURRENCES);
            if seen > listed as u64 {
                let text = format!("{seen} in {}, {listed} listed", artifact.name);
                properties.push(property("occurrences", &text));
            }
        }
    }
    let mut out = json!({"type": "cryptographic-asset", "name": first["name"], "bom-ref": id,
        "cryptoProperties": crypto, "evidence": {"occurrences": occurrences},
        "properties": properties});
    // CycloneDX's word for what a program doesn't have when it runs.
    if ships.iter().eq(["not-found"].iter()) {
        out["scope"] = json!("excluded");
    }
    out
}

/// The first places, and at least one for each answer that a join gave.
pub(crate) fn shown<'a>(
    places: impl Iterator<Item = &'a Value> + Clone,
) -> impl Iterator<Item = &'a Value> {
    let mut answers = BTreeSet::new();
    let firsts: Vec<_> = places
        .clone()
        .filter(|place| {
            place["ships"]
                .as_str()
                .is_some_and(|word| answers.insert(word))
        })
        .collect();
    let is_first = move |place: &&Value| firsts.iter().any(|first| std::ptr::eq(*first, *place));
    let mut left = MAX_OCCURRENCES;
    let (must, may): (Vec<_>, Vec<_>) = places.partition(is_first);
    left -= must.len();
    must.into_iter().chain(may.into_iter().take(left))
}

/// What a join says about a place, in words.
pub(crate) fn shipping(place: &Value) -> Option<String> {
    let answer = match place["ships"].as_str()? {
        "yes" => "ships",
        "dependency" => "came with a dependency",
        "not-found" => "not found in what ships",
        _ => "no certain match",
    };
    let matched = place["matched_by"]
        .as_str()
        .zip(place["counterpart"].as_str());
    Some(match matched {
        Some((by, counterpart)) => format!("{answer}, matched by {by} to {counterpart}"),
        None => answer.to_owned(),
    })
}

fn certificate(finding: &Value, known: &BTreeSet<&str>) -> Value {
    let mut out = json!({"certificateFormat": "X.509",
        "fingerprint": {"alg": "SHA-256", "content": finding["fingerprint"]}});
    for (key, from) in [
        ("serialNumber", "serial"),
        ("subjectName", "subject"),
        ("issuerName", "issuer"),
        ("notValidBefore", "not_before"),
        ("notValidAfter", "not_after"),
    ] {
        if !finding[from].is_null() {
            out[key] = finding[from].clone();
        }
    }
    let algorithms = finding["algorithms"].as_array().into_iter().flatten();
    let out = related(out, algorithms, known);
    json!({"assetType": "certificate", "certificateProperties": out})
}

fn related<'a>(
    mut out: Value,
    algorithms: impl IntoIterator<Item = &'a Value>,
    known: &BTreeSet<&str>,
) -> Value {
    let assets: Vec<_> = algorithms
        .into_iter()
        .filter_map(Value::as_str)
        .map(|name| format!("crypto:algorithm:{}", name.to_lowercase()))
        .filter(|reference| known.contains(reference.as_str()))
        .map(|reference| json!({"type": "algorithm", "ref": reference}))
        .collect();
    if !assets.is_empty() {
        out["relatedCryptographicAssets"] = json!(assets);
    }
    out
}

/// A curve in the words of CycloneDX.
fn curve(name: &str) -> Option<String> {
    Some(match name {
        "P-192" | "P-224" | "P-256" | "P-384" | "P-521" => format!("nist/{name}"),
        "secp256k1" => format!("secg/{name}"),
        "Ed25519" | "Ed448" => format!("other/{name}"),
        "X25519" => "other/Curve25519".to_owned(),
        "X448" => "other/Curve448".to_owned(),
        _ if name.starts_with("brainpool") => format!("brainpool/{name}"),
        _ => return None,
    })
}

fn property(name: &str, value: &str) -> Value {
    json!({"name": format!("{TOOL}:{name}"), "value": value})
}
