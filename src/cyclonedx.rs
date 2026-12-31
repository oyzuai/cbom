//! Answers as a CycloneDX 1.7 bill of cryptography.
//!
//! Whether an artifact could be read goes where CycloneDX says how complete a
//! list is, in `compositions`: `complete`, `incomplete`, or `unknown` when
//! nothing could be read. What has no field of its own is a property.

use crate::{
    contents::{around, sha256},
    crypto::{security_levels, MAX_OCCURRENCES},
    image::Layers,
    TOOL,
};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::{self, Write};

/// Limits for the document that the rules evaluator accepts.
pub(crate) const DOCUMENT_BYTES: usize = 256 << 20;
pub(crate) const DOCUMENT_TOKENS: usize = 2_000_000;
const DOCUMENT_DEPTH: usize = 64;

#[derive(Default)]
pub(crate) struct DocumentLimit {
    bytes: usize,
    depth: usize,
    tokens: usize,
    quoted: bool,
    escaped: bool,
}

impl DocumentLimit {
    pub(crate) fn charge(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.bytes = self.bytes.saturating_add(bytes.len());
        if self.bytes > DOCUMENT_BYTES {
            return Err(io::Error::other("CBOM is too large"));
        }
        for &byte in bytes {
            if self.quoted {
                if self.escaped {
                    self.escaped = false;
                } else if byte == b'\\' {
                    self.escaped = true;
                } else if byte == b'"' {
                    self.quoted = false;
                }
                continue;
            }
            match byte {
                b'"' => self.quoted = true,
                b'{' | b'[' => {
                    self.depth += 1;
                    if self.depth > DOCUMENT_DEPTH {
                        return Err(io::Error::other("CBOM exceeds JSON depth limit"));
                    }
                    self.tokens += 1;
                }
                b'}' | b']' => self.depth = self.depth.saturating_sub(1),
                b',' | b':' => self.tokens += 1,
                _ => {}
            }
            if self.tokens > DOCUMENT_TOKENS {
                return Err(io::Error::other("CBOM asks for too much work"));
            }
        }
        Ok(())
    }
}

struct DocumentWriter<W>(W, DocumentLimit);

impl<W: Write> Write for DocumentWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.1.charge(bytes)?;
        self.0.write_all(bytes)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

/// Keep names that identify files or occurrences exact for comparisons. JSON
/// escapes show their invisible letters without changing what a reader decodes.
/// serde_json writes string fragments at UTF-8 character boundaries.
struct Visible<W>(W);

impl<W: Write> Write for Visible<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.iter().all(|&byte| byte < 0x7f) {
            self.0.write_all(bytes)?;
            return Ok(bytes.len());
        }
        let text = std::str::from_utf8(bytes).map_err(io::Error::other)?;
        let mut start = 0;
        for (at, letter) in text.char_indices() {
            if crate::is_unseen(letter) || matches!(letter, '\u{7f}'..='\u{9f}') {
                self.0.write_all(&bytes[start..at])?;
                for unit in letter.encode_utf16(&mut [0; 2]) {
                    write!(self.0, "\\u{unit:04x}")?;
                }
                start = at + letter.len_utf8();
            }
        }
        self.0.write_all(&bytes[start..])?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

fn write_document(document: &impl serde::Serialize, mut output: impl Write) -> Result<(), String> {
    serde_json::to_writer_pretty(Visible(&mut output), document)
        .map_err(|error| error.to_string())?;
    output.write_all(b"\n").map_err(|error| error.to_string())
}

pub fn encode(document: &impl serde::Serialize) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    write_document(document, &mut bytes)?;
    Ok(bytes)
}

pub(crate) fn validate_export(document: &Value) -> Result<(), String> {
    write_document(
        document,
        DocumentWriter(io::sink(), DocumentLimit::default()),
    )
}

/// One artifact with the answer of [`crate::walk::artifact`] for it.
pub struct Artifact<'a> {
    pub name: &'a str,
    /// The SHA-256 digest of a file. A folder has none.
    pub sha256: Option<&'a str>,
    pub answer: &'a Value,
    /// A checkout, which doesn't ship itself.
    pub is_source: bool,
}

type Uses<'a> = Vec<(usize, &'a Artifact<'a>, &'a Layers<'a>, &'a Value)>;

/// The whole bill. The same answers give the same bill.
pub fn bill(artifacts: &[Artifact]) -> Value {
    let mut merged: BTreeMap<String, Uses> = BTreeMap::new();
    let (mut components, mut compositions) = (Vec::new(), Vec::new());
    let mut library_components = Vec::new();
    let mut dependencies = Vec::new();
    let layers: Vec<_> = artifacts.iter().map(|one| Layers::of(one.answer)).collect();
    for (index, artifact) in artifacts.iter().enumerate() {
        let reference = format!("artifact:{}:{}", index + 1, artifact.name);
        let record = record(artifact.answer);
        let mut properties = coverage(record);
        if let Some(paths) = artifact.answer.get("unread_paths") {
            let status = if paths.is_array() {
                "complete"
            } else {
                "limited"
            };
            properties.push(property("unread-paths", status));
            properties.extend(
                paths
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(|path| property("unread-path", path)),
            );
        }
        let lines = Layers::lines(artifact.answer);
        properties.extend(lines.iter().map(|line| property("layer", line)));
        for finding in findings(artifact.answer).filter(|one| one["with_certificate"] == true) {
            if let Some(public) = finding["public_fingerprint"].as_str() {
                properties.push(property(
                    "key-and-certificate",
                    &format!("private key and matching certificate: {public}"),
                ));
            }
        }
        let mut component = json!({"type": "file", "bom-ref": reference, "name": artifact.name,
            "properties": properties});
        if artifact.is_source {
            let properties = component["properties"].as_array_mut();
            properties
                .expect("it was just made")
                .push(property("is-source", "true"));
        }
        if let Some(digest) = artifact.sha256 {
            component["hashes"] = json!([{"alg": "SHA-256", "content": digest}]);
        }
        let contents = Inside::of(index + 1, artifact);
        let inner = contents.components("");
        if !inner.is_empty() {
            component["components"] = json!(inner);
        }
        components.push(component);
        compositions.push(json!({"aggregate": aggregate(record), "dependencies": [reference]}));
        let (mut uses, mut has) = (contents.references(""), BTreeSet::new());
        let mut libraries = Vec::new();
        for (library_index, library) in record["details"]["libraries"]
            .as_array()
            .into_iter()
            .flatten()
            .enumerate()
        {
            let reference = format!("library:{}:{}", index + 1, library_index + 1);
            uses.insert(reference.clone());
            let mut component = library["component"].clone();
            component["bom-ref"] = json!(reference);
            library_components.push(component);
            let mut dependency = json!({"ref": reference});
            if let Some(provides) = library["provides"].as_array().filter(|all| !all.is_empty()) {
                dependency["provides"] = json!(provides);
            }
            libraries.push(dependency);
        }
        for finding in findings(artifact.answer) {
            let asset = reference_of(finding, index + 1);
            // What is only there is provided, not used.
            if words(finding, "occurrences", "evidence").all(|word| word == "library-name") {
                has.insert(asset.clone());
            } else {
                uses.insert(asset.clone());
            }
            merged
                .entry(asset)
                .or_default()
                .push((index + 1, artifact, &layers[index], finding));
        }
        let mut dependency = json!({"ref": reference, "dependsOn": uses});
        if !has.is_empty() {
            dependency["provides"] = json!(has);
        }
        dependencies.push(dependency);
        dependencies.extend(contents.dependencies());
        dependencies.extend(libraries);
    }
    let known: BTreeSet<&str> = merged.keys().map(String::as_str).collect();
    components.extend(merged.iter().map(|(id, uses)| asset(id, uses, &known)));
    components.extend(library_components);
    let mut phases = vec![json!({"phase": "post-build"})];
    if artifacts.iter().any(|artifact| artifact.is_source) {
        phases.insert(0, json!({"phase": "pre-build"}));
    }
    let mut bill = json!({"$schema": "http://cyclonedx.org/schema/bom-1.7.schema.json",
        "bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
        "metadata": {"tools": {"components": [{"type": "application", "name": TOOL,
            "version": env!("CARGO_PKG_VERSION")}]}, "lifecycles": phases},
        "components": components, "dependencies": dependencies, "compositions": compositions});
    if artifacts
        .iter()
        .any(|artifact| artifact.answer.get("unread_paths").is_some())
    {
        bill["metadata"]["properties"] = json!([property("reader-version", crate::WALKER)]);
    }
    bill["serialNumber"] = json!(serial(&bill));
    bill
}

/// Convert our 1.7 inventory for readers of the official CycloneDX 1.6 schema.
/// Keep fields with no 1.6 equivalent as JSON values on the same component.
/// Only top-level cryptographic assets carry these fields. Nested files do not.
pub fn to_1_6(bill: &mut Value) {
    bill["$schema"] = json!("http://cyclonedx.org/schema/bom-1.6.schema.json");
    bill["specVersion"] = json!("1.6");
    for asset in bill["components"].as_array_mut().into_iter().flatten() {
        let Some(crypto) = asset.get_mut("cryptoProperties") else {
            continue;
        };
        let mut extra = Vec::new();
        let mut save = |field: &str, value: Value| {
            extra.push(property(&format!("cdx-1.7:{field}"), &value.to_string()));
        };
        if let Some(algorithm) = crypto
            .get_mut("algorithmProperties")
            .and_then(Value::as_object_mut)
        {
            if let Some(family) = algorithm.remove("algorithmFamily") {
                save("algorithmFamily", family);
            }
            if let Some(curve) = algorithm.remove("ellipticCurve") {
                algorithm.insert("curve".to_owned(), curve);
            }
            if algorithm.get("primitive").is_some_and(|p| p == "key-wrap") {
                save("primitive", json!("key-wrap"));
                algorithm.insert("primitive".to_owned(), json!("other"));
            }
        }
        for field in ["certificateProperties", "relatedCryptoMaterialProperties"] {
            let Some(detail) = crypto.get_mut(field).and_then(Value::as_object_mut) else {
                continue;
            };
            for key in ["serialNumber", "fingerprint", "relatedCryptographicAssets"] {
                if let Some(value) = detail.remove(key) {
                    save(key, value);
                }
            }
        }
        if let Some(protocol) = crypto.get_mut("protocolProperties") {
            if !matches!(
                protocol["type"].as_str(),
                Some("tls" | "ssh" | "ipsec" | "ike" | "sstp" | "wpa" | "other" | "unknown")
            ) {
                save("type", protocol["type"].take());
                protocol["type"] = json!("other");
            }
            if let Some(suites) = protocol
                .get_mut("cipherSuites")
                .and_then(Value::as_array_mut)
            {
                // 1.7 groups have their own entry alongside the named suites.
                suites.retain(|entry| {
                    if let Some(groups) = entry.get("tlsGroups") {
                        save("tlsGroups", groups.clone());
                        false
                    } else {
                        true
                    }
                });
                if suites.is_empty() {
                    protocol.as_object_mut().unwrap().remove("cipherSuites");
                }
            }
        }
        if !extra.is_empty() {
            asset["properties"]
                .as_array_mut()
                .expect("assets have properties")
                .extend(extra);
        }
    }
    bill.as_object_mut().unwrap().remove("serialNumber");
    bill["serialNumber"] = json!(serial(bill));
}

/// Other bills refer to this one by its number, so the same bill has the same.
pub(crate) fn serial(bill: &Value) -> String {
    let digest = sha256(bill.to_string().as_bytes());
    // The marks of a UUID whose bits are made in a way of one's own.
    format!(
        "urn:uuid:{}-{}-8{}-a{}-{}",
        &digest[..8],
        &digest[8..12],
        &digest[13..16],
        &digest[17..20],
        &digest[20..32]
    )
}

/// The archives and programs in an artifact that findings are in.
struct Inside<'a> {
    /// Each below the path of the one it is in, or below nothing.
    known: BTreeMap<&'a str, Vec<&'a Value>>,
    /// The assets that are found in each and in no other inside of it, and
    /// whether any is more than the name of a library.
    assets: BTreeMap<&'a str, BTreeMap<String, bool>>,
    index: usize,
}

impl<'a> Inside<'a> {
    fn of(index: usize, artifact: &'a Artifact) -> Self {
        let all = artifact.answer["containers"].as_array();
        let all = all.into_iter().flatten();
        let all: Vec<_> = all
            .filter_map(|one| Some((one["path"].as_str()?, one)))
            .collect();
        let paths: HashSet<&str> = all.iter().map(|(path, _)| *path).collect();
        let mut known: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for (path, one) in &all {
            let mut outer = around(path).rev().skip(1);
            let outer = outer.find(|outer| paths.contains(outer));
            known.entry(outer.unwrap_or("")).or_default().push(*one);
        }
        let mut assets: BTreeMap<_, BTreeMap<_, bool>> = BTreeMap::new();
        for finding in findings(artifact.answer) {
            let places = finding["occurrences"].as_array().into_iter().flatten();
            for place in places {
                let location = place["location"].as_str().unwrap_or_default();
                let mut inner = around(location).rev();
                if let Some(path) = inner.find(|path| paths.contains(path)) {
                    let assets = assets.entry(path).or_default();
                    let is_used = assets.entry(reference_of(finding, index)).or_default();
                    *is_used |= place["evidence"] != "library-name";
                }
            }
        }
        Self {
            known,
            assets,
            index,
        }
    }

    fn below(&self, path: &str) -> impl Iterator<Item = (&'a str, &'a Value)> + '_ {
        let all = self.known.get(path).into_iter().flatten();
        all.map(|one| (one["path"].as_str().unwrap_or_default(), *one))
    }

    fn reference(&self, path: &str) -> String {
        format!("artifact:{}:{path}", self.index)
    }

    fn references(&self, path: &str) -> BTreeSet<String> {
        let below = self.below(path);
        below.map(|(path, _)| self.reference(path)).collect()
    }

    fn components(&self, path: &str) -> Vec<Value> {
        let below = self.below(path);
        let component = |(path, one): (&str, &Value)| {
            // The path in the archive it is in, which its bill can have too.
            let name = path.rsplit("!/").next().unwrap_or(path);
            let mut properties = vec![property("location", path)];
            for (key, name) in [("kind", "kind"), ("unpacked_sha256", "unpacked-sha256")] {
                properties.extend(one[key].as_str().map(|text| property(name, text)));
            }
            let mut out = json!({"type": "file", "bom-ref": self.reference(path), "name": name,
                "properties": properties});
            if let Some(digest) = one["sha256"].as_str() {
                out["hashes"] = json!([{"alg": "SHA-256", "content": digest}]);
            }
            let inner = self.components(path);
            if !inner.is_empty() {
                out["components"] = json!(inner);
            }
            out
        };
        below.map(component).collect()
    }

    fn dependencies(&self) -> Vec<Value> {
        let all = self.known.values().flatten();
        let paths = all.filter_map(|one| one["path"].as_str());
        paths
            .map(|path| {
                let (mut uses, mut has) = (self.references(path), BTreeSet::new());
                for (asset, is_used) in self.assets.get(path).into_iter().flatten() {
                    match is_used {
                        true => uses.insert(asset.clone()),
                        false => has.insert(asset.clone()),
                    };
                }
                let mut out = json!({"ref": self.reference(path), "dependsOn": uses});
                if !has.is_empty() {
                    out["provides"] = json!(has);
                }
                out
            })
            .collect()
    }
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

/// The state in words, every part that wasn't read, and what is looked for, so
/// that finding none of it means something, as properties.
pub fn coverage(record: &Value) -> Vec<Value> {
    let state = record["state"].as_str().unwrap_or("not-covered");
    let mut out = vec![property("coverage", state)];
    out.extend(
        record["reason"]
            .as_str()
            .map(|why| property("coverage-reason", &crate::terminal_name(why))),
    );
    let parts = record["parts"].as_array().into_iter().flatten();
    out.extend(
        parts
            .filter_map(Value::as_str)
            .map(|part| property("not-read", &crate::terminal_name(part))),
    );
    if let Some(gaps) = record["details"]["coverage_gaps"].as_array() {
        out.extend(
            gaps.iter()
                .map(|gap| property("not-read-detail", &gap.to_string())),
        );
    }
    let covers = record["covers"].as_array().into_iter().flatten();
    out.extend(
        covers
            .filter_map(Value::as_str)
            .map(|word| property("covers", word)),
    );
    out
}

fn words<'a>(finding: &'a Value, list: &str, key: &'a str) -> impl Iterator<Item = &'a str> {
    let places = finding[list].as_array().into_iter().flatten();
    places.filter_map(move |place| place[key].as_str())
}

fn key_reference(kind: &str, fingerprint: &str) -> String {
    format!("crypto:key:{kind}:{fingerprint}")
}

pub(crate) fn reference_of(finding: &Value, artifact: usize) -> String {
    let word = |key: &str| finding[key].as_str().unwrap_or("?").to_lowercase();
    match finding["kind"].as_str() {
        Some("certificate") => format!("crypto:certificate:{}", word("fingerprint")),
        Some("key") if finding["public_fingerprint"].is_string() => key_reference(
            &word("type"),
            finding["public_fingerprint"].as_str().unwrap_or_default(),
        ),
        Some("key") if finding["key_place"].is_array() => {
            format!(
                "crypto:key:{}:place:{artifact}:{}",
                word("type"),
                finding["key_place"]
            )
        }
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

/// Root and caller travel with each occurrence. The rest keeps the reference
/// unique even when two uses have the same file, symbol, caller and line.
pub(crate) fn occurrence_ref(root: usize, index: usize, asset: &str, place: &Value) -> String {
    let caller = place["caller"].as_str().unwrap_or_default();
    format!(
        "occurrence:{root}:{index}:{}:{caller}:{asset}",
        caller.len()
    )
}

pub(crate) fn occurrence_parts(reference: &str) -> Option<(usize, &str, &str)> {
    let mut parts = reference.strip_prefix("occurrence:")?.splitn(4, ':');
    let root = parts.next()?.parse().ok()?;
    parts.next()?.parse::<usize>().ok()?;
    let length = parts.next()?.parse().ok()?;
    let (caller, asset) = parts.next()?.split_at_checked(length)?;
    Some((root, caller, asset.strip_prefix(':')?))
}

fn asset(id: &str, uses: &Uses, known: &BTreeSet<&str>) -> Value {
    use crate::crypto::chrome_p256 as chrome;

    let first = uses[0].3;
    let all = |key: &str| -> BTreeSet<&str> {
        let lists = uses
            .iter()
            .filter_map(|(.., finding)| finding[key].as_array());
        lists.flatten().filter_map(Value::as_str).collect()
    };
    let mut properties = Vec::new();
    let evidence: BTreeSet<_> = uses
        .iter()
        .flat_map(|(.., finding)| words(finding, "occurrences", "evidence"))
        .collect();
    properties.extend(evidence.iter().map(|word| property("evidence", word)));
    let ships: BTreeSet<_> = uses
        .iter()
        .flat_map(|(.., finding)| words(finding, "occurrences", "ships"))
        .collect();
    properties.extend(ships.iter().map(|word| property("ships", word)));
    // The worst that any of its places shows.
    let has = |word: &str| {
        uses.iter()
            .any(|(.., one)| one["certificate_check"] == word)
    };
    if let Some(word) = ["off", "hostname-off"].into_iter().find(|word| has(word)) {
        properties.push(property("certificate-check", word));
    }
    if first["generator_for_secrets"] == false {
        properties.push(property("generator-for-secrets", "false"));
    }
    // In another artifact something else may use it.
    if uses
        .iter()
        .all(|(.., finding)| finding["part_of"].is_array())
    {
        properties.extend(all("part_of").iter().map(|word| property("part-of", word)));
    }
    let crypto = match first["kind"].as_str() {
        Some("protocol") => {
            for entry in uses.iter().flat_map(|(.., finding)| {
                finding["key_exchange_defaults"]
                    .as_array()
                    .into_iter()
                    .flatten()
            }) {
                let key = match entry["status"].as_str() {
                    Some(status) if status.starts_with("offers by default") => "offers-by-default",
                    Some(status) if status.starts_with("offers with build settings") => {
                        "offers-with-build-settings"
                    }
                    _ => "key-exchange-default",
                };
                properties.push(property(key, &entry.to_string()));
            }
            let sources: BTreeSet<_> = uses
                .iter()
                .flat_map(|(.., finding)| {
                    ["groups_from", "runtime_groups_from"].map(|key| &finding[key])
                })
                .filter_map(Value::as_str)
                .collect();
            for from in sources {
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
            let mut groups = all("groups");
            groups.extend(all("runtime_groups"));
            let suites = all("suites");
            let allowed: BTreeSet<_> = uses
                .iter()
                .filter(|(.., finding)| finding["groups_usage"] == "allowed")
                .filter_map(|(.., finding)| finding["groups"].as_array())
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            properties.extend(allowed.iter().map(|group| property("group-allowed", group)));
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
            let algorithms = uses.iter().map(|(.., one)| &one["algorithm"]);
            let mut material = related(material, algorithms, known);
            if let Some(public) = first["public_fingerprint"].as_str() {
                material["fingerprint"] = json!({"alg": "SHA-256", "content": public});
                if first["type"] == "private-key" {
                    related_public(&mut material, public, known);
                }
            }
            if first["public_half_missing"] == true {
                properties.push(property("public-half", "not in the file"));
            }
            if uses.iter().any(|(.., one)| one["encrypted"] == true) {
                properties.push(property("encrypted", "true"));
                if uses
                    .iter()
                    .all(|(.., one)| one["encrypted"] == true && one["also_unencrypted"] != true)
                {
                    material["securedBy"] = json!({"mechanism": "Password"});
                }
            }
            json!({"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": material})
        }
        _ => {
            let mut algorithm = Map::new();
            if let Some(successor) = first["standardized_as"].as_str() {
                properties.push(property("standardized-as", successor));
            }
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
            if !algorithm.contains_key("parameterSetIdentifier") {
                if let Some(parameters) = common_work(uses) {
                    algorithm.insert("parameterSetIdentifier".to_owned(), json!(parameters));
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
            let mut crypto = json!({"assetType": "algorithm", "algorithmProperties": algorithm});
            let details = security_levels::of(first);
            if let Some(oid) = details.oid {
                crypto["oid"] = json!(oid);
            }
            details.write_levels(&mut crypto["algorithmProperties"]);
            crypto
        }
    };
    let mut occurrences = Vec::new();
    for (root, artifact, layers, finding) in uses {
        let places = finding["occurrences"].as_array().into_iter().flatten();
        let listed: Vec<_> = shown(places.clone()).collect();
        if matches!(finding["kind"].as_str(), Some("algorithm" | "protocol")) {
            let mut retained = BTreeMap::<String, usize>::new();
            let hidden = places
                .filter(|place| !listed.iter().any(|visible| std::ptr::eq(*visible, *place)))
                .chain(finding["retained"].as_array().into_iter().flatten());
            let prefix = hidden
                .clone()
                .map(|place| place["location"].as_str().unwrap_or_default())
                .reduce(common_prefix)
                .unwrap_or_default();
            for place in hidden {
                let mut summary = Map::new();
                for key in [
                    "evidence",
                    "ships",
                    "certificate_check",
                    "uses",
                    "versions",
                    "usedforsecurity",
                ] {
                    if let Some(value) = place.get(key).filter(|value| !value.is_null()) {
                        summary.insert(key.to_owned(), value.clone());
                    }
                }
                if let Some(path) = place["location"].as_str() {
                    summary.insert("location".to_owned(), json!(&path[prefix.len()..]));
                }
                if place["password"] == true || place["password_stretching"]["scheme"].is_string() {
                    summary.insert("password".to_owned(), json!(true));
                }
                *retained
                    .entry(Value::Object(summary).to_string())
                    .or_default() += place["count"].as_u64().unwrap_or(1) as usize;
            }
            if !retained.is_empty() {
                properties.push(property(
                    "retained-evidence",
                    &json!({
                        "prefix":prefix, "places":retained,
                    })
                    .to_string(),
                ));
            }
        }
        for (index, place) in listed.into_iter().enumerate() {
            let mut context = place["evidence"].as_str().unwrap_or_default().to_owned();
            if let Some(caller) = place["caller"].as_str() {
                context = format!("{context} from {caller}");
            }
            if let Some(source) = place["source"].as_str() {
                context = format!("{context} at {source}");
            }
            let layer = layers.place(place["location"].as_str().unwrap_or_default());
            if let Some(layer) = layer {
                context = format!("{context}, {layer}");
            }
            if let Some(checks) = checking(place) {
                context = format!("{context}; {checks}");
            }
            if let Some(answer) = shipping(place) {
                context = format!("{context}; {answer}");
            }
            // The symbol is part of the comparison key, like the location.
            let mut occurrence = json!({"location": place["location"],
                "symbol": place["symbol"], "additionalContext": crate::terminal_name(&context)});
            if artifact.answer.get("unread_paths").is_some() {
                occurrence["bom-ref"] = json!(occurrence_ref(*root, index, id, place));
            }
            if let Some(line) = place["line"].as_u64() {
                occurrence["line"] = json!(line);
            }
            if place["versions"].is_object() {
                let value = json!({"occurrence": occurrences.len(), "versions": place["versions"]});
                properties.push(property("occurrence-versions", &value.to_string()));
            }
            if let Some(uses) = place["uses"].as_array() {
                let value = json!({"occurrence": occurrences.len(), "uses": uses});
                properties.push(property("occurrence-use", &value.to_string()));
            } else if place.get("uses").is_some() {
                // A layer saved without place use may still have group functions.
                let value = json!({"occurrence": occurrences.len(), "uses": []});
                properties.push(property("occurrence-use", &value.to_string()));
            }
            for (field, key) in [
                ("occurrence-ships", "ships"),
                ("occurrence-certificate-check", "certificate_check"),
            ] {
                if let Some(word) = place[key].as_str() {
                    let value = json!({"occurrence": occurrences.len(), "value": word});
                    properties.push(property(field, &value.to_string()));
                }
            }
            if place["usedforsecurity"] == false {
                let value = json!({"occurrence": occurrences.len(), "value": false});
                properties.push(property("occurrence-usedforsecurity", &value.to_string()));
            }
            if let Some(parameters) = place["password_stretching"].as_object() {
                let value = json!({"occurrence": occurrences.len(), "parameters": parameters});
                properties.push(property("password-stretching", &value.to_string()));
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
    let mut roles = all("chrome_p256_plan");
    if roles.contains(chrome::ISSUED) {
        roles.remove(chrome::MAY_BE_ISSUED);
    }
    if !roles.is_empty() {
        properties.extend(roles.iter().map(|role| property(chrome::RULE, role)));
        properties.push(property("chrome-p256-plan-date", chrome::DATE));
        properties.push(property("chrome-p256-plan-note", chrome::PLAN));
    }
    let mut out = json!({"type": "cryptographic-asset", "name": first["name"], "bom-ref": id,
        "cryptoProperties": crypto, "evidence": {"occurrences": occurrences},
        "properties": properties});
    if let Some(description) = first["description"].as_str() {
        out["description"] = json!(description);
    }
    if !roles.is_empty() {
        out["externalReferences"] = json!([{"type": "documentation", "url": chrome::SOURCE}]);
    }
    // CycloneDX's word for what a program doesn't have when it runs.
    if ships.iter().eq(["not-found"].iter()) {
        out["scope"] = json!("excluded");
    }
    out
}

fn common_prefix<'a>(first: &'a str, second: &str) -> &'a str {
    let mut end = first
        .bytes()
        .zip(second.bytes())
        .take_while(|(a, b)| a == b)
        .count();
    while !first.is_char_boundary(end) {
        end -= 1;
    }
    &first[..end]
}

/// A single explicit set can describe the asset only when every place agrees.
fn common_work(uses: &Uses) -> Option<String> {
    let mut common = None;
    for (.., finding) in uses {
        let places = finding["occurrences"].as_array()?;
        if finding["seen"].as_u64()? != places.len() as u64 {
            return None;
        }
        for place in places {
            let parameters = place["password_stretching"].as_object()?;
            if !parameters
                .iter()
                .all(|(key, value)| value.is_u64() || key == "scheme" && value.is_string())
            {
                return None;
            }
            if common.is_some_and(|previous| previous != parameters) {
                return None;
            }
            common = Some(parameters);
        }
    }
    let parameters = common?;
    Some(
        parameters
            .iter()
            .map(|(key, value)| match value.as_str() {
                Some(scheme) => format!("{key}={scheme}"),
                None => format!("{key}={value}"),
            })
            .collect::<Vec<_>>()
            .join(","),
    )
}

/// The first places, and at least one for each answer that a join gave and for
/// each that is told of certificates.
pub(crate) fn shown<'a>(
    places: impl Iterator<Item = &'a Value> + Clone,
) -> impl Iterator<Item = &'a Value> {
    let mut answers = BTreeSet::new();
    let mut versions = 0;
    let firsts: Vec<_> = places
        .clone()
        .filter(|place| {
            let words = ["ships", "certificate_check"].map(|key| place[key].as_str());
            let mut changed = false;
            for word in words.into_iter().flatten() {
                changed |= answers.insert(word);
            }
            let signature = place["uses"]
                .as_array()
                .is_some_and(|uses| uses.iter().any(|use_as| use_as == "signature"));
            changed |= crate::rules::place_versions(&place["versions"])
                .is_some_and(|facts| facts.adds_allowance(&mut versions));
            (signature && answers.insert("signature")) || changed
        })
        .collect();
    let is_first = move |place: &&Value| firsts.iter().any(|first| std::ptr::eq(*first, *place));
    let mut left = MAX_OCCURRENCES;
    let (must, may): (Vec<_>, Vec<_>) = places.partition(is_first);
    left -= must.len();
    must.into_iter().chain(may.into_iter().take(left))
}

/// What a place shows of its check of certificates, in words.
pub(crate) fn checking(place: &Value) -> Option<&'static str> {
    Some(match place["certificate_check"].as_str()? {
        "on" => "checks certificates",
        "off" => "turns the check of certificates off",
        _ => "turns the check of the host name off",
    })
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
    let mut out = related(out, algorithms, known);
    if let Some(public) = finding["public_fingerprint"].as_str() {
        related_public(&mut out, public, known);
    }
    json!({"assetType": "certificate", "certificateProperties": out})
}

fn related<'a>(
    mut out: Value,
    algorithms: impl IntoIterator<Item = &'a Value>,
    known: &BTreeSet<&str>,
) -> Value {
    let mut listed = BTreeSet::new();
    let assets: Vec<_> = algorithms
        .into_iter()
        .filter_map(Value::as_str)
        .map(|name| format!("crypto:algorithm:{}", name.to_lowercase()))
        .filter(|reference| known.contains(reference.as_str()))
        .filter(|reference| listed.insert(reference.clone()))
        .map(|reference| json!({"type": "algorithm", "ref": reference}))
        .collect();
    if !assets.is_empty() {
        out["relatedCryptographicAssets"] = json!(assets);
    }
    out
}

fn related_public(out: &mut Value, fingerprint: &str, known: &BTreeSet<&str>) {
    let reference = key_reference("public-key", fingerprint);
    if known.contains(reference.as_str()) {
        let asset = json!({"type": "publicKey", "ref": reference});
        if let Some(assets) = out["relatedCryptographicAssets"].as_array_mut() {
            assets.push(asset);
        } else {
            out["relatedCryptographicAssets"] = json!([asset]);
        }
    }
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

pub(crate) fn property(name: &str, value: &str) -> Value {
    json!({"name": format!("{TOOL}:{name}"), "value": value})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configured_tls_groups_are_marked_in_a_bill_with_defaults() {
        let defaults = json!({"findings": {"cryptography": [{
            "kind": "protocol", "name": "TLS", "groups_from": "default", "groups": ["P-256"]
        }]}});
        let settings = json!({"findings": {"cryptography": [{
            "kind": "protocol", "name": "TLS", "groups_from": "config", "groups_usage": "allowed",
            "groups": ["X25519"]
        }]}});
        let artifacts =
            [(&defaults, "application"), (&settings, "settings")].map(|(answer, name)| Artifact {
                name,
                sha256: None,
                answer,
                is_source: false,
            });
        let answer = bill(&artifacts);
        let tls = answer["components"]
            .as_array()
            .unwrap()
            .iter()
            .find(|component| component["name"] == "TLS")
            .unwrap();
        let properties = tls["properties"].as_array().unwrap();
        assert!(properties.contains(&property("group-allowed", "X25519")));
        assert!(!properties.contains(&property("group-allowed", "P-256")));
    }
}
