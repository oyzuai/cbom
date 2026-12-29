//! Offline CycloneDX document merge. Resolve local names before joining any edges.
use crate::{compare, contents::sha256, cyclonedx, Budget};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
};

const LIMIT: &str = "CycloneDX merge exceeds the work limit";
const INVALID: &str = "invalid CycloneDX collection or reference";
const CONFLICT: &str = "conflicting CycloneDX component identities";
type Result<T> = std::result::Result<T, &'static str>;

/// A whole release has a single budget, including repeated input files.
pub fn files(paths: &[PathBuf]) -> std::result::Result<Value, String> {
    if !(1..=64).contains(&paths.len()) {
        return Err("merge takes between 1 and 64 CycloneDX files".into());
    }
    let mut bytes_left = 64u64 << 20;
    let docs = paths.iter().enumerate().map(|(index, path)| {
        let size = path
            .metadata()
            .map_err(|_| "cannot read merge input")?
            .len();
        bytes_left = bytes_left
            .checked_sub(size)
            .ok_or("merge exceeds the total byte limit")?;
        compare::read(path).map_err(|e| format!("merge input {}: {e}", index + 1))
    });
    collect(docs)
}

/// Merge two bounded CycloneDX JSON inputs without temporary files.
pub fn pair(a: &[u8], b: &[u8]) -> std::result::Result<Value, String> {
    collect([a, b].into_iter().map(compare::parse))
}

fn collect(
    inputs: impl Iterator<Item = std::result::Result<Value, String>>,
) -> std::result::Result<Value, String> {
    let budget = Budget::of(192 << 20);
    let mut documents = BTreeMap::new();
    for doc in inputs {
        let doc = doc?;
        if !matches!(doc["specVersion"].as_str(), Some("1.5" | "1.6" | "1.7")) {
            return Err("merge expects CycloneDX 1.5, 1.6 or 1.7 JSON".into());
        }
        let data = doc.to_string();
        budget.spend(4 * data.len()).ok_or(LIMIT)?;
        // Keep an SBOM with a primary component in the primary position.
        let key = (
            !doc["metadata"]["component"].is_object(),
            doc["components"].as_array().is_some_and(|items| {
                items
                    .iter()
                    .any(|item| item["type"] == "cryptographic-asset")
            }),
            sha256(data.as_bytes()),
        );
        documents.entry(key).or_insert(doc);
    }
    if documents.len() == 1 && documents.values().next().unwrap()["specVersion"] == "1.7" {
        let document = documents.into_values().next().unwrap();
        let mut copy = document.clone();
        let mut names = BTreeMap::new();
        Inventory::default().identify(&mut copy, &mut names, &budget, false, 0)?;
        rewrite(&mut copy, "", &names, &budget, false)?;
        cyclonedx::validate_export(&document)?;
        return Ok(document);
    }
    let mut state = Inventory::default();
    let mut native = BTreeMap::new();
    let mut output = json!({"bomFormat":"CycloneDX","specVersion":"1.7","version":1,
        "$schema":"http://cyclonedx.org/schema/bom-1.7.schema.json"});
    for (i, mut doc) in documents.into_values().enumerate() {
        let root = doc.as_object_mut().ok_or(INVALID)?;
        for key in ["$schema", "specVersion", "serialNumber", "version"] {
            root.remove(key);
        }
        if root.contains_key("signature") {
            return Err("a signed bill cannot be merged without invalidating its signature".into());
        }
        let mut names = BTreeMap::new();
        state.identify(&mut doc, &mut names, &budget, false, 0)?;
        if compare::is_native(&doc) {
            native_ids(&doc, &names, &mut native, &budget)?;
        }
        rewrite(&mut doc, "", &names, &budget, false)?;
        if let Some(metadata) = doc.get_mut("metadata") {
            if let Some(tools) = metadata.get_mut("tools").filter(|v| v.is_array()) {
                let mut components = tools.take();
                for item in components.as_array_mut().unwrap() {
                    if let Some(vendor) = item.as_object_mut().ok_or(INVALID)?.remove("vendor") {
                        item["author"] = vendor;
                    }
                    item["type"] = json!("application");
                }
                *tools = json!({"components":components});
            }
            if let Some(primary) = metadata.as_object_mut().ok_or(INVALID)?.remove("component") {
                if let Some(slot) = state.take(primary, &budget)? {
                    if i == 0 {
                        metadata["component"] = slot;
                    } else {
                        state.roots.push(slot);
                    }
                }
            }
        }
        let root = doc.as_object_mut().unwrap();
        for item in list(root.remove("components"))? {
            if let Some(slot) = state.take(item, &budget)? {
                state.roots.push(slot);
            }
        }
        for edge in list(root.remove("dependencies"))? {
            let id = edge["ref"].as_str().ok_or(INVALID)?.to_owned();
            combine(state.edges.entry(id).or_default(), edge, &budget)?;
        }
        combine(&mut output, doc, &budget)?;
    }
    if let Some(primary) = output.pointer_mut("/metadata/component") {
        state.fill(primary, 0)?;
    }
    let mut roots = std::mem::take(&mut state.roots);
    for slot in &mut roots {
        state.fill(slot, 0)?;
    }
    output["components"] = Value::Array(roots);
    output["dependencies"] = Value::Array(state.edges.into_values().collect());
    if !native.is_empty() {
        // A later native scan can share an identity with a prior SBOM.
        // Rename the merged components and all their incoming edges together.
        rewrite(&mut output, "", &native, &budget, true)?;
    }
    cyclonedx::validate_export(&output)?;
    output["serialNumber"] = json!(cyclonedx::serial(&output));
    Ok(output)
}

fn list(value: Option<Value>) -> Result<Vec<Value>> {
    match value {
        None => Ok(vec![]),
        Some(Value::Array(v)) => Ok(v),
        _ => Err(INVALID),
    }
}

#[derive(Default)]
struct Inventory {
    ids: BTreeMap<String, String>,
    parts: BTreeMap<String, Value>,
    edges: BTreeMap<String, Value>,
    roots: Vec<Value>,
    next: usize,
}

// A reference is local to a bill. Neither it nor the displayed name establishes identity.
fn identities(item: &Value) -> Vec<String> {
    let mut keys = vec![];
    if let Some(purl) = item["purl"]
        .as_str()
        .filter(|p| p.starts_with("pkg:") && p.contains('/') && !p.contains(char::is_whitespace))
    {
        keys.push(purl.to_owned());
    }
    for hash in item["hashes"].as_array().into_iter().flatten() {
        let Some(hex) = hash["content"].as_str() else {
            continue;
        };
        let Some(alg) = hash["alg"].as_str() else {
            continue;
        };
        let length = match alg {
            "MD5" => 32,
            "SHA-1" => 40,
            "SHA-256" | "SHA3-256" | "BLAKE2b-256" | "BLAKE3" => 64,
            "SHA-384" | "SHA3-384" | "BLAKE2b-384" => 96,
            "SHA-512" | "SHA3-512" | "BLAKE2b-512" => 128,
            _ => continue,
        };
        if hex.len() == length && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            keys.push(format!("hash:{alg}:{}", hex.to_ascii_lowercase()));
        }
    }
    let crypto = &item["cryptoProperties"];
    if item["type"] == "cryptographic-asset"
        && crypto["assetType"] == "algorithm"
        && crypto["algorithmProperties"]["primitive"].is_string()
    {
        keys.push(format!("algorithm:{}:{}", item["name"], crypto));
    }
    keys
}

impl Inventory {
    fn identify(
        &mut self,
        node: &mut Value,
        names: &mut BTreeMap<String, String>,
        budget: &Budget,
        component: bool,
        depth: usize,
    ) -> Result<()> {
        if depth > 64 {
            return Err("CycloneDX merge exceeds the nesting limit");
        }
        budget.spend(32).ok_or(LIMIT)?;
        match node {
            Value::Array(items) => {
                for item in items {
                    self.identify(item, names, budget, component, depth + 1)?;
                }
            }
            Value::Object(_) => {
                if node.get("signature").is_some() {
                    return Err("signed content cannot be rewritten during merge");
                }
                if component || node.get("bom-ref").is_some() {
                    let keys = if component { identities(node) } else { vec![] };
                    let mut matches = keys.iter().filter_map(|k| self.ids.get(k));
                    let id = if let Some(id) = matches.next() {
                        if matches.any(|other| other != id) {
                            return Err(CONFLICT);
                        }
                        id.clone()
                    } else {
                        self.next += 1;
                        format!("merged:{}", self.next)
                    };
                    for key in keys {
                        self.ids.insert(key, id.clone());
                    }
                    if let Some(old) = node.get("bom-ref") {
                        let old = old.as_str().ok_or(INVALID)?;
                        if old.is_empty() || names.insert(old.to_owned(), id.clone()).is_some() {
                            return Err("duplicate or empty bom-ref in a CycloneDX file");
                        }
                    }
                    node["bom-ref"] = json!(id);
                }
                for (key, value) in node.as_object_mut().unwrap() {
                    let nested =
                        matches!((depth, key.as_str()), (0, "components") | (1, "component"))
                            || (component && key == "components");
                    self.identify(value, names, budget, nested, depth + 1)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn take(&mut self, mut item: Value, budget: &Budget) -> Result<Option<Value>> {
        let id = item["bom-ref"].as_str().ok_or(INVALID)?.to_owned();
        let nested = list(item.as_object_mut().ok_or(INVALID)?.remove("components"))?;
        let mut children = vec![];
        for child in nested {
            if let Some(slot) = self.take(child, budget)? {
                children.push(slot);
            }
        }
        if !children.is_empty() {
            item["components"] = Value::Array(children);
        }
        if let Some(old) = self.parts.get_mut(&id) {
            if old["type"] != item["type"]
                || (item["type"] == "cryptographic-asset"
                    && (old["cryptoProperties"]["assetType"] == "algorithm"
                        || item["cryptoProperties"]["assetType"] == "algorithm")
                    && (old["name"] != item["name"]
                        || old["cryptoProperties"] != item["cryptoProperties"]))
            {
                return Err(CONFLICT);
            }
            let mut hashes = BTreeMap::new();
            for value in [&*old, &item] {
                for hash in value["hashes"].as_array().into_iter().flatten() {
                    budget.spend(64).ok_or(LIMIT)?;
                    let alg = hash["alg"].as_str().ok_or(INVALID)?;
                    let hex = hash["content"].as_str().ok_or(INVALID)?;
                    budget.spend(alg.len() + hex.len()).ok_or(LIMIT)?;
                    if hashes
                        .insert(alg, hex)
                        .is_some_and(|before| !before.eq_ignore_ascii_case(hex))
                    {
                        return Err(CONFLICT);
                    }
                }
            }
            if old["purl"].is_string() && item["purl"].is_string() && old["purl"] != item["purl"] {
                return Err(CONFLICT);
            }
            let offset = old
                .pointer("/evidence/occurrences")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            if offset > 0 {
                shift(&mut item, offset)?;
            }
            combine(old, item, budget)?;
            Ok(None)
        } else {
            self.parts.insert(id.clone(), item);
            Ok(Some(Value::String(id)))
        }
    }

    fn fill(&mut self, slot: &mut Value, depth: usize) -> Result<()> {
        if depth > 30 {
            return Err("merged component hierarchy exceeds the nesting limit");
        }
        *slot = self
            .parts
            .remove(slot.as_str().ok_or(INVALID)?)
            .ok_or(INVALID)?;
        for child in slot
            .get_mut("components")
            .and_then(Value::as_array_mut)
            .into_iter()
            .flatten()
        {
            self.fill(child, depth + 1)?;
        }
        Ok(())
    }
}

// The diff reader decodes native artifact and caller information from the
// identifiers. Assign globally unique numbers without guessing from paths.
fn native_ids(
    doc: &Value,
    names: &BTreeMap<String, String>,
    mapped: &mut BTreeMap<String, String>,
    budget: &Budget,
) -> Result<()> {
    let files: BTreeSet<_> = doc["components"]
        .as_array()
        .into_iter()
        .flatten()
        .chain(doc["metadata"].get("component"))
        .filter(|item| item["type"] == "file")
        .filter_map(|item| item["bom-ref"].as_str())
        .collect();
    let mut roots = BTreeMap::new();
    for (old, id) in names {
        if !files.contains(id.as_str()) {
            continue;
        }
        let Some((index, path)) = old
            .strip_prefix("artifact:")
            .and_then(|r| r.split_once(':'))
        else {
            continue;
        };
        let number = id.strip_prefix("merged:").ok_or(INVALID)?;
        if roots
            .insert(index.parse::<usize>().map_err(|_| INVALID)?, number)
            .is_some()
        {
            return Err(CONFLICT);
        }
        budget.spend(path.len() + 32).ok_or(LIMIT)?;
        mapped.insert(id.clone(), format!("artifact:{number}:{path}"));
    }
    for (old, id) in names {
        let Some((root, caller, asset)) = cyclonedx::occurrence_parts(old) else {
            continue;
        };
        let root = roots.get(&root).ok_or(INVALID)?;
        let asset = names.get(asset).ok_or(INVALID)?;
        let index = id.strip_prefix("merged:").ok_or(INVALID)?;
        budget.spend(caller.len() + asset.len() + 64).ok_or(LIMIT)?;
        mapped.insert(
            id.clone(),
            format!(
                "occurrence:{root}:{index}:{}:{caller}:{asset}",
                caller.len()
            ),
        );
    }
    Ok(())
}

// Change only reference fields. A name or description can equal a local identifier.
fn rewrite(
    node: &mut Value,
    key: &str,
    names: &BTreeMap<String, String>,
    budget: &Budget,
    final_ids: bool,
) -> Result<()> {
    budget.spend(16).ok_or(LIMIT)?;
    match node {
        Value::Array(items) => {
            for item in items {
                rewrite(item, key, names, budget, final_ids)?;
            }
        }
        Value::Object(object) => {
            for (field, value) in object {
                rewrite(value, field, names, budget, final_ids)?;
            }
        }
        Value::String(text)
            if final_ids && key == "bom-ref"
                || matches!(
                    key,
                    "ref"
                        | "dependsOn"
                        | "provides"
                        | "assemblies"
                        | "dependencies"
                        | "vulnerabilities"
                        | "subjects"
                        | "algorithms"
                        | "cryptoRefArray"
                        | "algorithmRef"
                        | "signatureAlgorithmRef"
                        | "subjectPublicKeyRef"
                        | "patentRefs"
                        | "assessor"
                        | "requirement"
                        | "claims"
                        | "counterClaims"
                        | "mitigationStrategies"
                        | "counterEvidence"
                        | "target"
                        | "requirements"
                        | "parent"
                        | "members"
                        | "attributedTo"
                        | "process"
                        | "asserter"
                        | "tools"
                        | "evidence"
                        | "algorithm"
                        | "auth"
                        | "encr"
                        | "integ"
                        | "ke"
                        | "prf"
                ) =>
        {
            if let Some(new) = names.get(text) {
                budget.spend(new.len()).ok_or(LIMIT)?;
                text.clone_from(new);
            } else if !final_ids
                && matches!(
                    key,
                    "ref" | "dependsOn" | "provides" | "assemblies" | "dependencies"
                )
                && !text.starts_with("urn:cdx:")
            {
                return Err("unresolved local reference in CycloneDX document");
            }
        }
        _ => {}
    }
    Ok(())
}

// The occurrence index in our properties is zero based, local to the asset.
fn shift(item: &mut Value, offset: usize) -> Result<()> {
    for prop in item
        .get_mut("properties")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
    {
        let Some(name) = prop["name"].as_str() else {
            continue;
        };
        if name.starts_with("oyzu-cbom:occurrence-") || name == "oyzu-cbom:password-stretching" {
            let mut data: Value = serde_json::from_str(prop["value"].as_str().ok_or(INVALID)?)
                .map_err(|_| INVALID)?;
            let n = data["occurrence"].as_u64().ok_or(INVALID)?;
            data["occurrence"] = json!(n.checked_add(offset as u64).ok_or(INVALID)?);
            prop["value"] = Value::String(data.to_string());
        }
    }
    Ok(())
}

fn combine(left: &mut Value, right: Value, budget: &Budget) -> Result<()> {
    budget.spend(32).ok_or(LIMIT)?;
    match (left, right) {
        (left @ Value::Null, right) => *left = right,
        (Value::Object(fields), Value::Object(more)) => {
            for (name, value) in more {
                let place = fields.entry(name.as_str()).or_insert(Value::Null);
                if name == "occurrences" && place.is_array() {
                    place.as_array_mut().unwrap().extend(list(Some(value))?);
                } else {
                    combine(place, value, budget)?;
                }
            }
        }
        (Value::Array(a), Value::Array(b)) => {
            let mut seen = BTreeSet::new();
            for item in a.iter() {
                let bytes = item.to_string();
                budget.spend(bytes.len() + 32).ok_or(LIMIT)?;
                seen.insert(sha256(bytes.as_bytes()));
            }
            for item in b {
                let bytes = item.to_string();
                budget.spend(bytes.len() + 32).ok_or(LIMIT)?;
                if seen.insert(sha256(bytes.as_bytes())) {
                    a.push(item);
                }
            }
        }
        (Value::Array(_) | Value::Object(_), _) | (_, Value::Array(_) | Value::Object(_)) => {
            return Err(INVALID)
        }
        _ => {} // Deterministic primary bill supplies descriptive scalar fields.
    }
    Ok(())
}
