//! Compares the places listed in two CycloneDX scans. Only a positive record
//! of reading a place can turn a missing finding into a removal.

use crate::{
    crypto::name,
    cyclonedx::{occurrence_parts, property, serial},
    join::build_name,
    printable, Budget, TOOL,
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    fs::File,
    io::Read,
    path::Path,
};

const MAX_BYTES: usize = 32 << 20;
const MAX_JSON_ITEMS: usize = 500_000;
const MAX_NAME: usize = 1_024;
const WORK: usize = 48 << 20;

pub fn read(path: &Path) -> Result<Value, String> {
    if !path
        .metadata()
        .map_err(|error| error.to_string())?
        .is_file()
    {
        return Err("expected a regular CycloneDX file".to_owned());
    }
    let file = File::open(path).map_err(|error| error.to_string())?;
    let size = file.metadata().map_err(|error| error.to_string())?;
    if !size.is_file() {
        return Err("expected a regular CycloneDX file".to_owned());
    }
    if size.len() > MAX_BYTES as u64 {
        return Err("CycloneDX file exceeds the 32 MiB byte limit".to_owned());
    }
    let mut bytes = Vec::new();
    file.take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    parse(&bytes)
}

/// Also used by the fuzzer. serde_json enforces its nesting limit.
pub fn parse(bytes: &[u8]) -> Result<Value, String> {
    if bytes.len() > MAX_BYTES {
        return Err("CycloneDX file exceeds the 32 MiB byte limit".to_owned());
    }
    // Bound the number of values before serde_json allocates the document.
    let (mut quoted, mut escaped, mut items) = (false, false, 0);
    for &byte in bytes {
        match (quoted, escaped, byte) {
            (true, true, _) => escaped = false,
            (true, false, b'\\') => escaped = true,
            (_, false, b'"') => quoted = !quoted,
            (false, _, b'[' | b'{' | b',' | b':') => {
                items += 1;
                if items > MAX_JSON_ITEMS {
                    return Err("CycloneDX file exceeds the JSON item limit".to_owned());
                }
            }
            _ => {}
        }
    }
    let document: Value = serde_json::from_slice(bytes).map_err(|error| error.to_string())?;
    if document["bomFormat"] != "CycloneDX"
        || document["specVersion"].as_str().is_none()
        || document
            .get("components")
            .is_some_and(|parts| !parts.is_array())
    {
        return Err("expected a CycloneDX JSON document".to_owned());
    }
    Ok(document)
}

fn parts(component: &Value) -> impl Iterator<Item = &Value> {
    component["components"].as_array().into_iter().flatten()
}

fn properties<'a>(component: &'a Value, key: &str) -> impl Iterator<Item = &'a str> {
    let property = format!("{TOOL}:{key}");
    component["properties"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(move |pair| pair["name"] == property)
        .filter_map(|pair| pair["value"].as_str())
}

fn short(text: &str) -> Option<&str> {
    (text.len() <= MAX_NAME).then_some(text)
}

fn normalized(path: &str) -> String {
    // Keep directories, extensions and the boundary between an archive and its members.
    path.split('!')
        .map(|part| {
            part.split(['/', '\\'])
                .map(build_name)
                .collect::<Vec<_>>()
                .join("/")
        })
        .collect::<Vec<_>>()
        .join("!")
}

fn inside(path: &str, root: &str) -> bool {
    path.strip_prefix(root)
        .is_some_and(|tail| tail.is_empty() || tail.starts_with('/') || tail.starts_with("!/"))
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct RootKey {
    name: String,
    source: bool,
}

struct Root<'a> {
    raw: &'a str,
    key: RootKey,
    covered: bool,
    legacy_file: bool,
    limited: bool,
    paths: BTreeMap<String, bool>,
}

impl Root<'_> {
    fn read(&self, path: &str) -> bool {
        !self.limited
            && (self.paths.get(path) == Some(&true)
                || self.legacy_file && self.covered && path == self.key.name)
    }

    fn ambiguous(&self, path: &str) -> bool {
        self.paths.get(path) == Some(&false)
    }
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Group<'a> {
    kind: &'a str,
    algorithm: &'a str,
    artifact: String,
    source: bool,
    caller: &'a str,
    symbol: &'a str,
}

struct Place<'a> {
    root: usize,
    raw: &'a str,
    path: String,
    line: Option<u64>,
    reference: Option<&'a str>,
}

struct Scan<'a> {
    version: Option<&'a str>,
    reader: Option<&'a str>,
    native: bool,
    roots: BTreeMap<usize, Root<'a>>,
    counts: BTreeMap<RootKey, usize>,
    names: BTreeMap<(String, String), &'a str>,
    groups: BTreeMap<Group<'a>, Vec<Place<'a>>>,
    truncated: BTreeSet<(&'a str, &'a str)>,
    unmatched: Vec<Value>,
    notes: Vec<&'static str>,
}

fn tool_version(bill: &Value) -> Option<Option<&str>> {
    let tools = &bill["metadata"]["tools"];
    let tools = tools.as_array().into_iter().flatten().chain(parts(tools));
    tools
        .filter(|tool| tool["name"] == TOOL)
        .map(|tool| tool["version"].as_str().and_then(short))
        .next()
}

pub fn is_native(bill: &Value) -> bool {
    tool_version(bill).is_some()
}

impl<'a> Scan<'a> {
    fn of(bill: &'a Value) -> Result<Self, String> {
        let version = tool_version(bill);
        let mut scan = Self {
            version: version.flatten(),
            reader: properties(&bill["metadata"], "reader-version")
                .next()
                .and_then(short),
            native: version.is_some(),
            roots: BTreeMap::new(),
            counts: BTreeMap::new(),
            names: BTreeMap::new(),
            groups: BTreeMap::new(),
            truncated: BTreeSet::new(),
            unmatched: Vec::new(),
            notes: Vec::new(),
        };
        let budget = Budget::of(WORK);
        let mut legacy = BTreeMap::new();
        if scan.native {
            for component in parts(bill).filter(|part| part["type"] == "file") {
                let index = component["bom-ref"]
                    .as_str()
                    .and_then(|reference| reference.strip_prefix("artifact:"))
                    .and_then(|reference| reference.split_once(':'))
                    .and_then(|(index, _)| index.parse::<usize>().ok());
                let raw = component["name"].as_str().and_then(short);
                let (Some(index), Some(raw)) = (index, raw) else {
                    scan.notes
                        .push("An artifact has no usable name or reference.");
                    continue;
                };
                let state = properties(component, "coverage").next();
                let status = properties(component, "read-paths").next();
                let mut paths = BTreeMap::new();
                for path in properties(component, "read-path") {
                    pay(&budget, path.len())?;
                    if let Some(path) = short(path).filter(|path| inside(path, raw)) {
                        paths
                            .entry(normalized(path))
                            .and_modify(|unique| *unique = false)
                            .or_insert(true);
                    }
                }
                let key = RootKey {
                    name: normalized(raw),
                    source: properties(component, "is-source").any(|value| value == "true"),
                };
                let root = Root {
                    raw,
                    key: key.clone(),
                    covered: state == Some("covered")
                        && properties(component, "not-read").next().is_none(),
                    legacy_file: status.is_none() && component["hashes"].is_array(),
                    limited: status.is_some_and(|status| status != "listed"),
                    paths,
                };
                if scan.roots.insert(index, root).is_some() {
                    return Err("a scan repeats an artifact reference".to_owned());
                }
                *scan.counts.entry(key).or_default() += 1;
                legacy
                    .entry(raw)
                    .and_modify(|number| *number = None)
                    .or_insert(Some(index));
            }
        }
        let mut stack: Vec<_> = parts(bill)
            .chain(bill["metadata"].get("component"))
            .collect();
        let mut references = BTreeSet::new();
        while let Some(component) = stack.pop() {
            stack.extend(parts(component));
            if component["type"] != "cryptographic-asset" {
                continue;
            }
            let algorithm = component["name"].as_str().unwrap_or_default();
            let kind = component["cryptoProperties"]["assetType"]
                .as_str()
                .unwrap_or_default();
            pay(&budget, algorithm.len().saturating_add(kind.len()))?;
            let (Some(algorithm), Some(kind)) = (short(algorithm), short(kind)) else {
                scan.notes
                    .push("A cryptographic asset has a name that is too long to match.");
                continue;
            };
            if algorithm.is_empty() {
                scan.notes
                    .push("A cryptographic asset has no name to match.");
                continue;
            }
            scan.names.insert(
                (kind.to_ascii_lowercase(), algorithm.to_lowercase()),
                algorithm,
            );
            if !scan.native {
                continue;
            }
            if properties(component, "occurrences").next().is_some() {
                scan.truncated.insert((kind, algorithm));
            }
            let mut any = false;
            for occurrence in component["evidence"]["occurrences"]
                .as_array()
                .into_iter()
                .flatten()
            {
                any = true;
                let reference = occurrence["bom-ref"].as_str();
                let path = occurrence["location"].as_str().unwrap_or_default();
                let symbol = occurrence["symbol"].as_str().unwrap_or_default();
                let context = occurrence["additionalContext"].as_str().unwrap_or_default();
                pay(
                    &budget,
                    512 + algorithm.len()
                        + kind.len()
                        + path.len() * 3
                        + symbol.len()
                        + context.len()
                        + reference.map_or(0, str::len),
                )?;
                let root = if let Some(reference) = reference {
                    occurrence_parts(reference).and_then(|(root, caller, asset)| {
                        (component["bom-ref"] == asset && references.insert(reference))
                            .then_some((root, caller))
                    })
                } else {
                    let first = path.split(['/', '!']).next().unwrap_or_default();
                    legacy
                        .get(first)
                        .copied()
                        .flatten()
                        .and_then(|root| legacy_caller(context).map(|caller| (root, caller)))
                };
                let matched = root.and_then(|(id, caller)| {
                    let root = scan.roots.get(&id)?;
                    let caller = short(caller)?;
                    let path = short(path).filter(|path| inside(path, root.raw))?;
                    let symbol = short(symbol)?;
                    let nested = path.rsplit_once("!/").map_or(root.raw, |(outer, _)| outer);
                    Some((id, root, path, caller, symbol, nested))
                });
                let Some((id, root, path, caller, symbol, nested)) = matched else {
                    scan.truncated.insert((kind, algorithm));
                    scan.unmatched.push(unmatched(
                        algorithm,
                        Some(path),
                        "occurrence has no certain artifact or caller",
                    ));
                    continue;
                };
                let group = Group {
                    kind,
                    algorithm,
                    artifact: normalized(nested),
                    source: root.key.source,
                    caller,
                    symbol,
                };
                scan.groups.entry(group).or_default().push(Place {
                    root: id,
                    raw: path,
                    path: normalized(path),
                    line: occurrence["line"].as_u64(),
                    reference,
                });
            }
            if !any {
                scan.truncated.insert((kind, algorithm));
                scan.unmatched
                    .push(unmatched(algorithm, None, "asset has no occurrence"));
            }
        }
        Ok(scan)
    }

    fn unique_roots(&self) -> BTreeMap<&RootKey, &Root<'a>> {
        self.roots
            .values()
            .filter(|root| self.counts.get(&root.key) == Some(&1))
            .map(|root| (&root.key, root))
            .collect()
    }
}

fn pay(budget: &Budget, bytes: usize) -> Result<(), String> {
    budget
        .spend(64 + bytes)
        .ok_or_else(|| "CycloneDX comparison exceeds the work limit".to_owned())
}

/// Older bills put the caller first in their prose. Some source information is
/// lossy. Treat contexts outside the writer's grammar as unmatched.
fn legacy_caller(context: &str) -> Option<&str> {
    let end = [" at ", ", ", "; "];
    let evidence = context.split([' ', ',', ';']).next().unwrap_or_default();
    if ![
        "own-call",
        "dependency-call",
        "source",
        "config",
        "linked",
        "certificate",
        "library-name",
    ]
    .contains(&evidence)
    {
        return context.is_empty().then_some("");
    }
    let rest = context.strip_prefix(evidence)?;
    let Some(caller) = rest.strip_prefix(" from ") else {
        return (rest.is_empty() || end.iter().any(|word| rest.starts_with(word))).then_some("");
    };
    let end = end
        .iter()
        .filter_map(|word| caller.find(word))
        .min()
        .unwrap_or(caller.len());
    Some(&caller[..end])
}

fn unmatched(algorithm: &str, location: Option<&str>, reason: &str) -> Value {
    json!({"algorithm":algorithm, "location":location.map(name), "reason":reason})
}

pub struct Report {
    pub warnings: Vec<String>,
    changes: Vec<Value>,
    current: BTreeMap<String, &'static str>,
}

impl Report {
    pub fn json(&self) -> Value {
        json!({"comparable": self.warnings.is_empty(), "warnings": self.warnings,
            "changes": self.changes})
    }

    pub(crate) fn changes(&self) -> &[Value] {
        &self.changes
    }

    pub(crate) fn state(&self, reference: &str) -> Option<&'static str> {
        self.current.get(reference).copied()
    }

    pub fn annotate(&self, bill: &mut Value) {
        let mut report = vec![property(
            "baseline-comparable",
            if self.warnings.is_empty() {
                "true"
            } else {
                "false"
            },
        )];
        report.extend(
            self.warnings
                .iter()
                .map(|warning| property("baseline-warning", warning)),
        );
        if let Some(properties) = bill["metadata"]["properties"].as_array_mut() {
            properties.extend(report);
        } else {
            bill["metadata"]["properties"] = json!(report);
        }
        if let Some(components) = bill["components"].as_array_mut() {
            for asset in components
                .iter_mut()
                .filter(|asset| asset["type"] == "cryptographic-asset")
            {
                let marks: Vec<_> = asset["evidence"]["occurrences"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|place| {
                        let reference = place["bom-ref"].as_str()?;
                        let state = self.state(reference)?;
                        Some(property("baseline-state", &format!("{state} {reference}")))
                    })
                    .collect();
                if let Some(properties) = asset["properties"].as_array_mut() {
                    properties.extend(marks);
                }
            }
        }
        if let Some(fields) = bill.as_object_mut() {
            fields.remove("serialNumber");
        }
        bill["serialNumber"] = json!(serial(bill));
    }

    pub fn text(&self, markdown: bool) -> String {
        let mut out = String::new();
        if markdown {
            out.push_str("## Scan comparison\n\n");
        }
        let label = |text: &str| {
            let text = printable(text);
            if !markdown {
                return text;
            }
            text.chars().fold(String::new(), |mut out, ch| {
                // Escaping punctuation also prevents links, mentions and HTML.
                if ch.is_ascii_punctuation() {
                    let _ = write!(out, "&#{};", u32::from(ch));
                } else {
                    out.push(ch);
                }
                out
            })
        };
        for warning in &self.warnings {
            let _ = writeln!(out, "Cannot fully compare: {}", label(warning));
            if markdown {
                out.push('\n');
            }
        }
        let mut any = false;
        for (state, heading) in [
            ("not-read", "Not read this time"),
            ("uncertain", "Comparison unknown"),
            ("unmatched-old", "Unmatched in the old scan"),
            ("unmatched-new", "Unmatched in the new scan"),
            ("new", "New finding"),
            ("new-place", "New place of a known finding"),
            ("gone", "Gone"),
            ("stayed", "Stayed"),
            ("name-match", "Matched by name only"),
        ] {
            let rows = self
                .changes
                .iter()
                .filter(|change| change["state"] == state);
            if rows.clone().next().is_none() {
                continue;
            }
            any = true;
            if markdown {
                let _ = writeln!(out, "### {heading}\n");
            } else {
                let _ = writeln!(out, "{heading}");
            }
            for change in rows {
                let algorithm = label(change["algorithm"].as_str().unwrap_or_default());
                let marker = if markdown { "- " } else { "  " };
                let _ = write!(out, "{marker}{algorithm}");
                if let Some(path) = change["location"].as_str() {
                    let _ = write!(out, " in {}", label(path));
                    if let Some(line) = change["line"].as_u64() {
                        let _ = write!(out, ":{line}");
                    }
                }
                if let Some(symbol) = change["symbol"]
                    .as_str()
                    .filter(|symbol| !symbol.is_empty())
                {
                    let _ = write!(out, " via {}", label(symbol));
                }
                if let Some(caller) = change["caller"]
                    .as_str()
                    .filter(|caller| !caller.is_empty())
                {
                    let _ = write!(out, " from {}", label(caller));
                }
                if let Some(reason) = change["reason"].as_str() {
                    let _ = write!(out, " ({})", label(reason));
                }
                out.push('\n');
            }
            if markdown {
                out.push('\n');
            }
        }
        if !any {
            out.push_str("No findings to compare.\n");
        }
        out
    }

    fn place(&mut self, group: &Group<'_>, place: &Place<'_>, state: &'static str, current: bool) {
        self.changes.push(
            json!({"state":state, "algorithm":group.algorithm, "kind":group.kind,
            "artifact":group.artifact, "source":group.source, "caller":group.caller,
            "symbol":group.symbol, "location":place.raw, "line":place.line}),
        );
        if let Some(reference) = place.reference.filter(|_| current) {
            self.current.insert(reference.to_owned(), state);
        }
    }
}

pub fn compare(old: &Value, new: &Value) -> Result<Report, String> {
    let (mut old, mut new) = (Scan::of(old)?, Scan::of(new)?);
    let mut report = Report {
        warnings: Vec::new(),
        changes: Vec::new(),
        current: BTreeMap::new(),
    };
    if !old.native || !new.native {
        report.warnings.push(
            "A scan has no oyzu-cbom coverage or call identity. Only asset names can be compared."
                .to_owned(),
        );
        report.warnings.extend(
            old.notes
                .iter()
                .chain(&new.notes)
                .copied()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .map(str::to_owned),
        );
        for (key, name) in &new.names {
            let state = if old.names.contains_key(key) {
                "name-match"
            } else {
                "unmatched-new"
            };
            report
                .changes
                .push(json!({"algorithm":name, "kind":key.0, "state":state}));
        }
        for (key, name) in &old.names {
            if !new.names.contains_key(key) {
                report
                    .changes
                    .push(json!({"algorithm":name, "kind":key.0, "state":"unmatched-old"}));
            }
        }
        return Ok(report);
    }
    let versions_match = old.version.is_some() && old.version == new.version;
    let readers_match = old
        .reader
        .zip(new.reader)
        .is_none_or(|(old, new)| old == new);
    if !versions_match || !readers_match {
        let before = old.version.unwrap_or("unknown");
        let after = new.version.unwrap_or("unknown");
        let detail = if versions_match {
            " (reader builds differ)"
        } else {
            ""
        };
        report.warnings.push(format!("Scans have different tool versions or a version is missing ({before} / {after}){detail}."));
    }
    if !old.truncated.is_empty() || !new.truncated.is_empty() {
        report
            .warnings
            .push("Some findings list only a sample of their places.".to_owned());
    }
    let old_groups = std::mem::take(&mut old.groups);
    let mut new_groups = std::mem::take(&mut new.groups);
    let old_roots = old.unique_roots();
    let new_roots = new.unique_roots();
    for (key, before) in &old_roots {
        let after = new_roots.get(key);
        if after.is_none_or(|after| {
            before.covered && !after.covered
                || after.limited
                || before
                    .paths
                    .iter()
                    .any(|(path, unique)| *unique && !after.read(path))
        }) {
            report.warnings.push(format!(
                "Not read this time: some or all of {}.",
                before.raw
            ));
        }
    }
    if old
        .counts
        .values()
        .chain(new.counts.values())
        .any(|count| *count > 1)
    {
        report.warnings.push(
            "More than one artifact has the same name after removing build versions.".to_owned(),
        );
    }
    for (notes, unmatched, state) in [
        (&old.notes, &old.unmatched, "unmatched-old"),
        (&new.notes, &new.unmatched, "unmatched-new"),
    ] {
        report.warnings.extend(
            notes
                .iter()
                .copied()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .map(str::to_owned),
        );
        if !unmatched.is_empty() {
            report.warnings.push(format!(
                "{} occurrences or assets could not be matched ({state}).",
                unmatched.len()
            ));
            for one in unmatched {
                let mut one = one.clone();
                one["state"] = json!(state);
                report.changes.push(one);
            }
        }
    }
    let compatible = versions_match && readers_match;
    for (group, before) in old_groups {
        let after = new_groups.remove(&group).unwrap_or_default();
        let incomplete = new.truncated.contains(&(group.kind, group.algorithm));
        let old_incomplete = old.truncated.contains(&(group.kind, group.algorithm));
        let mut by_path = BTreeMap::<&str, Vec<&Place<'_>>>::new();
        for place in after.iter().rev() {
            by_path.entry(&place.path).or_default().push(place);
        }
        for place in before {
            let before = &old.roots[&place.root];
            if let Some(matched) = by_path.get_mut(place.path.as_str()).and_then(Vec::pop) {
                if old_roots.contains_key(&before.key)
                    && new_roots.contains_key(&new.roots[&matched.root].key)
                    && before.key == new.roots[&matched.root].key
                    && !before.ambiguous(&place.path)
                    && !new.roots[&matched.root].ambiguous(&matched.path)
                {
                    report.place(&group, matched, "stayed", true);
                    continue;
                }
                report.place(&group, matched, "uncertain", true);
            }
            let after = new_roots.get(&before.key);
            let state = if !after.is_some_and(|root| root.read(&place.path)) {
                "not-read"
            } else if !compatible
                || incomplete
                || !old_roots.contains_key(&before.key)
                || before.ambiguous(&place.path)
            {
                "uncertain"
            } else {
                "gone"
            };
            report.place(&group, &place, state, false);
        }
        for place in by_path.into_values().flatten() {
            let root = &new.roots[&place.root];
            let before = old_roots.get(&root.key);
            let state = if compatible
                && !old_incomplete
                && new_roots.contains_key(&root.key)
                && !root.ambiguous(&place.path)
                && before.is_some_and(|before| {
                    !before.ambiguous(&place.path) && (before.covered || before.read(&place.path))
                }) {
                "new-place"
            } else {
                "uncertain"
            };
            report.place(&group, place, state, true);
        }
    }
    for (group, places) in new_groups {
        for place in places {
            let root = &new.roots[&place.root];
            let before = old_roots.get(&root.key);
            let known = before.map_or(!old.counts.contains_key(&root.key), |before| {
                !before.ambiguous(&place.path) && (before.covered || before.read(&place.path))
            });
            let state = if compatible
                && known
                && new_roots.contains_key(&root.key)
                && !root.ambiguous(&place.path)
                && !old.truncated.contains(&(group.kind, group.algorithm))
            {
                "new"
            } else {
                "uncertain"
            };
            report.place(&group, &place, state, true);
        }
    }
    if report
        .changes
        .iter()
        .any(|change| change["state"] == "not-read")
        && !report
            .warnings
            .iter()
            .any(|warning| warning.starts_with("Not read this time"))
    {
        report.warnings.push(
            "Not read this time: at least one previous location has no current read record."
                .to_owned(),
        );
    }
    if report.warnings.is_empty()
        && report
            .changes
            .iter()
            .any(|change| change["state"] == "uncertain")
    {
        report
            .warnings
            .push("Some places have no comparable baseline coverage.".to_owned());
    }
    Ok(report)
}
