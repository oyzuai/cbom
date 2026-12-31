//! Compares the places listed in two CycloneDX scans. Coverage distinguishes
//! missing findings from gaps in reading.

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
    parse(&read_bytes(path)?)
}

pub(crate) fn read_bytes(path: &Path) -> Result<Vec<u8>, String> {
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
    Ok(bytes)
}

/// Also used by the fuzzer. serde_json enforces its nesting limit.
pub fn parse(bytes: &[u8]) -> Result<Value, String> {
    checked(parse_json(bytes)?)
}

pub(crate) fn parse_json<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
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
    serde_json::from_slice(bytes).map_err(|error| error.to_string())
}

fn checked(document: Value) -> Result<Value, String> {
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
    path.split("!/")
        .map(|part| {
            if image_layer(part) {
                return "(layer)".to_owned();
            }
            part.split(['/', '\\'])
                .map(build_name)
                .collect::<Vec<_>>()
                .join("/")
        })
        .collect::<Vec<_>>()
        .join("!/")
}

fn image_layer(part: &str) -> bool {
    let digest = part
        .strip_prefix("blobs/sha256/")
        .or_else(|| part.strip_suffix("/layer.tar"));
    digest.is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|byte| byte.is_ascii_hexdigit()))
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

#[derive(PartialEq, Eq)]
enum Coverage {
    Clear,
    Unread,
    Unknown,
}

struct Root<'a> {
    raw: &'a str,
    index: usize,
    key: RootKey,
    covered: bool,
    legacy: bool,
    is_file: bool,
    complete: bool,
    limited: bool,
    gaps: BTreeSet<String>,
    legacy_read: BTreeSet<String>,
    presence: BTreeMap<String, &'a str>,
    ambiguous: BTreeSet<String>,
}

impl Root<'_> {
    fn path(&self, raw: &str) -> String {
        let relative = raw
            .strip_prefix(self.raw)
            .expect("path belongs to the root");
        format!("{}{}", self.key.name, normalized(relative))
    }

    fn coverage(&self, path: &str) -> Coverage {
        let contains = |part: &str| self.gaps.contains(part);
        let within_gap = path.match_indices('/').any(|(at, _)| {
            let parent = &path[..at];
            contains(parent) || parent.strip_suffix('!').is_some_and(contains)
        });
        // `FILE (attribute NAME)` and `FOLDER/(attribute NAME)`. One without a name
        // stands for all of the same file or folder.
        let attribute_gap = path.match_indices("(attribute ").any(|(at, _)| {
            let owner = &path[..at];
            owner.strip_suffix(' ').is_some_and(contains)
                || ["(attribute )", "(attributes)"]
                    .iter()
                    .any(|all| contains(&format!("{owner}{all}")))
        });
        if within_gap || attribute_gap || contains(path) {
            Coverage::Unread
        } else if self.complete
            || self.legacy_read.contains(path)
            || self.legacy && self.covered && self.is_file && path == self.key.name
        {
            Coverage::Clear
        } else {
            Coverage::Unknown
        }
    }

    /// Whether an older list has more than one file by this name, of which only some may
    /// have been read. Files by one name in several layers of an image are no trouble: if
    /// one of them wasn't read, the name counts as unread.
    fn ambiguous(&self, path: &str) -> bool {
        self.ambiguous.contains(path)
    }

    fn present(&self, path: &str) -> bool {
        self.presence.contains_key(path)
            || self.legacy_read.contains(path)
            || self.is_file && path == self.key.name
    }
}

// A merged native file can be the primary component of the supplying SBOM.
// Ordinary SBOM metadata is not itself a scanned file.
fn files(bill: &Value) -> impl Iterator<Item = (&Value, bool)> {
    let primary = bill["metadata"].get("component").filter(|part| {
        part["bom-ref"]
            .as_str()
            .is_some_and(|id| id.starts_with("artifact:"))
    });
    parts(bill)
        .map(|part| (part, false))
        .chain(primary.map(|part| (part, true)))
        .filter(|(part, _)| part["type"] == "file")
}

fn roots(bill: &Value) -> impl Iterator<Item = (usize, &str, bool, &Value)> {
    files(bill).filter_map(|(part, primary)| {
        let (index, path) = part["bom-ref"]
            .as_str()?
            .strip_prefix("artifact:")?
            .split_once(':')?;
        // A primary component may have a release title instead of the original path.
        let name = short(if primary {
            path
        } else {
            part["name"].as_str()?
        })?;
        let source = properties(part, "is-source").any(|value| value == "true");
        Some((index.parse().ok()?, name, source, part))
    })
}

fn sole_root(bill: &Value) -> Option<(&str, bool)> {
    let mut roots = roots(bill);
    let (_, name, source, _) = roots.next()?;
    roots.next().is_none().then_some((name, source))
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Group<'a> {
    kind: &'a str,
    algorithm: &'a str,
    artifact: String,
    source: bool,
    caller: &'a str,
    symbol: &'a str,
    declared_non_security: bool,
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
    fn of(bill: &'a Value, paired_name: Option<&str>) -> Result<Self, String> {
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
            for (index, raw, source, component) in roots(bill) {
                let state = properties(component, "coverage").next();
                let status = properties(component, "unread-paths").next();
                let legacy_status = properties(component, "read-paths").next();
                let key = RootKey {
                    name: normalized(paired_name.unwrap_or(raw)),
                    source,
                };
                let mut root = Root {
                    raw,
                    index,
                    key: key.clone(),
                    covered: state == Some("covered")
                        && properties(component, "not-read").next().is_none(),
                    legacy: status.is_none() && legacy_status.is_none(),
                    is_file: component["hashes"].is_array(),
                    complete: status == Some("complete"),
                    limited: status.or(legacy_status) == Some("limited"),
                    gaps: BTreeSet::new(),
                    legacy_read: BTreeSet::new(),
                    presence: BTreeMap::new(),
                    ambiguous: BTreeSet::new(),
                };
                for path in properties(component, "unread-path") {
                    pay(&budget, path.len())?;
                    if let Some(path) = short(path).filter(|path| inside(path, raw)) {
                        root.gaps.insert(root.path(path));
                    } else {
                        root.complete = false;
                        root.limited = true;
                    }
                }
                for path in
                    properties(component, "read-path").filter(|_| legacy_status == Some("listed"))
                {
                    pay(&budget, path.len())?;
                    if let Some(path) = short(path).filter(|path| inside(path, raw)) {
                        let normalized = root.path(path);
                        if !root.legacy_read.insert(normalized.clone()) {
                            root.ambiguous.insert(normalized);
                        }
                    }
                }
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
        if scan.native && files(bill).count() != scan.roots.len() {
            scan.notes
                .push("An artifact has no usable name or reference.");
        }
        let mut stack: Vec<_> = parts(bill)
            .chain(bill["metadata"].get("component"))
            .collect();
        let mut references = BTreeSet::new();
        let paired_keys = paired_keys(bill);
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
            let occurrences = component["evidence"]["occurrences"]
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_default();
            let mut declared = BTreeSet::new();
            for property in properties(component, "occurrence-usedforsecurity") {
                #[derive(serde::Deserialize)]
                struct Declaration {
                    occurrence: usize,
                    value: bool,
                }
                pay(&budget, 512 + property.len())?;
                let fact: Declaration = serde_json::from_str(property)
                    .map_err(|_| "invalid usedforsecurity property")?;
                if fact.value
                    || fact.occurrence >= occurrences.len()
                    || !declared.insert(fact.occurrence)
                {
                    return Err("invalid usedforsecurity declaration".to_owned());
                }
            }
            for (index, occurrence) in occurrences.iter().enumerate() {
                any = true;
                let reference = occurrence["bom-ref"].as_str();
                let path = occurrence["location"].as_str().unwrap_or_default();
                let symbol = occurrence["symbol"].as_str().unwrap_or_default();
                let context = occurrence["additionalContext"].as_str().unwrap_or_default();
                pay(
                    &budget,
                    512 + algorithm.len()
                        + kind.len()
                        + path.len() * (3 + path.bytes().filter(|&byte| byte == b'/').count())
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
                    let first = path
                        .split("!/")
                        .next()
                        .unwrap_or_default()
                        .split('/')
                        .next()
                        .unwrap_or_default();
                    legacy
                        .get(first)
                        .copied()
                        .flatten()
                        .and_then(|root| legacy_caller(context).map(|caller| (root, caller)))
                };
                let matched = root.and_then(|(id, caller)| {
                    let root = scan.roots.get(&id)?;
                    let caller = short(caller)?;
                    let caller = if context.starts_with("config from column ") {
                        without_column(caller)
                    } else {
                        caller
                    };
                    let path = short(path).filter(|path| inside(path, root.raw))?;
                    let symbol = short(symbol)?;
                    let nested = path.rsplit_once("!/").map_or(root.raw, |(outer, _)| outer);
                    Some((id, path, caller, symbol, nested))
                });
                let Some((id, path, caller, symbol, nested)) = matched else {
                    scan.truncated.insert((kind, algorithm));
                    scan.unmatched.push(unmatched(
                        algorithm,
                        Some(path),
                        "occurrence has no certain artifact or caller",
                    ));
                    continue;
                };
                let root = scan.roots.get_mut(&id).expect("matched root");
                let normal = root.path(path);
                root.presence.insert(normal.clone(), path);
                let group = Group {
                    kind,
                    algorithm,
                    artifact: root.path(nested),
                    source: root.key.source,
                    caller,
                    symbol,
                    declared_non_security: declared.contains(&index),
                };
                scan.groups.entry(group).or_default().push(Place {
                    root: id,
                    raw: path,
                    path: normal,
                    line: occurrence["line"].as_u64(),
                    reference,
                });
            }
            // Such a key is compared with what has it.
            let is_paired = component["bom-ref"]
                .as_str()
                .is_some_and(|key| paired_keys.contains(key));
            if !any && !is_paired {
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

/// The public keys that are only there because a certificate or a private key has them.
fn paired_keys(bill: &Value) -> BTreeSet<&str> {
    let kinds = ["certificateProperties", "relatedCryptoMaterialProperties"];
    parts(bill)
        .flat_map(|part| kinds.map(|kind| &part["cryptoProperties"][kind]))
        .filter_map(|properties| properties["relatedCryptographicAssets"].as_array())
        .flatten()
        .filter(|asset| asset["type"] == "publicKey")
        .filter_map(|asset| asset["ref"].as_str())
        .collect()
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

fn without_column(caller: &str) -> &str {
    let Some(position) = caller.strip_prefix("column ") else {
        return caller;
    };
    let (column, outer) = position.split_once(" in ").unwrap_or((position, ""));
    if !column.is_empty() && column.bytes().all(|byte| byte.is_ascii_digit()) {
        outer
    } else {
        caller
    }
}

fn unmatched(algorithm: &str, location: Option<&str>, reason: &str) -> Value {
    json!({"algorithm":printable(algorithm), "reason":reason,
        "location":location.map(|path| printable(&name(path)))})
}

pub struct Report {
    pub warnings: Vec<String>,
    /// What was compared, if the names differ before the first number in them.
    names: Option<[String; 2]>,
    changes: Vec<Value>,
    current: BTreeMap<String, (&'static str, Option<&'static str>)>,
}

impl Report {
    pub fn json(&self) -> Value {
        let mut report = json!({"comparable": self.warnings.is_empty(),
            "warnings": self.warnings, "changes": self.changes});
        if let Some([old, new]) = &self.names {
            report["artifacts"] = json!({"old": old, "new": new});
        }
        report
    }

    pub(crate) fn changes(&self) -> &[Value] {
        &self.changes
    }

    pub(crate) fn state(&self, reference: &str) -> Option<&'static str> {
        self.current.get(reference).map(|(state, _)| *state)
    }

    pub(crate) fn reason(&self, reference: &str) -> Option<&'static str> {
        self.current.get(reference).and_then(|(_, reason)| *reason)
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
        let plain = |text: &str| {
            let text = printable(text);
            if !markdown {
                return text;
            }
            text.chars().fold(String::new(), |mut out, ch| {
                // Escaping punctuation prevents links and HTML.
                if ch.is_ascii_punctuation() {
                    let _ = write!(out, "&#{};", u32::from(ch));
                } else {
                    out.push(ch);
                }
                out
            })
        };
        // Names can be anyone's. Only within code is an `@` or `#` surely no mention.
        let label = |text: &str| match markdown {
            true => format!("<code>{}</code>", plain(text)),
            false => plain(text),
        };
        for warning in &self.warnings {
            let _ = writeln!(out, "Cannot fully compare: {}", label(warning));
            if markdown {
                out.push('\n');
            }
        }
        if let Some([old, new]) = &self.names {
            let _ = writeln!(
                out,
                "The names differ: {} is compared with {}.",
                label(old),
                label(new)
            );
            if markdown {
                out.push('\n');
            }
        }
        let headings = [
            ("new", "New finding"),
            ("new-place", "New place of a known finding"),
            ("library-version", "Library version changed"),
            ("gone", "Gone"),
            ("not-read", "Not read this time"),
            ("read-in-part", "Can't tell: read in part both times"),
            ("uncertain", "Comparison unknown"),
            ("unmatched-old", "Unmatched in the old scan"),
            ("unmatched-new", "Unmatched in the new scan"),
            ("name-match", "Matched by name only"),
            ("stayed", "Stayed"),
        ];
        let mut counts = BTreeMap::<&str, usize>::new();
        for change in &self.changes {
            *counts
                .entry(change["state"].as_str().unwrap_or_default())
                .or_default() += 1;
        }
        let summary: Vec<_> = headings
            .iter()
            .filter_map(|(state, heading)| Some(format!("{heading}: {}", counts.get(state)?)))
            .collect();
        if !summary.is_empty() {
            let _ = writeln!(out, "{}\n", summary.join(". "));
        }
        let mut any = counts.contains_key("stayed");
        // What stayed is only counted here. JSON has each place.
        for (state, heading) in headings.into_iter().filter(|(state, _)| *state != "stayed") {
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
                if change["usedforsecurity"] == false {
                    out.push_str(" (author declares usedforsecurity=False)");
                }
                if let Some(reason) = change["reason"].as_str() {
                    let _ = write!(out, " ({})", plain(reason));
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

    fn place(
        &mut self,
        group: &Group<'_>,
        place: &Place<'_>,
        state: &'static str,
        current: bool,
        reason: Option<&'static str>,
    ) {
        // A bill can be from anyone, so its names are shown as those of a scan are.
        let mut change = json!({"state":state, "algorithm":printable(group.algorithm),
            "kind":printable(group.kind), "artifact":printable(&group.artifact),
            "source":group.source, "caller":printable(group.caller),
            "symbol":printable(group.symbol), "location":printable(place.raw), "line":place.line});
        if group.declared_non_security {
            change["usedforsecurity"] = json!(false);
        }
        if let Some(reason) = reason {
            change["reason"] = json!(reason);
        }
        self.changes.push(change);
        if let Some(reference) = place.reference.filter(|_| current) {
            self.current.insert(reference.to_owned(), (state, reason));
        }
    }
}

/// Pair versions only for a unique registry package at the same project path.
/// Lockfile lines can move without changing which version is named.
fn locked_versions(
    old: &Value,
    new: &Value,
    paired_name: Option<&str>,
) -> Result<Vec<Value>, String> {
    if !is_native(old) || !is_native(new) {
        return Ok(Vec::new());
    }
    let budget = Budget::of(WORK);
    type Versions = BTreeMap<(String, String), BTreeSet<String>>;
    let collect = |bill: &Value| -> Result<Versions, String> {
        let pair = paired_name.zip(sole_root(bill).map(|(name, _)| name));
        let mut all = BTreeMap::new();
        for part in parts(bill).filter(|part| part["type"] == "library") {
            let Some(path) = properties(part, "version-from").next().and_then(short) else {
                continue;
            };
            if properties(part, "lock-status").next().is_none() {
                continue;
            }
            let Some((package, version)) = part["purl"]
                .as_str()
                .and_then(short)
                .and_then(|s| s.rsplit_once('@'))
            else {
                continue;
            };
            pay(&budget, path.len() + package.len() + version.len() + 64)?;
            let path = match pair {
                Some((name, root)) if inside(path, root) => {
                    pay(&budget, name.len())?;
                    format!("{}{}", name, &path[root.len()..])
                }
                _ => path.to_owned(),
            };
            all.entry((package.to_owned(), path))
                .or_insert_with(BTreeSet::new)
                .insert(version.to_owned());
        }
        Ok(all)
    };
    let mut changes = Vec::new();
    let after = collect(new)?;
    for ((package, path), old) in collect(old)? {
        let Some(new) = after.get(&(package.clone(), path.clone())) else {
            continue;
        };
        if old == *new || old.len() != 1 || new.len() != 1 {
            continue;
        }
        let before = printable(old.first().unwrap());
        let after = printable(new.first().unwrap());
        changes.push(json!({"kind":"library","state":"library-version","algorithm":printable(&package),
        "location":printable(&path),"before":before,"after":after,"symbol":format!("{before} -> {after}")}));
    }
    Ok(changes)
}

pub fn compare(old: &Value, new: &Value) -> Result<Report, String> {
    let pair = sole_root(old)
        .zip(sole_root(new))
        .filter(|((_, old_source), (_, new_source))| old_source == new_source)
        .map(|((old_name, _), (new_name, _))| (old_name, new_name));
    let names = pair
        .filter(|(old, new)| {
            let stem =
                |name| str::split_once(name, |c: char| c.is_ascii_digit()).map(|(stem, _)| stem);
            normalized(old) != normalized(new) && (stem(old).is_none() || stem(old) != stem(new))
        })
        .map(|(old, new)| [old, new].map(|one| printable(&name(one))));
    let pair = pair.map(|(old, _)| old);
    let library_changes = locked_versions(old, new, pair)?;
    let (mut old, mut new) = (Scan::of(old, pair)?, Scan::of(new, pair)?);
    let mut report = Report {
        warnings: Vec::new(),
        names,
        changes: library_changes,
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
            report.changes.push(
                json!({"algorithm":printable(name), "kind":printable(&key.0), "state":state}),
            );
        }
        for (key, name) in &old.names {
            if !new.names.contains_key(key) {
                report
                    .changes
                    .push(json!({"algorithm":printable(name), "kind":printable(&key.0), "state":"unmatched-old"}));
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
        let [before, after] = [&old, &new].map(|scan| printable(scan.version.unwrap_or("unknown")));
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
                || after
                    .gaps
                    .iter()
                    .any(|path| before.coverage(path) == Coverage::Clear)
        }) {
            report.warnings.push(format!(
                "Not read this time: some or all of {}.",
                printable(before.raw)
            ));
        }
    }
    if old
        .roots
        .values()
        .chain(new.roots.values())
        .any(|root| root.limited)
    {
        report
            .warnings
            .push("An unread-path list reached its limit.".to_owned());
    }
    if old
        .roots
        .values()
        .chain(new.roots.values())
        .any(|root| !root.complete && !root.limited && root.legacy_read.is_empty())
    {
        report
            .warnings
            .push("An older bill lacks a complete list of unread paths.".to_owned());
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
    let unpaired_kinds: BTreeSet<_> = old
        .roots
        .values()
        .filter(|old| !new_roots.contains_key(&old.key))
        .map(|old| old.key.source)
        .collect();
    let partial = "Can't tell: read in part both times";
    let ambiguous = "The same normalized location appears more than once.";
    let unmatched = "There is no uniquely matched artifact or coverage for this location.";
    let add = |report: &mut Report, group: &Group<'_>, place: &Place<'_>, known_group: bool| {
        let root = &new.roots[&place.root];
        let before = old_roots.get(&root.key);
        let (state, reason) = if !new_roots.contains_key(&root.key)
            || root.ambiguous(&place.path)
            || before.is_some_and(|old| old.ambiguous(&place.path))
        {
            ("uncertain", Some(ambiguous))
        } else if before.is_some_and(|old| old.coverage(&place.path) == Coverage::Unread)
            && root.coverage(&place.path) == Coverage::Unread
        {
            ("read-in-part", Some(partial))
        } else if !compatible || old.truncated.contains(&(group.kind, group.algorithm)) {
            (
                "uncertain",
                Some("The baseline version or occurrence list cannot prove this change."),
            )
        } else {
            let proved = before.map_or_else(
                || {
                    !old.counts.contains_key(&root.key)
                        && !unpaired_kinds.contains(&root.key.source)
                },
                |old| match old.coverage(&place.path) {
                    Coverage::Clear => true,
                    Coverage::Unread => false,
                    Coverage::Unknown => old.covered && !old.limited,
                },
            );
            match (proved, known_group) {
                (true, true) => ("new-place", None),
                (true, false) => ("new", None),
                (false, _) => (
                    "uncertain",
                    Some("The baseline did not establish coverage of this location."),
                ),
            }
        };
        report.place(group, place, state, true, reason);
    };
    for (group, before) in old_groups {
        let after = new_groups.remove(&group).unwrap_or_default();
        let incomplete = new.truncated.contains(&(group.kind, group.algorithm));
        let mut by_path = BTreeMap::<usize, BTreeMap<&str, Vec<&Place<'_>>>>::new();
        for place in after.iter().rev() {
            by_path
                .entry(place.root)
                .or_default()
                .entry(&place.path)
                .or_default()
                .push(place);
        }
        for place in before {
            let before = &old.roots[&place.root];
            let paired = new_roots.get(&before.key);
            let matched = paired.and_then(|root| {
                by_path
                    .get_mut(&root.index)?
                    .get_mut(place.path.as_str())?
                    .pop()
            });
            let collision = !old_roots.contains_key(&before.key)
                || before.ambiguous(&place.path)
                || paired.is_some_and(|after| after.ambiguous(&place.path));
            if let Some(matched) = matched {
                let (state, reason) = if collision {
                    ("uncertain", Some(ambiguous))
                } else {
                    ("stayed", None)
                };
                report.place(&group, matched, state, true, reason);
                continue;
            }
            let (state, reason) = match paired.map(|after| after.coverage(&place.path)) {
                _ if collision => ("uncertain", Some(ambiguous)),
                Some(Coverage::Unread) if before.coverage(&place.path) == Coverage::Unread => {
                    ("read-in-part", Some(partial))
                }
                Some(Coverage::Unread) => (
                    "not-read",
                    Some("The current scan lists this path or a parent as unread."),
                ),
                None => ("not-read", Some("The artifact has no paired current scan.")),
                Some(Coverage::Unknown) => ("uncertain", Some(unmatched)),
                Some(Coverage::Clear) if !compatible || incomplete => (
                    "uncertain",
                    Some("The current version or occurrence list cannot prove this change."),
                ),
                Some(Coverage::Clear) => {
                    let present = paired.is_some_and(|root| root.present(&place.path));
                    ("gone", (!present).then_some("Gone, or its file is."))
                }
            };
            report.place(&group, &place, state, false, reason);
        }
        for place in by_path
            .into_values()
            .flat_map(BTreeMap::into_values)
            .flatten()
        {
            add(&mut report, &group, place, true);
        }
    }
    for (group, places) in new_groups {
        for place in places {
            add(&mut report, &group, &place, false);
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
            .any(|change| matches!(change["state"].as_str(), Some("uncertain" | "read-in-part")))
    {
        report
            .warnings
            .push("Some places have no comparable baseline coverage.".to_owned());
    }
    Ok(report)
}
