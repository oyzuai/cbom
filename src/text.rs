//! A short answer for a person, from the same findings as the documents.

use crate::{
    cyclonedx::{findings, record, Artifact},
    terminal_name,
};
use serde_json::{json, Value};
use std::{borrow::Cow, collections::BTreeMap};

const COLUMNS: usize = 80;
const MAX_ROWS: usize = 5;
const MAX_MORE_NAMES: usize = 100;
const MAX_REASON_WIDTH: usize = 600;
const OMISSION: &str = "... ( chars omitted) ...";
const UNREAD_PREFIX: &str = "  Not read: ";

const ALGORITHMS: &[(&str, &[&str])] = &[
    ("Hashes", &["hash", "xof"]),
    ("Ciphers", &["ae", "block-cipher", "stream-cipher", "pke"]),
    ("Signatures", &["signature"]),
    ("Key exchange", &["key-agree", "kem"]),
    ("Passwords and key derivation", &["kdf"]),
    ("Random numbers", &["drbg"]),
    ("Message authentication", &["mac"]),
];

pub fn report(artifacts: &[Artifact<'_>], colour: bool) -> String {
    let mut report = Report {
        out: String::new(),
        colour,
    };
    for artifact in artifacts {
        if !report.out.is_empty() {
            report.out.push('\n');
        }
        report.artifact(artifact);
    }
    report
        .out
        .push_str("\nFor the full CycloneDX document, run the scan with --format cyclonedx.\n");
    report.out
}

struct Report {
    out: String,
    colour: bool,
}

impl Report {
    fn artifact(&mut self, artifact: &Artifact<'_>) {
        let answer = artifact.answer;
        let record = record(answer);
        let parts = record["parts"].as_array().map_or(&[][..], Vec::as_slice);
        let state = match record["state"].as_str() {
            Some("covered") if parts.is_empty() => "read completely",
            Some("covered" | "partial") => "not read completely",
            _ => "not read",
        };
        self.line(&format!("{}: {state}", artifact.name), true);
        for part in parts.iter().filter_map(Value::as_str) {
            self.coverage(UNREAD_PREFIX, part);
        }
        if let Some(reason) = record["reason"]
            .as_str()
            .filter(|reason| !reason.is_empty())
        {
            self.coverage("  Note: ", reason);
        }
        for note in record["notes"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            self.coverage("  Note: ", note);
        }

        for library in record["details"]["libraries"]
            .as_array()
            .into_iter()
            .flatten()
        {
            let component = &library["component"];
            for item in component["properties"].as_array().into_iter().flatten() {
                if item["name"] != "oyzu-cbom:upstream-pq" {
                    continue;
                }
                let Some(detail) = item["value"]
                    .as_str()
                    .and_then(|s| serde_json::from_str::<Value>(s).ok())
                else {
                    continue;
                };
                self.line(
                    &format!(
                        "  Upstream {} {}",
                        detail["project"].as_str().unwrap_or_default(),
                        component["version"].as_str().unwrap_or_default()
                    ),
                    false,
                );
                for (key, label) in [("first", "Available"), ("defaults", "Enabled by default")] {
                    if let Some(facts) = detail[key].as_object() {
                        for (feature, since) in facts {
                            if let Some(since) = since.as_str() {
                                self.line(&format!("    {label} since {since}: {feature}"), false);
                            }
                        }
                    }
                }
                if let Some(scope) = detail["scope"].as_str() {
                    self.line(&format!("    {scope}"), false);
                }
                self.line(
                    "    Build options and distribution backports can change availability.",
                    false,
                );
            }
        }

        let tls = findings(answer).find(|finding| finding["name"] == "TLS");
        if let Some(tls) = tls {
            let check = tls["certificate_check"].as_str();
            let alert = match check {
                Some("off") => Some("TLS certificate check is off"),
                Some("hostname-off") => Some("TLS host name check is off"),
                _ => None,
            };
            if let Some(alert) = alert {
                self.line(alert, true);
                let mut places = tls["occurrences"].as_array().into_iter().flatten();
                if let Some(place) =
                    places.find(|place| place["certificate_check"].as_str() == check)
                {
                    self.place(place);
                }
            }
        }

        let algorithms = || findings(answer).filter(|finding| finding["kind"] == "algorithm");
        for (title, primitives) in ALGORITHMS {
            let rows = algorithms().filter(|finding| {
                primitives.contains(&finding["primitive"].as_str().unwrap_or_default())
            });
            self.section(title, rows, Self::finding, true);
        }
        self.section(
            "Other algorithms",
            algorithms().filter(|finding| {
                let primitive = finding["primitive"].as_str().unwrap_or_default();
                !ALGORITHMS
                    .iter()
                    .any(|(_, known)| known.contains(&primitive))
            }),
            Self::finding,
            true,
        );
        for (kind, title) in [("protocol", "Protocols"), ("certificate", "Certificates")] {
            self.section(
                title,
                findings(answer).filter(|finding| finding["kind"] == kind),
                Self::finding,
                kind != "certificate",
            );
        }
        let keys = keys_by_name(answer);
        self.section("Keys", keys.iter(), Self::finding, true);
        if artifact.is_source {
            self.section(
                "Not found in what ships",
                findings(answer).filter(|finding| missing_places(finding) > 0),
                Self::not_shipped,
                true,
            );
        }
        if state == "read completely" && findings(answer).next().is_none() {
            self.line("  No cryptography found.", false);
        }
    }

    fn section<'a>(
        &mut self,
        title: &str,
        rows: impl Iterator<Item = &'a Value>,
        detail: fn(&mut Self, &Value),
        show_more_names: bool,
    ) {
        let mut rows: Vec<_> = rows.collect();
        if rows.is_empty() {
            return;
        }
        rows.sort_by_cached_key(|&finding| order(finding));
        self.line(title, true);
        let (detailed, more) = rows.split_at(rows.len().min(MAX_ROWS));
        for finding in detailed {
            detail(self, finding);
        }
        if more.is_empty() {
            return;
        }
        if show_more_names {
            let names: Vec<_> = more
                .iter()
                .take(MAX_MORE_NAMES)
                .map(|finding| middle(&ascii(&label(finding)), COLUMNS).into_owned())
                .collect();
            self.wrap("  Also there: ", &names.join(", "));
            let left = more.len() - names.len();
            if left > 0 {
                self.line(
                    &format!("  {left} more {}", plural(left as u64, "name", "names")),
                    false,
                );
            }
        } else {
            self.line(
                &format!(
                    "  {} more {}",
                    more.len(),
                    plural(more.len() as u64, "finding", "findings")
                ),
                false,
            );
        }
    }

    fn finding(&mut self, finding: &Value) {
        let name = label(finding);
        match finding["kind"].as_str() {
            Some("key") => match finding["keys"].as_str() {
                Some(count) => self.line(&format!("  {name} | {count}"), false),
                _ => self.line(&format!("  {name}"), false),
            },
            Some("certificate") => {
                let end = finding["not_after"]
                    .as_str()
                    .and_then(|date| date.split_once('T'));
                match end {
                    Some((day, _)) => self.line(&format!("  {name} | ends {day}"), false),
                    None => self.line(&format!("  {name} | end date unknown"), false),
                }
            }
            _ => return self.uses(finding, &name),
        }
        self.place(&finding["occurrences"][0]);
    }

    fn uses(&mut self, finding: &Value, name: &str) {
        let first = &finding["occurrences"][0];
        let evidence = evidence(first);
        let count = finding["seen"].as_u64().unwrap_or_default();
        let word = plural(count, "place", "places");
        self.line(&format!("  {name} | {evidence} | {count} {word}"), false);
        self.place(first);
        let declared = places(finding)
            .filter(|p| p["usedforsecurity"] == false)
            .count();
        if declared > 0 {
            self.line(
                &format!(
                    "    Author declares usedforsecurity=False at {declared} listed {}",
                    plural(declared as u64, "place", "places")
                ),
                false,
            );
        }
    }

    fn not_shipped(&mut self, finding: &Value) {
        let count = missing_places(finding);
        let word = plural(count, "place", "places");
        self.line(&format!("  {} | {count} {word}", label(finding)), false);
        if let Some(place) = places(finding).find(|place| place["ships"] == "not-found") {
            self.place(place);
        }
    }

    fn place(&mut self, place: &Value) {
        if let Some(location) = place["location"].as_str() {
            let where_ = match place["line"].as_u64().filter(|line| *line > 0) {
                Some(line) => format!("{location}:{line}"),
                None => match place["source"].as_str().or(place["caller"].as_str()) {
                    Some(detail) => format!("{location} ({detail})"),
                    None => location.to_owned(),
                },
            };
            self.line(&format!("    First: {where_}"), false);
        }
    }

    fn line(&mut self, text: &str, heading: bool) {
        let line = ascii(text);
        if heading && self.colour {
            self.out.push_str("\x1b[1;36m");
        }
        self.out.push_str(&middle(&line, COLUMNS));
        if heading && self.colour {
            self.out.push_str("\x1b[0m");
        }
        self.out.push('\n');
    }

    fn coverage(&mut self, prefix: &str, reason: &str) {
        let reason = ascii(reason);
        if reason.len() <= MAX_REASON_WIDTH {
            self.wrap(prefix, &reason);
        } else {
            let kept = MAX_REASON_WIDTH - omission_width(reason.len());
            self.wrap(
                prefix,
                &format!(
                    "{} ... ({} chars omitted)",
                    &reason[..kept],
                    reason.len() - kept
                ),
            );
        }
    }

    fn wrap(&mut self, prefix: &str, mut rest: &str) {
        let width = COLUMNS - prefix.len();
        self.out.push_str(prefix);
        while rest.len() > width {
            let end = rest[..=width]
                .rfind(' ')
                .filter(|end| *end > 0)
                .unwrap_or(width);
            self.out.push_str(rest[..end].trim_end());
            self.out.push('\n');
            self.out.extend(std::iter::repeat_n(' ', prefix.len()));
            rest = rest[end..].trim_start_matches(' ');
        }
        self.out.push_str(rest);
        self.out.push('\n');
    }
}

fn plural(count: u64, one: &'static str, many: &'static str) -> &'static str {
    if count == 1 {
        one
    } else {
        many
    }
}

fn places(finding: &Value) -> impl Iterator<Item = &Value> {
    finding["occurrences"].as_array().into_iter().flatten()
}

fn missing_places(finding: &Value) -> u64 {
    finding["ships"]["not-found"].as_u64().unwrap_or_default()
}

/// How many different keys there are of each name. One that is only known as the
/// other half of a key or certificate is told with that.
fn keys_by_name(answer: &Value) -> Vec<Value> {
    let mut rows: BTreeMap<&str, (&Value, u64, bool)> = BTreeMap::new();
    for key in findings(answer).filter(|finding| finding["kind"] == "key" && finding["seen"] != 0) {
        let (_, count, is_certain) = rows.entry(name(key)).or_insert((key, 0, true));
        *count += 1;
        // One that doesn't say which key it is can be a copy of another.
        *is_certain &= key["public_fingerprint"].is_string();
    }
    rows.into_values()
        .map(|(first, count, is_certain)| {
            let mut row = first.clone();
            row["keys"] = match (count, is_certain) {
                (1, _) => Value::Null,
                (_, true) => json!(format!("{count} keys")),
                (_, false) => json!(format!("up to {count} keys")),
            };
            row
        })
        .collect()
}

fn name(finding: &Value) -> &str {
    finding["name"].as_str().unwrap_or("unknown")
}

pub(crate) fn label(finding: &Value) -> Cow<'_, str> {
    let name = name(finding);
    if finding["kind"] == "protocol" {
        let versions: Vec<_> = finding["versions"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        if !versions.is_empty() {
            return format!("{name} ({})", versions.join(", ")).into();
        }
    }
    name.into()
}

fn order(finding: &Value) -> (bool, bool, &str) {
    let direct = places(finding).any(|place| {
        matches!(
            place["evidence"].as_str(),
            Some("own-call" | "dependency-call" | "config")
        )
    });
    let name = name(finding);
    let mut words = name.split('-');
    let algorithm = words.next().unwrap_or_default();
    let bits = finding["parameter"]
        .as_str()
        .or_else(|| name.rsplit_once('-').map(|(_, last)| last));
    let small_key = matches!(algorithm, "RSA" | "DSA" | "RSAES" | "RSASSA")
        && bits
            .and_then(|bits| bits.parse::<u32>().ok())
            .is_some_and(|bits| bits < 2048);
    let focus = matches!(name, "MD2" | "MD4" | "MD5" | "SHA-1")
        || matches!(algorithm, "DES" | "3DES" | "RC2" | "RC4")
        || finding["mode"]
            .as_str()
            .is_some_and(|mode| mode.eq_ignore_ascii_case("ecb"))
        || words.any(|word| word == "ECB")
        || finding["type"] == "private-key"
        || small_key;
    (!direct, !focus, name)
}

/// ASCII escapes give each visible column the same width on any terminal.
fn ascii(text: &str) -> String {
    let mut out = String::new();
    for letter in terminal_name(text).chars() {
        if letter.is_ascii() {
            out.push(letter);
        } else {
            out.extend(letter.escape_unicode());
        }
    }
    out
}

fn omission_width(width: usize) -> usize {
    OMISSION.len() + width.ilog10() as usize + 1
}

fn middle(line: &str, width: usize) -> Cow<'_, str> {
    if line.len() <= width {
        return line.into();
    }
    let kept = width - omission_width(line.len());
    let head = kept.div_ceil(2);
    let tail = line.len() - (kept - head);
    format!(
        "{}... ({} chars omitted) ...{}",
        &line[..head],
        line.len() - kept,
        &line[tail..]
    )
    .into()
}

/// The detector still has the path and reason separately at this point.
pub(crate) fn coverage_path<'a>(path: &'a str, prefix: &str, reason: &str) -> Cow<'a, str> {
    let before_path = prefix.len() + 2;
    let one_line = COLUMNS.saturating_sub(UNREAD_PREFIX.len() + before_path);
    let room = MAX_REASON_WIDTH
        .saturating_sub(before_path + reason.chars().map(columns).sum::<usize>())
        .min(one_line);
    let width = path.chars().map(columns).sum::<usize>();
    if width <= room {
        return path.into();
    }
    let Some(kept) = room.checked_sub(omission_width(width)) else {
        return "".into();
    };
    let head_room = kept.div_ceil(2);
    let (head, front) = edge(path.chars(), head_room);
    let (tail, back) = edge(path.chars().rev(), kept - head_room);
    format!(
        "{}... ({} chars omitted) ...{}",
        &path[..head],
        width - front - back,
        &path[path.len() - tail..]
    )
    .into()
}

fn columns(letter: char) -> usize {
    match letter {
        '\\' => 2,
        ' '..='~' => 1,
        _ => letter.escape_unicode().count(),
    }
}

fn edge(letters: impl Iterator<Item = char>, room: usize) -> (usize, usize) {
    let (mut bytes, mut width) = (0, 0);
    for letter in letters {
        let columns = columns(letter);
        if width + columns > room {
            break;
        }
        bytes += letter.len_utf8();
        width += columns;
    }
    (bytes, width)
}

pub(crate) fn evidence(first: &Value) -> &'static str {
    match first["evidence"].as_str() {
        Some("own-call") => "used by its own code",
        Some("dependency-call") => "used by a dependency",
        Some("source") => "used in the source",
        Some("config") => "chosen in settings",
        Some("linked") => "kept by the linker",
        Some("certificate") => "used by a certificate or key",
        Some("library-name") => "only there",
        _ => "evidence unknown",
    }
}
