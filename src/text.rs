//! A short answer for a person, from the same findings as the documents.

use crate::{
    cyclonedx::{findings, record, Artifact},
    printable,
};
use serde_json::Value;

const COLUMNS: usize = 80;
const MAX_ROWS: usize = 5;
const MAX_REASONS: usize = 8;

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
        for part in parts.iter().take(MAX_REASONS).filter_map(Value::as_str) {
            self.line(&format!("  Not read: {part}"), false);
        }
        if parts.len() > MAX_REASONS {
            self.line(
                &format!("  {} more reasons", parts.len() - MAX_REASONS),
                false,
            );
        }
        if let Some(reason) = record["reason"].as_str() {
            self.line(&format!("  Note: {reason}"), false);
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
            self.section(title, rows);
        }
        self.section(
            "Other algorithms",
            algorithms().filter(|finding| {
                let primitive = finding["primitive"].as_str().unwrap_or_default();
                !ALGORITHMS
                    .iter()
                    .any(|(_, known)| known.contains(&primitive))
            }),
        );
        for (kind, title) in [
            ("protocol", "Protocols"),
            ("certificate", "Certificates"),
            ("key", "Keys"),
        ] {
            self.section(
                title,
                findings(answer).filter(|finding| finding["kind"] == kind),
            );
        }
        if state == "read completely" && findings(answer).next().is_none() {
            self.line("  No cryptography found.", false);
        }
    }

    fn section<'a>(&mut self, title: &str, rows: impl Iterator<Item = &'a Value>) {
        let mut rows = rows.peekable();
        if rows.peek().is_none() {
            return;
        }
        self.line(title, true);
        for finding in rows.by_ref().take(MAX_ROWS) {
            let name = finding["name"].as_str().unwrap_or("unknown");
            match finding["kind"].as_str() {
                // The detector's key name tells its kind.
                Some("key") => self.line(&format!("  {name}"), false),
                Some("certificate") => {
                    let end = finding["not_after"]
                        .as_str()
                        .and_then(|date| date.split_once('T'));
                    match end {
                        Some((day, _)) => self.line(&format!("  {name} | ends {day}"), false),
                        None => self.line(&format!("  {name} | end date unknown"), false),
                    }
                }
                _ => self.uses(finding, name),
            }
        }
        let more = rows.count();
        if more > 0 {
            let word = if more == 1 { "finding" } else { "findings" };
            self.line(&format!("  {more} more {word}"), false);
        }
    }

    fn uses(&mut self, finding: &Value, name: &str) {
        let first = &finding["occurrences"][0];
        let evidence = match first["evidence"].as_str() {
            Some("own-call") => "used by its own code",
            Some("dependency-call") => "used by a dependency",
            Some("source") => "used in the source",
            Some("config") => "chosen in settings",
            Some("linked") => "kept by the linker",
            Some("certificate") => "used by a certificate or key",
            Some("library-name") => "only there",
            _ => "evidence unknown",
        };
        let count = finding["seen"].as_u64().unwrap_or_default();
        let word = if count == 1 { "place" } else { "places" };
        self.line(&format!("  {name} | {evidence} | {count} {word}"), false);
        self.place(first);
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
        let mut line = String::new();
        // ASCII escapes give each visible column the same width on any terminal.
        for letter in printable(&text.replace('\\', "\\\\")).chars() {
            if letter.is_ascii() {
                line.push(letter);
            } else {
                line.extend(letter.escape_unicode());
            }
        }
        if heading && self.colour {
            self.out.push_str("\x1b[1;36m");
        }
        if line.len() <= COLUMNS {
            self.out.push_str(&line);
        } else {
            // Keep the start and end, so a long path leaves room for the reason.
            let digits = line.len().ilog10() as usize + 1;
            let kept = COLUMNS - "... ( chars omitted) ...".len() - digits;
            let head = kept.div_ceil(2);
            let tail = line.len() - (kept - head);
            self.out.push_str(&format!(
                "{}... ({} chars omitted) ...{}",
                &line[..head],
                line.len() - kept,
                &line[tail..]
            ));
        }
        if heading && self.colour {
            self.out.push_str("\x1b[0m");
        }
        self.out.push('\n');
    }
}
