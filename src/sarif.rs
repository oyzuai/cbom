//! Answers as SARIF 2.1.0, for tools that show findings by their place in
//! files. Each algorithm is a rule and each place a result that informs. What
//! couldn't be read is a notification of the run, where SARIF has a tool say
//! what it didn't do.

use crate::{
    cyclonedx::{checking, findings, record, shipping, shown, Artifact},
    image::Layers,
    TOOL,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub fn log(artifacts: &[Artifact]) -> Value {
    let mut rules: BTreeMap<String, Value> = BTreeMap::new();
    let (mut results, mut notifications) = (Vec::new(), Vec::new());
    for artifact in artifacts {
        let layers = Layers::of(artifact.answer);
        for finding in findings(artifact.answer) {
            let name = finding["name"].as_str().unwrap_or("?");
            let kind = finding["kind"].as_str().unwrap_or("algorithm");
            let id = format!("{kind}/{name}");
            for place in shown(finding["occurrences"].as_array().into_iter().flatten()) {
                let symbol = place["symbol"].as_str().unwrap_or_default();
                let evidence = place["evidence"].as_str().unwrap_or_default();
                let mut by = match place["caller"].as_str() {
                    Some(caller) => format!(", from {caller}"),
                    None => String::new(),
                };
                if let Some(source) = place["source"].as_str() {
                    by = format!("{by} at {source}");
                }
                let layer = layers.place(place["location"].as_str().unwrap_or_default());
                if let Some(layer) = layer {
                    by = format!("{by}, {layer}");
                }
                if let Some(checks) = checking(place) {
                    by = format!("{by}; {checks}");
                }
                if let Some(answer) = shipping(place) {
                    by = format!("{by}; {answer}");
                }
                let mut at = location(place["location"].as_str().unwrap_or_default());
                // SARIF counts lines from one, and compilers write zero for none.
                if let Some(line) = place["line"].as_u64().filter(|line| *line > 0) {
                    at["physicalLocation"]["region"] = json!({"startLine": line});
                }
                let mut properties = json!({"evidence": evidence});
                for key in ["certificate_check", "ships", "matched_by", "counterpart"] {
                    if let Some(value) = place[key].as_str() {
                        properties[key] = json!(value);
                    }
                }
                results.push(
                    json!({"ruleId": id, "kind": "informational", "level": "none",
                    "message": {"text": plain(&format!("{name}: {symbol} ({evidence}{by})"))},
                    "locations": [at],
                    "properties": properties}),
                );
            }
            rules.entry(id.clone()).or_insert_with(|| {
                json!({"id": id, "name": name,
                    "shortDescription": {"text": plain(&format!("{name} ({kind})"))},
                    "defaultConfiguration": {"level": "none"}})
            });
        }
        let record = record(artifact.answer);
        let state = record["state"].as_str().unwrap_or("not-covered");
        let reason = record["reason"].as_str().map(|why| format!(" {why}"));
        let text = format!("{}: {state}.{}", artifact.name, reason.unwrap_or_default());
        notifications.push(notification("note", &text, artifact.name));
        for part in record["parts"].as_array().into_iter().flatten() {
            let part = part.as_str().unwrap_or_default();
            notifications.push(notification(
                "warning",
                &format!("Not read: {part}"),
                artifact.name,
            ));
        }
    }
    json!({"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": TOOL, "version": env!("CARGO_PKG_VERSION"),
                "rules": rules.into_values().collect::<Vec<_>>()}},
            "invocations": [{"executionSuccessful": true,
                "toolExecutionNotifications": notifications}],
            "results": results}]})
}

fn notification(level: &str, text: &str, artifact: &str) -> Value {
    json!({"level": level, "message": {"text": plain(text)}, "locations": [location(artifact)]})
}

fn location(path: &str) -> Value {
    json!({"physicalLocation": {"artifactLocation": {"uri": uri(path)}}})
}

/// A text that shows as it is: brackets would make a link of it (SARIF 3.11.6)
/// and braces a gap to fill in (3.11.5), and names in it come from the artifact.
fn plain(text: &str) -> String {
    crate::printable(text)
        .chars()
        .fold(String::new(), |mut out, letter| {
            match letter {
                '{' | '}' => out.push(letter),
                '\\' | '[' | ']' => out.push('\\'),
                _ => {}
            }
            out.push(letter);
            out
        })
}

/// A path as a reference: everything but the plainest characters is escaped, and
/// no part of it leads anywhere else.
fn uri(path: &str) -> String {
    let parts = path.split('/').map(|part| match part {
        "." => "(dot)",
        ".." => "(up)",
        part => part,
    });
    let path = parts.collect::<Vec<_>>().join("/");
    path.bytes().fold(String::new(), |mut out, byte| {
        if byte.is_ascii_alphanumeric() || b"-._~/!$@+()".contains(&byte) {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
        out
    })
}
