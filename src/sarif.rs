//! Answers as SARIF 2.1.0, for tools that show findings by their place in
//! files. Each algorithm is a rule and each place a result that informs. What
//! couldn't be read is a notification of the run, where SARIF has a tool say
//! what it didn't do.

use crate::{
    cyclonedx::{findings, record, Artifact},
    TOOL,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub fn log(artifacts: &[Artifact]) -> Value {
    let mut rules: BTreeMap<String, Value> = BTreeMap::new();
    let (mut results, mut notifications) = (Vec::new(), Vec::new());
    for artifact in artifacts {
        for finding in findings(artifact.answer) {
            let name = finding["name"].as_str().unwrap_or("?");
            let kind = finding["kind"].as_str().unwrap_or("algorithm");
            let id = format!("{kind}/{name}");
            for place in finding["occurrences"].as_array().into_iter().flatten() {
                let symbol = place["symbol"].as_str().unwrap_or_default();
                let evidence = place["evidence"].as_str().unwrap_or_default();
                let by = match place["caller"].as_str() {
                    Some(caller) => format!(", from {caller}"),
                    None => String::new(),
                };
                results.push(
                    json!({"ruleId": id, "kind": "informational", "level": "none",
                    "message": {"text": format!("{name}: {symbol} ({evidence}{by})")},
                    "locations": [location(place["location"].as_str().unwrap_or_default())],
                    "properties": {"evidence": evidence}}),
                );
            }
            rules.entry(id.clone()).or_insert_with(|| {
                json!({"id": id, "name": name,
                    "shortDescription": {"text": format!("{name} ({kind})")},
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
    json!({"level": level, "message": {"text": text}, "locations": [location(artifact)]})
}

fn location(path: &str) -> Value {
    json!({"physicalLocation": {"artifactLocation": {"uri": uri(path)}}})
}

/// A path as a reference: everything but the plainest characters is escaped.
fn uri(path: &str) -> String {
    path.bytes().fold(String::new(), |mut out, byte| {
        if byte.is_ascii_alphanumeric() || b"-._~/!$@+".contains(&byte) {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
        out
    })
}
