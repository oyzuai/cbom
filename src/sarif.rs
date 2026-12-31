//! Answers as SARIF 2.1.0, for tools that show findings by their place in
//! files. Each algorithm is a rule. Each place is a note or a build-rule error.
//! (SARIF has a kind for what only informs, but then GitHub knows no level for it.) What
//! couldn't be read is a notification of the run, where SARIF has a tool say
//! what it didn't do.

use crate::{
    compare::Report,
    crypto::{chrome_p256 as chrome, security_levels},
    cyclonedx::{
        checking, findings, occurrence_ref, record, reference_of, shipping, shown, Artifact,
    },
    image::Layers,
    rules::{Report as RulesReport, Rules},
    TOOL,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// GitHub refuses a run that has more results.
const MAX_RESULTS: usize = 25_000;

/// The most letters that GitHub takes for what a rule says.
const MAX_TEXT: usize = 1_024;

pub fn log(artifacts: &[Artifact]) -> Value {
    let all: Vec<_> = artifacts.iter().map(|artifact| (artifact, None)).collect();
    log_from(&all)
}

/// The same with where each artifact is from the folder that the command is run in.
/// That is what a path means to whoever shows the results beside a checkout.
pub fn log_from(artifacts: &[(&Artifact, Option<&str>)]) -> Value {
    log_with_report(artifacts, None)
}

pub fn log_with_rules(
    artifacts: &[(&Artifact, Option<&str>)],
    checks: Option<&Rules>,
) -> Result<Value, String> {
    let mut report = checks
        .map(|checks| {
            let artifacts: Vec<_> = artifacts
                .iter()
                .map(|(artifact, _)| Artifact {
                    name: artifact.name,
                    sha256: artifact.sha256,
                    answer: artifact.answer,
                    is_source: artifact.is_source,
                })
                .collect();
            checks.scan_sarif(&artifacts, false)
        })
        .transpose()?;
    Ok(log_with_report(artifacts, report.as_mut()))
}

pub fn log_with_report(
    artifacts: &[(&Artifact, Option<&str>)],
    checks: Option<&mut RulesReport<'_>>,
) -> Value {
    log_with_reports(artifacts, None, checks, None)
}

pub fn log_with_baseline(
    artifacts: &[(&Artifact, Option<&str>)],
    baseline: Option<&Report>,
) -> Value {
    log_with_reports(artifacts, baseline, None, None)
}

pub fn log_with_gate_error(artifacts: &[(&Artifact, Option<&str>)], error: &str) -> Value {
    log_with_reports(artifacts, None, None, Some(error))
}

pub fn log_with_reports(
    artifacts: &[(&Artifact, Option<&str>)],
    baseline: Option<&Report>,
    mut checks: Option<&mut RulesReport<'_>>,
    gate_error: Option<&str>,
) -> Value {
    let mut rules: BTreeMap<String, Value> = BTreeMap::new();
    let (mut results, mut notifications) = (Vec::new(), Vec::new());
    let mut left_out = 0;
    let mut prints: BTreeMap<String, usize> = BTreeMap::new();
    if let Some(baseline) = baseline {
        notifications.extend(baseline.warnings.iter().map(|text| warning(text)));
    }
    let mut occurrences = BTreeMap::new();
    for (root, (artifact, path)) in artifacts.iter().enumerate() {
        let location = |place: &str| {
            let place = from_here(place, artifact.name, *path);
            location(&place, path.is_some_and(is_absolute))
        };
        let layers = Layers::of(artifact.answer);
        for finding in findings(artifact.answer) {
            let name = finding["name"].as_str().unwrap_or("?");
            let kind = finding["kind"].as_str().unwrap_or("algorithm");
            let description = finding["description"].as_str();
            let id = format!("{kind}/{name}");
            let reference = (baseline.is_some()
                || checks.is_some() && matches!(kind, "algorithm" | "protocol"))
            .then(|| reference_of(finding, root + 1));
            let mut rule_place = reference
                .as_ref()
                .filter(|_| checks.is_some() && matches!(kind, "algorithm" | "protocol"))
                .map(|reference| (reference, occurrences.entry(reference.clone()).or_insert(0)));
            for (index, place) in
                shown(finding["occurrences"].as_array().into_iter().flatten()).enumerate()
            {
                if results.len() == MAX_RESULTS {
                    left_out += 1;
                    continue;
                }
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
                // GitHub asks for a line, so a place without one gets the first,
                // and says that it isn't known.
                let line = place["line"].as_u64().filter(|line| *line > 0);
                at["physicalLocation"]["region"] = json!({"startLine": line.unwrap_or(1)});
                let mut properties = json!({"evidence": evidence});
                if let Some(successor) = finding["standardized_as"].as_str() {
                    properties["standardized_as"] = json!(successor);
                }
                let defaults: Vec<_> = finding["key_exchange_defaults"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|entry| entry["location"] == place["location"])
                    .collect();
                if !defaults.is_empty() {
                    properties["key-exchange-defaults"] = json!(defaults);
                }
                if line.is_none() {
                    properties["line"] = json!("unknown");
                }
                for key in ["certificate_check", "ships", "matched_by", "counterpart"] {
                    if let Some(value) = place[key].as_str() {
                        properties[key] = json!(value);
                    }
                }
                if place["password_stretching"].is_object() {
                    properties["password_stretching"] = place["password_stretching"].clone();
                }
                if place["versions"].is_object() {
                    properties["tls_versions"] = place["versions"].clone();
                }
                let mut message = format!("{name}: {symbol} ({evidence}{by})");
                if place["usedforsecurity"] == false {
                    properties["usedforsecurity"] = json!(false);
                    message.push_str(". The author declares this hash is not for security");
                }
                if let Some(description) = description {
                    message = format!("{message}. {description}");
                    properties["generator_for_secrets"] = json!(false);
                }
                let public = if kind == "key" {
                    finding["public_fingerprint"].as_str()
                } else {
                    None
                };
                let print = match public {
                    Some(public) => {
                        unique_print(public.get(..16).unwrap_or(public).to_owned(), &mut prints)
                    }
                    None => fingerprint(&id, place, &mut prints),
                };
                let mut result = json!({"ruleId": id, "level": "note",
                    "message": {"text": plain(&message)},
                    "locations": [at],
                    "partialFingerprints": {"primaryLocationLineHash": print},
                    "properties": properties});
                if let Some((reference, next)) = &mut rule_place {
                    let checks = checks
                        .as_deref_mut()
                        .expect("report supplied at this finding");
                    let breaks = checks.take_breaks(reference, **next);
                    **next += 1;
                    if let Some((id, because)) = breaks.first() {
                        result["level"] = json!("error");
                        result["message"]["text"] =
                            json!(plain(&format!("{message}. Rule {id}: {because}")));
                        result["properties"]["brokenRule"] = json!(id);
                        if breaks.len() > 1 {
                            result["properties"]["brokenRules"] =
                                json!(breaks.iter().map(|(id, _)| id).collect::<Vec<_>>());
                        }
                    }
                }
                if let Some((baseline, reference)) = baseline.zip(reference.as_deref()) {
                    let reference = occurrence_ref(root + 1, index, reference, place);
                    if let Some(state) = baseline.state(&reference) {
                        mark_baseline(&mut result, state);
                    }
                    if let Some(reason) = baseline.reason(&reference) {
                        result["properties"]["comparisonReason"] = json!(reason);
                    }
                }
                if let Some(public) = public {
                    result["fingerprints"] = json!({"spkiSha256": public});
                }
                if finding["with_certificate"] == true {
                    result["properties"]["matching_certificate_in_artifact"] = json!(true);
                }
                if finding["public_half_missing"] == true {
                    result["properties"]["public_half"] = json!("not in the file");
                }
                results.push(result);
            }
            rules.entry(id.clone()).or_insert_with(|| {
                let short = plain(&format!("{name} ({kind})"));
                let long = plain(&match description {
                    Some(text) => format!("Uses {name} to supply a secret. {text}"),
                    None => format!("Uses {name}. This is a list of what is there, and doesn't say that it is wrong."),
                });
                let mut rule = json!({"id": id, "name": name,
                    "shortDescription": {"text": cut(&short)},
                    "fullDescription": {"text": cut(&long)},
                    "help": {"text": cut(&long)},
                    "defaultConfiguration": {"level": "note"},
                    "properties": {"tags": ["cryptography"]}});
                security_levels::of(finding).write_levels(&mut rule["properties"]);
                rule
            });
        }
        let record = record(artifact.answer);
        let state = record["state"].as_str().unwrap_or("not-covered");
        let reason = record["reason"].as_str().map(|why| format!(" {why}"));
        let text = format!("{}: {state}.{}", artifact.name, reason.unwrap_or_default());
        notifications.push(notification("note", &text, location(artifact.name)));
        for part in record["parts"].as_array().into_iter().flatten() {
            let part = part.as_str().unwrap_or_default();
            notifications.push(notification(
                "warning",
                &format!("Not read: {part}"),
                location(artifact.name),
            ));
        }
    }
    for (artifact, path) in artifacts {
        for (place, counts) in chrome_counts(artifact.answer) {
            if results.len() == MAX_RESULTS {
                left_out += 1;
                continue;
            }
            rules.entry(chrome::RULE.to_owned()).or_insert_with(|| {
                json!({"id": chrome::RULE, "name": "Chrome P-256 plan",
                    "shortDescription": {"text": "Chrome P-256 certificate plan"},
                    "helpUri": chrome::SOURCE, "help": {"text": chrome::PLAN},
                    "defaultConfiguration": {"level": "note"}})
            });
            let summary = [
                (chrome::AUTHORITY, "P-256 CA keys"),
                (chrome::ISSUED, "certificates with matched P-256 CA issuers"),
                (
                    chrome::MAY_BE_ISSUED,
                    "certificates that may have P-256 CA issuers",
                ),
                (
                    chrome::SERVER,
                    "certificates that may be a server's and have P-256 keys",
                ),
            ]
            .into_iter()
            .filter_map(|(role, description)| {
                counts
                    .get(role)
                    .map(|count| format!("{description} ({count})"))
            })
            .collect::<Vec<_>>()
            .join(", ");
            let mut at = location(
                &from_here(place, artifact.name, *path),
                path.is_some_and(is_absolute),
            );
            at["physicalLocation"]["region"] = json!({"startLine": 1});
            let print = fingerprint(chrome::RULE, &json!({"location": place}), &mut prints);
            let mut properties = json!(counts);
            properties["date"] = json!(chrome::DATE);
            properties["sourceRead"] = json!(chrome::READ);
            if baseline.is_some() {
                properties["comparisonState"] = json!("uncertain");
                properties["comparisonReason"] = json!("This per-file summary counts certificates and CA keys. CycloneDX records the plan roles on certificate assets, without the per-file counts or CA-key identities needed to compare this summary.");
            }
            results.push(json!({"ruleId": chrome::RULE, "level": "note",
                "message": {"text": format!("{summary}. {}", chrome::PLAN)}, "locations": [at],
                "partialFingerprints": {"primaryLocationLineHash": print}, "properties": properties}));
        }
    }
    if left_out > 0 {
        let text = format!("{left_out} more places are not in this list, which is full.");
        notifications.push(json!({"level": "warning", "message": {"text": text}}));
    }
    if let Some(checks) = checks {
        for (id, count) in checks.undisplayed_breaks() {
            let noun = if count == 1 { "break" } else { "breaks" };
            let text = format!("Rule {id}: {count} {noun} without a displayed place.");
            notifications.push(json!({"level":"error", "message":{"text":text}}));
        }
    }
    if let Some(error) = gate_error {
        notifications.push(json!({
            "level": "error",
            "message": {"text": plain(&format!("Build rules could not be evaluated: {error}"))}
        }));
    }
    document(
        rules.into_values().collect(),
        notifications,
        results,
        gate_error.is_none(),
    )
}

fn document(
    rules: Vec<Value>,
    notifications: Vec<Value>,
    results: Vec<Value>,
    execution_successful: bool,
) -> Value {
    json!({"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": TOOL, "version": env!("CARGO_PKG_VERSION"),
                "rules": rules}},
            "invocations": [{"executionSuccessful": execution_successful,
                "toolExecutionNotifications": notifications}],
            "results": results}]})
}

fn warning(text: &str) -> Value {
    json!({"level":"warning", "message":{"text":plain(text)}})
}

pub fn diff(report: &Report) -> Value {
    let mut notifications: Vec<_> = report.warnings.iter().map(|text| warning(text)).collect();
    let mut results = Vec::new();
    let mut rules = BTreeMap::new();
    for change in report.changes().iter().take(MAX_RESULTS) {
        let state = change["state"].as_str().unwrap_or_default();
        let name = change["algorithm"].as_str().unwrap_or_default();
        let kind = change["kind"].as_str().unwrap_or("cryptography");
        let id = format!("{kind}/{name}");
        rules
            .entry(id.clone())
            .or_insert_with(|| json!({"id":id, "name":name}));
        let mut result = json!({"ruleId":id, "level":"note",
            "message":{"text":plain(&format!("{name}: {state}"))}});
        if let Some(path) = change["location"].as_str() {
            let mut at = location(path, false);
            if let Some(line) = change["line"].as_u64().filter(|line| *line > 0) {
                at["physicalLocation"]["region"] = json!({"startLine":line});
            }
            result["locations"] = json!([at]);
        }
        mark_baseline(&mut result, state);
        if let Some(reason) = change["reason"].as_str() {
            result["properties"]["comparisonReason"] = json!(reason);
        }
        results.push(result);
    }
    if report.changes().len() > MAX_RESULTS {
        notifications.push(warning(&format!(
            "{} more places are not in this list, which is full.",
            report.changes().len() - MAX_RESULTS
        )));
    }
    document(rules.into_values().collect(), notifications, results, true)
}

fn mark_baseline(result: &mut Value, state: &str) {
    result["properties"]["comparisonState"] = json!(state);
    if let Some(baseline_state) = match state {
        "new" => Some("new"),
        "new-place" => Some("updated"),
        "stayed" => Some("unchanged"),
        "gone" => Some("absent"),
        _ => None,
    } {
        result["baselineState"] = json!(baseline_state);
    }
}

/// Cross-signed copies can have different certificate fingerprints and the same key.
fn chrome_counts(answer: &Value) -> impl Iterator<Item = (&str, BTreeMap<&str, usize>)> {
    let mut files: BTreeMap<_, BTreeMap<_, BTreeSet<_>>> = BTreeMap::new();
    for cert in findings(answer) {
        let Some(roles) = cert["chrome_p256_plan"].as_array() else {
            continue;
        };
        for place in cert["occurrences"].as_array().into_iter().flatten() {
            let Some(path) = place["location"].as_str() else {
                continue;
            };
            let counts = files.entry(path).or_default();
            for role in roles.iter().filter_map(Value::as_str) {
                let key = if role == chrome::AUTHORITY {
                    "chrome_p256_ca_key"
                } else {
                    "fingerprint"
                };
                if let Some(id) = cert[key].as_str() {
                    counts.entry(role).or_default().insert(id);
                }
            }
        }
    }
    files.into_iter().map(|(file, groups)| {
        (
            file,
            groups
                .into_iter()
                .map(|(role, ids)| (role, ids.len()))
                .collect(),
        )
    })
}

/// What tells a result from others in the next version of the same thing, in which
/// it can be in another line. GitHub knows an alert again by it, under this name, and
/// can't make it by itself for a file that isn't in the repository.
fn fingerprint(rule: &str, place: &Value, prints: &mut BTreeMap<String, usize>) -> String {
    let mut hasher = Sha256::new();
    hasher.update(rule);
    for key in ["location", "caller", "symbol", "evidence"] {
        hasher.update([0]);
        hasher.update(place[key].as_str().unwrap_or_default());
    }
    let digest = hasher.finalize();
    let print: String = digest[..8]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    unique_print(print, prints)
}

fn unique_print(print: String, prints: &mut BTreeMap<String, usize>) -> String {
    let seen = prints.entry(print.clone()).or_default();
    *seen += 1;
    format!("{print}:{seen}")
}

fn cut(text: &str) -> &str {
    text.char_indices()
        .nth(MAX_TEXT)
        .map_or(text, |(end, _)| &text[..end])
}

fn notification(level: &str, text: &str, location: Value) -> Value {
    json!({"level": level, "message": {"text": plain(text)}, "locations": [location]})
}

/// A place in an artifact, which starts with the name of the artifact.
fn from_here(place: &str, name: &str, path: Option<&str>) -> String {
    let inner = place.strip_prefix(name);
    match (path, inner) {
        // The folder itself.
        (Some(""), Some("")) | (None, _) | (_, None) => place.to_owned(),
        (Some(""), Some(inner)) => inner.trim_start_matches('/').to_owned(),
        (Some(path), Some(inner)) => format!("{path}{inner}"),
    }
}

fn location(path: &str, absolute: bool) -> Value {
    json!({"physicalLocation": {"artifactLocation": {"uri": uri(path, absolute)}}})
}

/// A text that shows as it is: brackets would make a link of it (SARIF 3.11.6)
/// and braces a gap to fill in (3.11.5), and names in it come from the artifact.
fn plain(text: &str) -> String {
    crate::terminal_name(text)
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
fn is_absolute(path: &str) -> bool {
    path.starts_with('/') || has_drive(path)
}

fn has_drive(path: &str) -> bool {
    matches!(path.as_bytes(), [drive, b':', b'/', ..] if drive.is_ascii_alphabetic())
}

fn uri(path: &str, absolute: bool) -> String {
    let parts = path.split('/').map(|part| match part {
        "." => "(dot)",
        ".." => "(up)",
        part => part,
    });
    let path = parts.collect::<Vec<_>>().join("/");
    let (mut out, rest) = match absolute {
        true if has_drive(&path) => (format!("file:///{}", &path[..2]), &path[2..]),
        true if path.starts_with("//") => (String::from("file:"), path.as_str()),
        true => (String::from("file://"), path.as_str()),
        false => (String::new(), path.as_str()),
    };
    for byte in rest.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~/!$@+()".contains(&byte) {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::uri;
    use crate::windows_path_text;

    #[test]
    fn drive_and_share_roots_have_file_uris() {
        for (native, expected) in [
            (r"\\?\C:\a folder", "file:///C:/a%20folder"),
            (r"\\server\share\a folder", "file://server/share/a%20folder"),
            (r"\\?\UNC\server\share\a#b", "file://server/share/a%23b"),
        ] {
            assert_eq!(uri(&windows_path_text(native), true), expected);
        }
        assert_eq!(uri(r"app.zip!/a\b", false), "app.zip!/a%5Cb");
    }
}
