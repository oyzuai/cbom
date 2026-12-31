//! Self-contained scan report. All findings are visible without the filter script.

use crate::{
    crypto::security_levels,
    cyclonedx::{findings, record, Artifact},
    terminal_name, text,
};
use base64ct::{Base64, Encoding};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fmt::Write;

const MAX_BYTES: usize = 64 << 20;
const TOO_LARGE: &str =
    "HTML report exceeds 64 MiB. Scan fewer artifacts at once or use CycloneDX.";

// Only text nodes receive artifact data. Never use this in a script or a URL.
fn escape(text: &str) -> String {
    terminal_name(text)
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn hash(source: &str) -> String {
    let mut encoded = [0; 44];
    Base64::encode(&Sha256::digest(source), &mut encoded)
        .expect("44 characters hold SHA-256")
        .to_owned()
}

/// A single document with one row per recorded location, in scan order.
pub fn report(artifacts: &[Artifact<'_>]) -> Result<String, String> {
    // Browsers normalize line endings before checking the policy.
    let script = include_str!("html/filters.js").replace("\r\n", "\n");
    let style = include_str!("html/report.css").replace("\r\n", "\n");
    let mut out = format!(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; base-uri 'none'; form-action 'none'; style-src 'sha256-{}'; script-src 'sha256-{}'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Cryptography inventory · Oyzu</title><style>{style}</style></head>
<body><header><div><div class="color">{}</div><div class="reverse">{}</div></div>
<span>oyzu-cbom · {}</span></header>
<main><h1>Cryptography inventory</h1>
<div class="title"><h2>Coverage</h2></div>"#,
        hash(&style),
        hash(&script),
        include_str!("../docs/brand/oyzu-full-logo-color.svg"),
        include_str!("../docs/brand/oyzu-full-logo-reverse.svg"),
        env!("CARGO_PKG_VERSION")
    );
    for artifact in artifacts {
        coverage(&mut out, artifact)?;
        if out.len() > MAX_BYTES {
            return Err(TOO_LARGE.into());
        }
    }
    out.push_str(
        r#"<div class="title"><h2>Findings</h2><output id="count" aria-live="polite"></output></div>
<fieldset hidden aria-label="Filter findings">
<label>Algorithm or asset<select><option value="">All names</option></select></label>
<label>Used by<select><option value="">All evidence</option></select></label>
<label>Security level<select><option value="">All levels</option></select></label>
<button type="button">Reset</button></fieldset>"#,
    );
    let mut data = String::from("[");
    for artifact in artifacts {
        write!(
            out,
            "<section class=\"findings\"><h3>{}</h3>",
            escape(artifact.name)
        )
        .unwrap();
        let mut entries = findings(artifact.answer).peekable();
        if entries.peek().is_none() {
            out.push_str("<p>No findings recorded.</p></section>");
            continue;
        }
        out.push_str("<table><thead><tr><th>Algorithm or asset</th><th>Used by</th><th>Security level</th><th>Location</th></tr></thead><tbody>");
        for entry in entries {
            let name = text::label(entry);
            let level = strength(entry);
            let places = entry["occurrences"]
                .as_array()
                .map_or(&[][..], Vec::as_slice);
            let seen = entry["seen"].as_u64().unwrap_or_default();
            for i in 0..places.len().max(1) {
                let place = places.get(i).unwrap_or(&Value::Null);
                let evidence = text::evidence(place);
                if data.len() > 1 {
                    data.push(',');
                }
                let values = [terminal_name(&name), evidence.to_owned(), level.clone()];
                let json = serde_json::to_string(&values).expect("strings are JSON values");
                data.push_str(&json.replace('<', "\\u003c"));
                write!(out, "<tr><td>{}<span class=\"kind\">{}</span></td><td>{}</td><td>{}</td><td class=\"place\">{}",
                    escape(&name), escape(entry["kind"].as_str().unwrap_or("")),
                    evidence, level, escape(place["location"].as_str().unwrap_or("Unknown"))).unwrap();
                if let Some(line) = place["line"].as_u64().filter(|n| *n > 0) {
                    write!(out, ":{line}").unwrap();
                }
                if let Some(source) = place["source"].as_str().filter(|s| !s.is_empty()) {
                    write!(out, "<small>{}</small>", escape(source)).unwrap();
                }
                if let Some(caller) = place["caller"].as_str().filter(|s| !s.is_empty()) {
                    write!(out, "<small>{}</small>", escape(caller)).unwrap();
                }
                if i == 0 && seen > places.len() as u64 {
                    write!(
                        out,
                        "<small>{seen} places in total, {} listed</small>",
                        places.len()
                    )
                    .unwrap();
                }
                out.push_str("</td></tr>");
                if out.len() + data.len() > MAX_BYTES {
                    return Err(TOO_LARGE.into());
                }
            }
        }
        out.push_str("</tbody></table></section>");
    }
    data.push(']');
    write!(out, "</main><script id=\"filters\" type=\"application/json\">{data}</script><script>{script}</script></body></html>").unwrap();
    if out.len() > MAX_BYTES {
        return Err(TOO_LARGE.into());
    }
    Ok(out)
}

fn strength(entry: &Value) -> String {
    let mut levels = serde_json::json!({});
    security_levels::of(entry).write_levels(&mut levels);
    let mut parts = Vec::new();
    if let Some(bits) = levels["classicalSecurityLevel"].as_u64() {
        parts.push(format!("{bits} bits"));
    }
    if let Some(category) = levels["nistQuantumSecurityLevel"].as_u64() {
        parts.push(format!("NIST PQ {category}"));
    }
    if parts.is_empty() {
        return "Unspecified".into();
    }
    parts.join(" · ")
}

fn coverage(out: &mut String, artifact: &Artifact<'_>) -> Result<(), String> {
    let record = record(artifact.answer);
    let parts = record["parts"].as_array().map_or(&[][..], Vec::as_slice);
    let state = match record["state"].as_str() {
        Some("covered") if parts.is_empty() => "Read completely",
        Some("covered" | "partial") => "Partially read",
        _ => "Not read",
    };
    write!(
        out,
        "<h3>{}</h3><p>{state}</p><code>SHA-256 · {}</code>",
        escape(artifact.name),
        escape(artifact.sha256.unwrap_or("Not available"))
    )
    .unwrap();
    for part in parts.iter().filter_map(Value::as_str) {
        write!(out, "<p class=\"gap\">Not read · {}</p>", escape(part)).unwrap();
        if out.len() > MAX_BYTES {
            return Err(TOO_LARGE.into());
        }
    }
    if let Some(note) = record["reason"].as_str().filter(|s| !s.is_empty()) {
        write!(out, "<p>{}</p>", escape(note)).unwrap();
        if out.len() > MAX_BYTES {
            return Err(TOO_LARGE.into());
        }
    }
    Ok(())
}
