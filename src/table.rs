//! Spreadsheet and Markdown views of the same inventory. Values are plain text.
use crate::{
    cyclonedx::{findings, record, Artifact},
    terminal_name,
};
use serde_json::Value;
use std::fmt::Write;

const COLUMNS: [&str; 8] = [
    "Artifact",
    "Algorithm or asset",
    "Location",
    "Line",
    "Caller",
    "Evidence",
    "Status",
    "Reason",
];
const MARKDOWN_BYTES: usize = 64 * 1024;
const CSV_BYTES: usize = 64 * 1024 * 1024;

fn csv_cell(out: &mut String, word: &str) {
    out.push('"');
    if word.starts_with(['=', '+', '-', '@', '\t', '\r', '\n'])
        || word.trim_start().starts_with(['=', '+', '-', '@'])
    {
        out.push('\'');
    }
    out.push_str(&terminal_name(word).replace('"', "\"\""));
    out.push('"');
}

fn markdown_cell(out: &mut String, word: &str) {
    let word = terminal_name(word);
    let www = word.to_ascii_lowercase().contains("www.");
    for c in word.chars() {
        match c {
            'a'..='z' | 'A'..='Z' | '0'..='9' | ' ' | '-' => out.push(c),
            '.' if !www => out.push(c),
            _ if c.is_ascii_punctuation() => write!(out, "&#{};", c as u32).unwrap(),
            _ => out.push(c),
        }
    }
}

fn line(place: &Value) -> Option<u64> {
    place["line"].as_u64().filter(|n| *n > 0).or_else(|| {
        // Compiled calls retain the binary location and map to file:line separately.
        let (file, number) = place["source"].as_str()?.rsplit_once(':')?;
        if file.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        number.parse().ok().filter(|n| *n > 0)
    })
}

pub fn report(artifacts: &[Artifact<'_>], markdown: bool) -> Result<String, String> {
    let mut out = String::new();
    let mut omitted = [0usize; 3];
    let mut row = |cells: [&str; 8], kind: usize| -> Result<(), String> {
        if markdown
            && (omitted.iter().any(|n| *n != 0)
                || cells.iter().any(|cell| cell.len() > MARKDOWN_BYTES))
        {
            omitted[kind] += 1;
            return Ok(());
        }
        let start = out.len();
        if markdown {
            out.push_str("| ");
        }
        for (i, cell) in cells.iter().enumerate() {
            if i != 0 {
                out.push_str(if markdown { " | " } else { "," });
            }
            if markdown {
                markdown_cell(&mut out, cell);
            } else {
                csv_cell(&mut out, cell);
            }
        }
        out.push_str(if markdown { " |\n" } else { "\r\n" });
        if markdown && start == 0 {
            out.push_str("|---|---|---|---|---|---|---|---|\n");
        }
        if markdown && out.len() > MARKDOWN_BYTES - 256 {
            out.truncate(start);
            omitted[kind] += 1;
        }
        if out.len() > CSV_BYTES {
            return Err("CSV exceeds 64 MiB. Scan fewer artifacts at once.".into());
        }
        Ok(())
    };
    row(COLUMNS, 0)?;
    // Put gaps first so that a long inventory cannot push them below the limit.
    for artifact in artifacts {
        let state = record(artifact.answer);
        let reason = state["reason"].as_str().unwrap_or("");
        let status = state["state"].as_str().unwrap_or("unknown");
        row([artifact.name, "", "", "", "", "", status, reason], 0)?;
        for part in state["parts"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            row([artifact.name, "", "", "", "", "", "unread", part], 1)?;
        }
    }
    for artifact in artifacts {
        for item in findings(artifact.answer) {
            let places = item["occurrences"]
                .as_array()
                .map_or(&[][..], Vec::as_slice);
            let name = item["name"].as_str().unwrap_or("");
            for index in 0..places.len().max(1) {
                let place = places.get(index).unwrap_or(&Value::Null);
                let text = |key: &str| place[key].as_str().unwrap_or("");
                let location = text("location");
                let combined;
                let location = if text("source").is_empty() {
                    location
                } else {
                    combined = format!("{location} ({})", text("source"));
                    &combined
                };
                let line = line(place).map(|n| n.to_string()).unwrap_or_default();
                row(
                    [
                        artifact.name,
                        name,
                        location,
                        &line,
                        text("caller"),
                        text("evidence"),
                        "finding",
                        "",
                    ],
                    2,
                )?;
            }
        }
    }
    if omitted.iter().any(|n| *n != 0) {
        writeln!(out,"\nReport truncated at 64 KiB. Omitted {} artifact summaries, {} unread parts and {} finding rows. Use CSV for the full table.",omitted[0],omitted[1],omitted[2]).unwrap();
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn explicit_lines_precede_mapped_source_lines() {
        use serde_json::json;
        assert_eq!(line(&json!({"line":7, "source":"A.cs:42"})), Some(7));
        assert_eq!(line(&json!({"line":0, "source":"a:b.cs:42"})), Some(42));
        for source in ["A.cs", "A.cs:0", "A.cs:unknown", ":42", "A.cs:+2"] {
            assert_eq!(line(&json!({"source":source})), None);
        }
    }

    #[test]
    fn formula_prefixes_are_quoted_as_text() {
        for prefix in ["=", "+", "-", "@", "\t", "\r", "\n", "   ="] {
            let mut cell = String::new();
            csv_cell(&mut cell, &format!("{prefix}1"));
            assert!(cell.starts_with("\"'"), "{cell}");
        }
    }
    #[test]
    fn markdown_stops_between_rows() {
        let answer = serde_json::json!({"detectors":[{"name":"cryptography","parts":vec!["x".repeat(1024);100]}],"findings":{"cryptography":[]}});
        let text = report(
            &[Artifact {
                name: "sample",
                sha256: None,
                answer: &answer,
                is_source: false,
            }],
            true,
        )
        .unwrap();
        assert!(text.len() <= MARKDOWN_BYTES && text.contains("unread parts and 0 finding rows"));
    }
}
