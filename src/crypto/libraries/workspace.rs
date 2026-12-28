//! Paths declared as members by the top-level project.

use super::{manifests, parent, Cryptography, File};
use crate::unpack::xml::{Part, Xml};
use serde_json::Value;

pub(super) fn read(into: &mut Cryptography, file: &File, text: &str) {
    let root = parent(file.path);
    if root.is_empty() || root.contains('/') || !super::own_source(file.path) {
        return;
    }
    if file.budget.spend(text.len()).is_none() {
        into.missed(file.path, crate::SPENT);
        return;
    }
    let mut add = |member: &str| {
        let member = member.trim().trim_start_matches("./").trim_end_matches('/');
        if member.is_empty()
            || member.len() > super::MAX_NAME
            || member.contains(['!', '\\'])
            || member
                .split('/')
                .any(|part| matches!(part, "" | "." | ".."))
        {
            return;
        }
        if into.libraries.workspaces.len() >= super::MAX_WORKSPACE_MEMBERS {
            into.missed(file.path, "has more workspace members than could be read");
            return;
        }
        if file.budget.spend(member.len() + 1).is_none()
            || !into.keep(member.len() + root.len() + 80)
        {
            into.missed(file.path, crate::SPENT);
            return;
        }
        into.libraries.workspaces.insert(format!("{root}/{member}"));
    };
    match file.name() {
        "package.json" => {
            if let Ok(package) = serde_json::from_str::<Value>(text) {
                let workspace = &package["workspaces"];
                let array = workspace
                    .as_array()
                    .or_else(|| workspace["packages"].as_array());
                for member in array.into_iter().flatten().filter_map(Value::as_str) {
                    add(member);
                }
            }
        }
        "pom.xml" => {
            let mut path = Vec::new();
            let mut member = String::new();
            for part in Xml::new(text) {
                match part {
                    Part::Open(name, _) if path.len() < 64 => path.push(name),
                    Part::Text(text) if path == ["project", "modules", "module"] => {
                        member.push_str(&text)
                    }
                    Part::Close(name) if path.pop() == Some(name) => {
                        if name == "module" && path == ["project", "modules"] {
                            add(&member);
                            member.clear();
                        }
                    }
                    Part::Text(_) => {}
                    _ => break,
                }
            }
        }
        "Cargo.toml" | "pyproject.toml" => {
            let (mut section, mut array) = ("", false);
            for line in text
                .lines()
                .map(|line| manifests::uncomment(line, '#').trim())
            {
                if !array && line.starts_with('[') {
                    section = line;
                } else if matches!(section, "[workspace]" | "[tool.uv.workspace]") {
                    let value = if array {
                        line
                    } else {
                        let Some((name, value)) = line.split_once('=') else {
                            continue;
                        };
                        if name.trim() != "members" {
                            continue;
                        }
                        let Some(value) = value.trim().strip_prefix('[') else {
                            continue;
                        };
                        value
                    };
                    let (values, closed) = manifests::quoted_values(value);
                    values.into_iter().for_each(&mut add);
                    array = !closed;
                }
            }
        }
        "go.work" => {
            let mut block = false;
            for line in text.lines() {
                let line = line.split("//").next().unwrap_or_default().trim();
                if line == ")" {
                    block = false;
                }
                if let Some(path) = if block {
                    Some(line)
                } else {
                    line.strip_prefix("use ")
                } {
                    if path.trim() == "(" {
                        block = true;
                    } else {
                        add(path.trim().trim_matches(['"', '`']));
                    }
                }
            }
        }
        "settings.gradle" | "settings.gradle.kts" => {
            for line in text.lines() {
                let Some(rest) = line
                    .trim()
                    .strip_prefix("include")
                    .filter(|rest| rest.starts_with([' ', '(']))
                else {
                    continue;
                };
                for member in manifests::quoted_values(rest.trim_start().trim_start_matches('(')).0
                {
                    let path = member.trim_start_matches(':').replace(':', "/");
                    add(&path);
                }
            }
        }
        _ => {}
    }
}

/// A workspace pattern where a star spans one path segment.
pub(super) fn matches(pattern: &str, scope: &str) -> bool {
    let mut pattern = pattern.split('/');
    let mut scope = scope.split('/');
    loop {
        match (pattern.next(), scope.next()) {
            (Some(a), Some(b)) if a == b || a == "*" => {}
            (None, None) => return true,
            _ => return false,
        }
    }
}
