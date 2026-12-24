//! Dockerfiles: the commands they run, and the variables they set.

use super::{
    super::{
        address::{is_tls, ADDRESS},
        algorithms::tls,
        Evidence,
    },
    meaning::{names_any, Reader, BROKEN, UNKNOWN},
    Format,
};

const OTHER: &str = "is in the language that `SHELL` names, which is not read here";

pub(super) fn read(reader: &mut Reader, text: &str) {
    let escape = text
        .lines()
        .map_while(|line| line.trim().strip_prefix('#'))
        .find_map(|line| line.trim().strip_prefix("escape=")?.trim().chars().next())
        .unwrap_or('\\');
    let mut rows = (1..).zip(text.lines()).peekable();
    let default = if escape == '`' {
        How::Windows(Format::Batch)
    } else {
        How::Shell
    };
    let mut how = default;
    while let Some((line, row)) = rows.next() {
        let first = row.trim();
        if first.is_empty() || first.starts_with('#') {
            continue;
        }
        // One instruction can go over many lines, with comments between them.
        let mut whole = String::new();
        let mut now = row.trim_end();
        while let Some(part) = now.strip_suffix(escape) {
            whole.push_str(part);
            whole.push_str("\\\n");
            now = "";
            for (_, next) in rows.by_ref() {
                let trimmed = next.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    whole.push_str("\\\n");
                    continue;
                }
                now = next.trim_end();
                break;
            }
        }
        whole.push_str(now);
        // `RUN <<EOF`, with the script in the lines after it.
        for end in documents(&whole) {
            whole.push('\n');
            loop {
                let Some((_, row)) = rows.next() else {
                    return reader.missed("", line, BROKEN);
                };
                whole.push_str(row);
                if row.trim() == end {
                    break;
                }
                whole.push('\n');
            }
        }
        whole.push('\n');
        let low = first.to_ascii_lowercase();
        // Each part of the file begins with the shell that there is.
        if low.starts_with("from ") {
            let is_windows = low.contains("/windows/") || low.contains("nanoserver");
            how = match is_windows {
                true => How::Windows(Format::Batch),
                false => default,
            };
        } else if low.starts_with("shell") {
            how = How::of(&low);
        }
        instruction(reader, whole.trim_start(), line, how);
    }
}

/// What runs a command that is not written as a list.
#[derive(Clone, Copy, PartialEq)]
enum How {
    Shell,
    Windows(Format),
    Other,
}

impl How {
    /// `shell ["python3", "-c"]`, in small letters.
    fn of(row: &str) -> Self {
        let program = row.split('"').nth(1).unwrap_or_default();
        let program = program.rsplit(['/', '\\']).next().unwrap_or_default();
        match program.trim_end_matches(".exe") {
            "sh" | "bash" | "dash" | "ash" | "zsh" | "ksh" => Self::Shell,
            "powershell" | "pwsh" => Self::Windows(Format::Powershell),
            "cmd" => Self::Windows(Format::Batch),
            _ => Self::Other,
        }
    }
}

/// The words that end the texts which follow.
fn documents(row: &str) -> Vec<String> {
    let start = row.trim_start().get(..4).unwrap_or_default();
    if !start.eq_ignore_ascii_case("run ") && !start.eq_ignore_ascii_case("copy") {
        return Vec::new();
    }
    row.split_whitespace()
        .filter_map(|word| word.strip_prefix("<<"))
        .map(|word| word.trim_start_matches('-').trim_matches(['"', '\'']))
        .filter(|word| word.starts_with(|c: char| c.is_ascii_alphabetic()))
        .map(str::to_owned)
        .collect()
}

fn instruction(reader: &mut Reader, whole: &str, line: u32, how: How) {
    let (name, mut rest) = whole.split_once(char::is_whitespace).unwrap_or((whole, ""));
    let name = name.to_ascii_uppercase();
    match name.as_str() {
        // Docker allows no second one behind it.
        "ONBUILD"
            if !rest
                .trim_start()
                .to_ascii_uppercase()
                .starts_with("ONBUILD") =>
        {
            instruction(reader, rest.trim_start(), line, how);
        }
        "HEALTHCHECK" => {
            if let Some(at) = rest.find("CMD") {
                instruction(reader, &rest[at..], line, how);
            }
        }
        "RUN" | "CMD" | "ENTRYPOINT" => {
            // How it is run, and not what.
            loop {
                let next = rest.trim_start_matches([' ', '\t']);
                let next = next.strip_prefix("\\\n").unwrap_or(next);
                let is_option = next.starts_with("--");
                rest = next;
                if !is_option {
                    break;
                }
                let Some(end) = next.find(char::is_whitespace) else {
                    return;
                };
                rest = &next[end..];
            }
            let is_list = rest.trim_start().starts_with('[');
            if how == How::Other && !is_list {
                return reader.missed(&name, line, OTHER);
            }
            let is_document = rest.trim_start().starts_with("<<");
            // Many files for Windows don't say that they are.
            let is_powershell = rest.trim_start().to_ascii_lowercase();
            let is_powershell = is_powershell.starts_with("powershell");
            let windows = match how {
                How::Windows(format) => Some(format),
                _ => is_powershell.then_some(Format::Batch),
            };
            if let Some(format) = windows.filter(|_| !is_list && !is_document) {
                let more = match format {
                    Format::Batch => "^\n",
                    _ => "`\n",
                };
                let text = rest.replace("\\\n", more);
                return super::embedded(reader, &name, &text, line, false, Some(format));
            }
            let shell = windows.unwrap_or(Format::Shell);
            let words = is_list.then(|| serde_json::from_str::<Vec<String>>(rest.trim()).ok());
            match words.flatten() {
                Some(words) => super::shell::command(reader, words, line),
                // A `<<EOF` that is run by itself is a script.
                None => match rest.trim_start().strip_prefix("<<") {
                    Some(document) => {
                        let body = document.split_once('\n').map_or("", |(_, body)| body);
                        let body = body.trim_end();
                        let body = body.rsplit_once('\n').map_or("", |(body, _)| body);
                        super::embedded(reader, &name, body, line + 1, false, Some(shell));
                    }
                    None => {
                        super::embedded(reader, &name, rest, line, false, Some(Format::Shell));
                    }
                },
            }
        }
        "ENV" | "ARG" => {
            // The older form has one name, and the rest is its value.
            let text = match rest.trim_start().split_once(char::is_whitespace) {
                Some((name, value)) if !name.contains('=') && !value.trim().is_empty() => {
                    format!("ENV {name}='{}'", value.trim().replace('\'', ""))
                }
                _ => format!("ENV {rest}"),
            };
            super::embedded(reader, &name, &text, line, false, Some(Format::Shell));
        }
        "COPY" if rest.contains("<<") => {
            let (head, body) = rest.split_once('\n').unwrap_or((rest, ""));
            let file = head.split_whitespace().last().unwrap_or_default();
            super::embedded(reader, file, body, line + 1, false, None);
        }
        // Where files come from, and texts about the image.
        "ADD" => {
            let words = rest.split([' ', '\t', '\n', '\\', '"', ',', '[', ']']);
            let mut words = words.filter(|word| !word.is_empty() && !word.starts_with("--"));
            if words.clone().any(|word| is_tls(word.as_bytes())) {
                reader.found(tls(), None, &name, line, Evidence::OwnCall);
            }
            // `ADD $TOOL_URL /a`, and not `ADD $FOLDER /a`
            let is_open =
                |word: &str| word.starts_with('$') && word.to_ascii_lowercase().contains("url");
            if words.any(is_open) {
                reader.missed(&name, line, ADDRESS);
            }
        }
        "FROM" | "COPY" | "LABEL" | "MAINTAINER" | "WORKDIR" | "USER" | "EXPOSE" | "VOLUME"
        | "STOPSIGNAL" | "SHELL" => {}
        _ => {
            if names_any(whole) {
                reader.missed("", line, UNKNOWN);
            }
        }
    }
}
