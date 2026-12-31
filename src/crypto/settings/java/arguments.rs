//! Options supplied to the Java launcher in a text file.

use super::{
    super::meaning::{is_open, low, names_any, Reader, LEFT, TOO_MUCH, UNKNOWN},
    option, property,
};
use std::collections::BTreeMap;

const MAX_WORD: usize = 1 << 16;

pub(in crate::crypto::settings) fn is_file(name: &str, bytes: &[u8]) -> bool {
    let prefix = &bytes[..bytes.len().min(8192)];
    let text = match std::str::from_utf8(prefix) {
        Ok(text) => text,
        Err(error) if error.error_len().is_none() => {
            std::str::from_utf8(&prefix[..error.valid_up_to()]).unwrap_or_default()
        }
        Err(_) => return false,
    };
    let first = text
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('#'))
        .unwrap_or_default()
        .trim_start_matches(['"', '\'']);
    let first = first.split_ascii_whitespace().next().unwrap_or_default();
    if takes_word(first)
        || first == "-server"
        || ["-Xmx", "-Xms", "-Xss", "-XX:", "-Xlog", "-Xshare:"]
            .iter()
            .any(|flag| first.starts_with(flag))
    {
        return true;
    }
    option(first).is_some_and(|(property, _)| {
        name.ends_with(".args")
            || name.ends_with(".argfile")
            || ["java.", "javax.", "jdk.", "https.", "sun."]
                .iter()
                .any(|prefix| property.starts_with(prefix))
    })
}

struct Words<'t> {
    rest: &'t str,
    line: u32,
}

impl Words<'_> {
    fn bump(&mut self) -> Option<char> {
        let ch = self.rest.chars().next()?;
        self.rest = &self.rest[ch.len_utf8()..];
        self.line += u32::from(ch == '\n' || ch == '\r' && !self.rest.starts_with('\n'));
        Some(ch)
    }

    fn next(&mut self) -> Result<Option<(u32, String)>, u32> {
        loop {
            match self.rest.chars().next() {
                Some('#') => {
                    self.rest = self
                        .rest
                        .find(['\r', '\n'])
                        .map_or("", |at| &self.rest[at..])
                }
                Some(ch) if ch.is_ascii_whitespace() => {
                    self.bump();
                }
                Some(_) => break,
                None => return Ok(None),
            }
        }
        let line = self.line;
        let mut word = String::new();
        let mut quote = None;
        while let Some(ch) = self.rest.chars().next() {
            if matches!(ch, '\r' | '\n')
                || quote.is_none() && (ch == '#' || ch.is_ascii_whitespace())
            {
                break;
            }
            self.bump();
            match ch {
                '"' | '\'' if quote == Some(ch) => quote = None,
                '"' | '\'' if quote.is_none() => quote = Some(ch),
                '\\' if quote.is_some() => match self.bump() {
                    Some('\r' | '\n') => {
                        while self.rest.starts_with([' ', '\t', '\x0c', '\r', '\n']) {
                            self.bump();
                        }
                    }
                    Some('n') => word.push('\n'),
                    Some('r') => word.push('\r'),
                    Some('t') => word.push('\t'),
                    Some('f') => word.push('\x0c'),
                    Some(escaped) => word.push(escaped),
                    None => {}
                },
                _ => word.push(ch),
            }
            if word.len() > MAX_WORD {
                return Err(line);
            }
        }
        Ok(Some((line, word)))
    }
}

pub(in crate::crypto::settings) fn read(reader: &mut Reader, text: &str) {
    if reader.file.budget.spend(text.len()).is_none() {
        return reader.missed("", 1, TOO_MUCH);
    }
    let mut words = Words {
        rest: text.trim_start_matches('\u{feff}'),
        line: 1,
    };
    let mut operand = false;
    let mut application = false;
    let mut properties = BTreeMap::new();
    let mut unqualified = BTreeMap::new();
    let mut order = 0;
    loop {
        let (line, word) = match words.next() {
            Ok(Some(word)) => word,
            Ok(None) => break,
            Err(line) => return reader.missed("", line, TOO_MUCH),
        };
        if operand {
            operand = false;
            continue;
        }
        if application {
            if names_any(&word) {
                reader.missed_at("Java application argument", line, UNKNOWN);
            }
            continue;
        }
        let (range, argument) = version_prefix(&word);
        if argument.is_empty() && !word.is_empty() {
            continue;
        }
        if let Some((name, value)) = option(argument) {
            order += 1;
            if reader
                .file
                .budget
                .spend(name.len() + value.len() + 48)
                .is_none()
            {
                return reader.missed("", line, TOO_MUCH);
            }
            if range.is_empty() {
                unqualified.insert(name.to_owned(), order);
            }
            properties.insert(
                (name.to_owned(), range.to_owned()),
                (value.to_owned(), line, order),
            );
        } else if main_argument(argument) {
            application = true;
            operand = matches!(argument, "-jar" | "-m" | "--module");
        } else if takes_word(argument) {
            operand = true;
        } else if names_any(argument) {
            reader.missed("", line, UNKNOWN);
        }
    }
    if operand {
        return reader.missed(
            "Java launcher option",
            words.line,
            "needs an argument that is not there",
        );
    }
    for ((name, range), (value, line, order)) in properties {
        if !range.is_empty() && unqualified.get(&name).is_some_and(|&later| later > order) {
            continue;
        }
        if low(&name) == "jdktlsnamedgroups" && value.trim().is_empty() {
            reader.missed(&name, line, LEFT);
            continue;
        }
        if matches!(
            name.as_str(),
            "javax.net.ssl.trustStore" | "javax.net.ssl.keyStore"
        ) {
            if !matches!(value.as_str(), "" | "NONE") {
                reader.missed_at(&name, line, "names TLS material that was not read");
            }
            continue;
        }
        property(reader, &name, &value, line);
    }
}

pub(super) fn version_prefix(word: &str) -> (&str, &str) {
    match word.split_once(':') {
        Some((range, argument))
            if range.starts_with(|c: char| c.is_ascii_digit())
                && range.bytes().all(|b| b.is_ascii_digit() || b == b'-') =>
        {
            (range, argument)
        }
        _ => ("", word),
    }
}

fn takes_word(word: &str) -> bool {
    matches!(
        word,
        "-cp"
            | "-classpath"
            | "--class-path"
            | "-p"
            | "--module-path"
            | "--upgrade-module-path"
            | "--add-modules"
            | "--limit-modules"
            | "--add-exports"
            | "--add-opens"
            | "--add-reads"
            | "--patch-module"
            | "--enable-native-access"
            | "--source"
    )
}

fn main_argument(word: &str) -> bool {
    !word.starts_with('-')
        || matches!(word, "-jar" | "-m" | "--module")
        || word.starts_with("--module=")
}

pub(in crate::crypto::settings) fn references(reader: &mut Reader, words: &[String], line: u32) {
    const ARGUMENT_FILE: &str = "uses a Java argument file that was not read as arguments";
    let mut operand = false;
    for word in words {
        if word == "--disable-@files" {
            break;
        }
        if let Some(path) = word.strip_prefix('@').filter(|path| !path.starts_with('@')) {
            let path = path.strip_prefix("./").unwrap_or(path);
            let known_path = !path.is_empty()
                && !is_open(path)
                && !path.contains(['\\', ':', '*', '?', '[', '!', '\0'])
                && path.split('/').all(|part| !matches!(part, "" | "." | ".."));
            if !known_path {
                reader.missed(
                    "Java launcher",
                    line,
                    "uses a Java argument file whose name is not known",
                );
            } else {
                reader.missed_at("Java launcher", line, ARGUMENT_FILE);
            }
            continue;
        }
        if operand {
            operand = false;
        } else if main_argument(word) && !is_open(word) {
            break;
        } else {
            operand = takes_word(word);
        }
    }
}
