//! The TOML keys that identify dependencies. TOML strings are never evaluated.

use super::manifests::{quoted_values, requirement, unquote};

#[derive(Default)]
struct Delimiters {
    quote: Option<char>,
    depth: usize,
    escaped: bool,
}

impl Delimiters {
    fn take(&mut self, line: &str) -> Option<usize> {
        for (at, c) in line.char_indices() {
            if std::mem::take(&mut self.escaped) {
                continue;
            }
            match self.quote {
                Some('"') if c == '\\' => self.escaped = true,
                Some(quote) if c == quote => self.quote = None,
                Some(_) => {}
                None => match c {
                    '"' | '\'' => self.quote = Some(c),
                    '#' => return Some(at),
                    '[' | '{' => {
                        self.depth += 1;
                        if self.depth > 64 {
                            return None;
                        }
                    }
                    ']' | '}' => self.depth = self.depth.checked_sub(1)?,
                    _ => {}
                },
            }
        }
        Some(line.len())
    }

    fn closed(&self) -> bool {
        self.depth == 0 && self.quote.is_none()
    }
}

/// The empty key marks the beginning of a table.
fn entries(text: &str, mut out: impl FnMut(&str, &str, &str, u32)) -> bool {
    let mut section = "";
    let mut lines = text.lines().enumerate();
    while let Some((index, line)) = lines.next() {
        let number = index as u32 + 1;
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            let header = super::manifests::uncomment(line, '#').trim_end();
            if !header.ends_with(']') {
                return false;
            }
            section = header.trim_matches(['[', ']']).trim();
            out(section, "", "", number);
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return false;
        };
        let key = unquote(key.trim());
        let value = value.trim();
        if value.is_empty() {
            return false;
        }
        if let Some(marker) = ["\"\"\"", "'''"]
            .into_iter()
            .find(|marker| value.starts_with(marker))
        {
            if !value[marker.len()..].contains(marker)
                && !lines.by_ref().any(|(_, line)| line.contains(marker))
            {
                return false;
            }
            continue;
        }
        let mut delimiters = Delimiters::default();
        let Some(end) = delimiters.take(value) else {
            return false;
        };
        if delimiters.closed() {
            out(section, key, value[..end].trim(), number);
            continue;
        }
        if delimiters.depth == 0 {
            return false;
        }
        let mut full = value[..end].trim_end().to_owned();
        while !delimiters.closed() {
            let Some((_, line)) = lines.next() else {
                return false;
            };
            let Some(end) = delimiters.take(line) else {
                return false;
            };
            full.push('\n');
            full.push_str(line[..end].trim_end());
        }
        out(section, key, &full, number);
    }
    true
}

#[derive(Default)]
struct Dependency {
    key: String,
    package: String,
    version: String,
    alternate: bool,
}

impl Dependency {
    fn field(&mut self, key: &str, value: &str) {
        match key {
            "package" => self.package = unquote(value).to_owned(),
            "version" => self.version = unquote(value).to_owned(),
            "git" | "path" | "registry" => self.alternate = true,
            _ => {}
        }
    }

    fn emit(&self, out: &mut impl FnMut(&str, &str, &str)) {
        if self.key.is_empty() {
            return;
        }
        let (package, alias) = if self.package.is_empty() {
            (self.key.as_str(), "")
        } else {
            (self.package.as_str(), self.key.as_str())
        };
        let version = if self.alternate { "" } else { &self.version };
        out(package, version, alias);
    }
}

fn fields(text: &str) -> impl Iterator<Item = (&str, &str)> {
    let mut last = 0;
    let mut delimiters = Delimiters::default();
    text.char_indices()
        .chain([(text.len(), ',')])
        .filter_map(move |(at, c)| {
            if c != ',' || !delimiters.closed() {
                let mut utf8 = [0; 4];
                delimiters.take(c.encode_utf8(&mut utf8))?;
                return None;
            }
            let item = &text[last..at];
            last = at + 1;
            let (key, value) = item.split_once('=')?;
            Some((unquote(key.trim()), value.trim()))
        })
}

fn cargo_section(section: &str) -> bool {
    !section.starts_with("workspace.")
        && ["dependencies", "dev-dependencies", "build-dependencies"]
            .contains(&section.rsplit('.').next().unwrap_or(section))
}

pub(super) fn dependencies(
    text: &str,
    python: bool,
    out: &mut impl FnMut(&str, &str, &str),
) -> bool {
    let mut table = Dependency::default();
    let okay = entries(text, |section, key, value, _| {
        if python {
            if (section == "project" && key == "dependencies")
                || section == "project.optional-dependencies"
            {
                if let Some(value) = value.strip_prefix('[') {
                    for item in quoted_values(value).0 {
                        requirement(item, &mut |name, version| out(name, version, ""));
                    }
                }
            } else if section.starts_with("tool.poetry.")
                && section.ends_with("dependencies")
                && !key.is_empty()
            {
                let version = if let Some(inner) = value
                    .strip_prefix('{')
                    .and_then(|value| value.strip_suffix('}'))
                {
                    fields(inner)
                        .find_map(|(key, text)| (key == "version").then(|| unquote(text)))
                        .unwrap_or_default()
                } else {
                    unquote(value)
                };
                out(key, version, "");
            }
            return;
        }
        if key.is_empty() {
            table.emit(out);
            table = Dependency::default();
            if let Some((section, key)) = section.rsplit_once('.') {
                if cargo_section(section) {
                    table.key = unquote(key).to_owned();
                }
            }
        } else if !table.key.is_empty() {
            table.field(key, value);
        } else if cargo_section(section) {
            if let Some(inner) = value
                .strip_prefix('{')
                .and_then(|value| value.strip_suffix('}'))
            {
                let mut dependency = Dependency {
                    key: key.to_owned(),
                    ..Dependency::default()
                };
                for (key, value) in fields(inner) {
                    dependency.field(key, value);
                }
                dependency.emit(out);
            } else if let Some(name) = key.strip_suffix(".workspace") {
                out(unquote(name.trim()), "", "");
            } else if value.starts_with(['"', '\'']) {
                out(key, unquote(value), "");
            }
        }
    });
    table.emit(out);
    okay
}

pub(super) fn locked(text: &str, mut put: impl FnMut(&str, &str, &str, u32)) -> bool {
    let (mut name, mut version, mut source) = (String::new(), String::new(), String::new());
    let mut line = 1;
    let okay = entries(text, |section, key, value, number| {
        if key.is_empty() {
            put(&name, &version, &source, line);
            name.clear();
            version.clear();
            source.clear();
        } else if section == "package" {
            match key {
                "name" => {
                    name = unquote(value).to_owned();
                    line = number;
                }
                "version" => version = unquote(value).to_owned(),
                "source" => source = unquote(value).to_owned(),
                _ => {}
            }
        }
    });
    put(&name, &version, &source, line);
    okay
}

/// A plain Cargo requirement is a caret range. More complex selectors can
/// leave the resolved version open.
pub(super) fn matches_release(requirement: &str, version: &str) -> bool {
    fn parts(text: &str) -> Option<([u64; 3], usize)> {
        let mut numbers = [0; 3];
        let mut read = 0;
        for part in text.split('.') {
            *numbers.get_mut(read)? = part.parse().ok()?;
            read += 1;
        }
        Some((numbers, read))
    }
    let requirement = requirement.trim();
    if let Some(exact) = requirement.strip_prefix('=') {
        return version == exact.trim();
    }
    let Some((minimum, count)) = parts(requirement.trim_start_matches(['^', '~']).trim()) else {
        return false;
    };
    let Some((version, _)) = parts(version.split('+').next().unwrap_or_default()) else {
        return false;
    };
    let fixed = if requirement.starts_with('~') {
        count.min(2)
    } else {
        minimum
            .iter()
            .position(|n| *n != 0)
            .map_or(count, |part| part + 1)
    };
    version >= minimum && version[..fixed] == minimum[..fixed]
}
