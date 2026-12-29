//! Scala 2.13 and 3 import and expression syntax, including sbt definitions.
//! Only explicit receivers and simple, straight-line literal bindings.
use super::{
    asks,
    script::{tokens, Token},
    uses, Cryptography, Evidence, File, Occurrence, CHOSEN, FACTORY_KIND,
};
use crate::SPENT;
use std::collections::{BTreeMap, BTreeSet};

const OPEN: &str = "has a Scala expression or implicit call that could not be read";
const LIMIT: &str = "has more Scala source than could be read";

pub(in crate::crypto) fn matches(name: &str) -> bool {
    [".scala", ".sc", ".sbt"]
        .iter()
        .any(|ext| name.ends_with(ext))
}

fn quoted(value: &str) -> Option<&str> {
    if value.len() > 512 || value.contains('\\') {
        return None;
    }
    value.strip_prefix('"')?.strip_suffix('"')
}

fn argument(token: &str, interpolated: bool, binding: Option<(&str, &str)>) -> Option<String> {
    if !interpolated {
        return quoted(token)
            .or_else(|| binding.filter(|(k, _)| *k == token).map(|(_, value)| value))
            .map(str::to_owned);
    }
    let text = quoted(token)?;
    let Some((head, tail)) = text.split_once('$') else {
        return Some(text.to_owned());
    };
    let (key, value) = binding?;
    let rest = if tail.starts_with('{') {
        tail.strip_prefix(&format!("{{{key}}}"))?
    } else {
        let rest = tail.strip_prefix(key)?;
        if rest.starts_with(|c: char| c.is_alphanumeric() || c == '_') {
            return None;
        }
        rest
    };
    (!rest.contains('$')).then(|| format!("{head}{value}{rest}"))
}

#[derive(Default)]
struct Scope<'a> {
    names: BTreeMap<&'a str, String>,
    stars: Vec<String>,
}

pub(super) fn read(into: &mut Cryptography, file: &File) -> Result<(), &'static str> {
    let code = std::str::from_utf8(file.bytes).map_err(|_| OPEN)?;
    let all = tokens(code, file, OPEN, LIMIT, true)?;
    let at = |i| all.get(i).map_or("", |t: &Token| t.text);
    let mut scopes = vec![Scope::default()];
    let mut binding = None;
    let mut bound_line = 0;
    let mut skip = 0;
    for (i, t) in all.iter().enumerate() {
        if i < skip {
            continue;
        }
        let word = t.text;
        if word.len() > 512 {
            continue;
        }
        match word {
            "{" => {
                scopes.push(Scope::default());
                binding = None;
                continue;
            }
            "}" => {
                scopes.pop();
                binding = None;
                continue;
            }
            "macro"
            | "implicit"
            | "given"
            | "reflectiveCalls"
            | "setEnabledProtocols"
            | "setEnabledCipherSuites" => {
                into.missed(file.path, OPEN);
                continue;
            }
            "def" if t.line > bound_line => binding = None,
            "val" => {
                binding = None;
                let value = at(i + 3);
                if at(i + 2) == "="
                    && at(i + 1).len() <= 128
                    && value.len() <= 512
                    && (matches!(at(i + 4), "" | ";" | "}")
                        || all.get(i + 4).is_some_and(|next| next.line > t.line))
                {
                    if let Some(v) =
                        quoted(value).or_else(|| value.parse::<u32>().ok().map(|_| value))
                    {
                        binding = Some((at(i + 1), v));
                        bound_line = t.line;
                    }
                }
                continue;
            }
            _ => {}
        }
        if binding.is_some_and(|(key, _)| word == key) && at(i + 1) == ":" {
            binding = None
        }
        if i > 0 && at(i - 1) == "." {
            continue;
        }
        let importing = word == "import";
        let new = word == "new";
        let start = i + usize::from(importing || new);
        if !at(start).starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
            continue;
        }
        let mut j = start;
        while at(j + 1) == "." && at(j + 2) != "{" {
            if j - start >= 24 || at(j + 2).len() > 128 {
                return Err(LIMIT);
            }
            j += 2;
        }
        if at(start).len() > 256 {
            return Err(LIMIT);
        }
        let path = |end| {
            (start..=end)
                .step_by(2)
                .map(at)
                .collect::<Vec<_>>()
                .join("/")
        };
        if importing {
            let scope = scopes.last_mut().ok_or(OPEN)?;
            let grouped = at(j + 1) == "." && at(j + 2) == "{";
            let prefix = if grouped {
                j += 3;
                format!("{}/", path(j - 3))
            } else if j > start {
                format!("{}/", path(j - 2))
            } else {
                String::new()
            };
            loop {
                file.budget.spend(256 + prefix.len()).ok_or(SPENT)?;
                let class = at(j);
                if class == "reflectiveCalls" {
                    into.missed(file.path, OPEN)
                }
                if class.len() > 128 || class.is_empty() {
                    return Err(OPEN);
                }
                if matches!(class, "_" | "*") {
                    if scope.stars.len() >= 16 {
                        return Err(LIMIT);
                    }
                    scope.stars.push(prefix.clone());
                } else {
                    if at(j + 1) == "as" {
                        j += 2
                    } else if at(j + 1) == "=" && at(j + 2) == ">" {
                        j += 3
                    }
                    if at(j).len() > 128 {
                        return Err(LIMIT);
                    }
                    if at(j) != class {
                        // A selector renamed or excluded before a wildcard is
                        // no longer available under its original name.
                        scope.names.insert(class, String::new());
                    }
                    if at(j) != "_" {
                        scope.names.insert(at(j), format!("{prefix}{class}"));
                    }
                }
                if !grouped || at(j + 1) != "," {
                    break;
                }
                j += 2;
            }
            if grouped && at(j + 1) != "}" {
                return Err(OPEN);
            }
            skip = j + 1 + usize::from(grouped);
            continue;
        }
        if at(j + 1) != "(" || (!new && j == start) {
            continue;
        }
        let method = if new { "<init>" } else { at(j) };
        let end = if new { j } else { j - 2 };
        let owner = path(end);
        file.budget
            .spend(512 + file.path.len() + owner.len())
            .ok_or(SPENT)?;
        let mut found = asks(&owner, method, FACTORY_KIND, 1);
        if end == start {
            for scope in scopes.iter().rev() {
                file.budget.spend(128).ok_or(SPENT)?;
                if let Some(full) = scope.names.get(owner.as_str()) {
                    found = asks(full, method, FACTORY_KIND, 1);
                    break;
                }
                for prefix in &scope.stars {
                    file.budget
                        .spend(128 + prefix.len() + owner.len())
                        .ok_or(SPENT)?;
                    found = asks(&format!("{prefix}{owner}"), method, FACTORY_KIND, 1);
                    if found.is_some() {
                        break;
                    }
                }
                if found.is_some() {
                    break;
                }
            }
        }
        let Some(asked) = found else {
            if method == "getInstance" {
                into.missed(file.path, OPEN)
            }
            continue;
        };
        let interp = at(j + 2) == "s" && at(j + 3).starts_with('"');
        let pos = j + 2 + usize::from(interp);
        let value = matches!(at(pos + 1), "," | ")")
            .then(|| argument(at(pos), interp, binding))
            .flatten();
        let Some(value) = value
            .filter(|v| !super::is_unknown(asked.on, v) || super::names::is_nothing(asked.on, v))
        else {
            into.missed(file.path, CHOSEN);
            continue;
        };
        uses(
            into,
            asked.on,
            &value,
            &BTreeSet::new(),
            &Occurrence {
                evidence: Evidence::Source,
                location: file.path.to_owned(),
                line: Some(t.line),
                symbol: asked.symbol.to_owned(),
                caller: None,
                source: None,
            },
        );
    }
    Ok(())
}
