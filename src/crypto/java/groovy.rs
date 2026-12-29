//! Direct Groovy calls (Groovy 4.0, syntax and JDK extensions). Gradle and
//! Jenkins scripts use the same grammar. Only explicit class owners and
//! receivers of known type provide evidence.
use super::{
    asks, commands, keep_command, uses, Cryptography, Evidence, File, Occurrence, CHOSEN,
    CONNECTION, FACTORY_KIND,
};
use crate::SPENT;
use std::collections::{BTreeMap, BTreeSet};

const OPEN: &str = "has a Groovy expression or dynamic dispatch that could not be read";
const LIMIT: &str = "has more Groovy source than could be read";
pub(in crate::crypto) fn matches(name: &str) -> bool {
    name.eq_ignore_ascii_case("jenkinsfile")
        || [".groovy", ".gvy", ".gy", ".gsh", ".gradle"]
            .iter()
            .any(|end| name.ends_with(end))
}

#[derive(Clone, Copy)]
struct Token<'a> {
    text: &'a str,
    line: u32,
}

fn tokens<'a>(source: &'a str, file: &File) -> Result<Vec<Token<'a>>, &'static str> {
    if source.len() > 4 << 20 {
        return Err(LIMIT);
    }
    file.budget.spend(source.len()).ok_or(SPENT)?;
    let mut rest = source;
    let mut line = 1;
    let mut out = Vec::new();
    let mut stack = Vec::new();
    while !rest.is_empty() {
        let start = rest;
        let first = rest.as_bytes()[0];
        let mut keep = true;
        let len = match first {
            b if b.is_ascii_whitespace() => {
                keep = false;
                1
            }
            b'/' if rest.starts_with("//") => {
                keep = false;
                rest.find('\n').unwrap_or(rest.len())
            }
            b'#' if rest.starts_with("#!") => {
                keep = false;
                rest.find('\n').unwrap_or(rest.len())
            }
            b'/' if rest.starts_with("/*") => {
                keep = false;
                rest[2..].find("*/").ok_or(OPEN)? + 4
            }
            // Slashy strings can contain whole programs. Do not scan their contents as code.
            b'/' => return Err(OPEN),
            b'\'' | b'"' => {
                let width = if rest.as_bytes().starts_with(&[first; 3]) {
                    3
                } else {
                    1
                };
                let mut i = width;
                loop {
                    let next = *rest.as_bytes().get(i).ok_or(OPEN)?;
                    if rest.as_bytes()[i..].starts_with(&rest.as_bytes()[..width]) {
                        break i + width;
                    }
                    if width == 1 && next == b'\n' {
                        return Err(OPEN);
                    }
                    i += if next == b'\\' { 2 } else { 1 };
                }
            }
            b'(' | b'[' | b'{' => {
                if stack.len() >= 96 {
                    return Err(LIMIT);
                }
                stack.push(first);
                1
            }
            b')' | b']' | b'}' => {
                if !matches!(
                    (stack.pop(), first),
                    (Some(b'('), b')') | (Some(b'['), b']') | (Some(b'{'), b'}')
                ) {
                    return Err(OPEN);
                }
                1
            }
            b if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$') => rest
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$'))
                .count(),
            _ => rest.chars().next().unwrap().len_utf8(),
        };
        let text = &start[..len];
        rest = &rest[len..];
        if keep {
            if out.len() >= 131072 {
                return Err(LIMIT);
            }
            file.budget.spend(96).ok_or(SPENT)?;
            out.push(Token { text, line });
        }
        line += text.bytes().filter(|b| *b == b'\n').count() as u32;
    }
    if !stack.is_empty() {
        return Err(OPEN);
    }
    Ok(out)
}

fn quoted(token: &str) -> Option<&str> {
    let quote = token.chars().next()?;
    if !matches!(quote, '\'' | '"') || token.len() > 512 || token.contains('\\') {
        return None;
    }
    token.strip_prefix(quote)?.strip_suffix(quote)
}

fn literal(token: &str, last: Option<(&str, &str)>) -> Option<String> {
    if let Some((key, value)) = last {
        if key == token {
            return Some(value.to_owned());
        }
    }
    let text = quoted(token)?;
    if token.starts_with('"') && text.contains('$') {
        let (name, value) = last?;
        let (head, tail) = text.split_once(&format!("${{{name}}}"))?;
        if head.contains('$') || tail.contains('$') {
            return None;
        }
        return Some(format!("{head}{value}{tail}"));
    }
    Some(text.to_owned())
}

pub(super) fn read(into: &mut Cryptography, file: &File) -> Result<(), &'static str> {
    let code = std::str::from_utf8(file.bytes).map_err(|_| OPEN)?;
    let all = tokens(code, file)?;
    let at = |i| all.get(i).map_or("", |t: &Token| t.text);
    let mut imports = BTreeMap::<&str, String>::new();
    let mut stars = Vec::<String>::new();
    let mut current = None;
    let mut last = None;
    let mut class_alias: Option<(&str, String)> = None;
    let mut skip = 0;
    for (i, t) in all.iter().enumerate() {
        if i < skip {
            continue;
        }
        if matches!(t.text, "{" | "}") {
            last = None;
            class_alias = None;
        }
        if t.text == "class" {
            current = Some(at(i + 1));
        }
        // Only the most recent straight-line binding of each kind. A
        // reassignment or a new block invalidates what was known.
        if t.text == "def" && at(i + 2) == "=" {
            let key = at(i + 1);
            let first = i + 3;
            let mut j = first;
            while j - first < 12 && at(j + 1) == "." && at(j + 2).len() <= 128 {
                j += 2;
            }
            let end = matches!(at(j + 1), ";" | "}" | "")
                || all.get(j + 1).is_some_and(|next| next.line > t.line);
            if end && at(first).len() <= 512 {
                if j == first {
                    if let Some(value) = quoted(at(first)).filter(|v| !v.contains('$')) {
                        last = Some((key, value));
                        skip = j + 1;
                        continue;
                    }
                }
                let owner = (first..=j).step_by(2).map(at).collect::<Vec<_>>().join("/");
                if asks(&owner, "getInstance", FACTORY_KIND, 1).is_some() {
                    class_alias = Some((key, owner));
                    skip = j + 1;
                    continue;
                }
            }
        }
        if at(i + 1) == "=" || matches!(at(i + 1), "+" | "-") && at(i + 2) == "=" {
            if last.is_some_and(|(key, _)| key == t.text) {
                last = None;
            }
            if class_alias.as_ref().is_some_and(|(key, _)| *key == t.text) {
                class_alias = None;
            }
        }
        if t.text == "import" {
            let mut j = i + 1;
            if at(j) == "static" {
                j += 1;
            }
            if at(j).len() > 200 {
                return Err(LIMIT);
            }
            let mut name = at(j).to_string();
            while at(j + 1) == "." {
                if name.len() > 200 || at(j + 2).len() > 200 {
                    return Err(LIMIT);
                }
                j += 2;
                name.push('/');
                name.push_str(at(j));
            }
            if name.ends_with("/*") {
                if stars.len() >= 32 {
                    return Err(LIMIT);
                }
                stars.push(name.trim_end_matches('*').to_owned());
            } else {
                let alias = if at(j + 1) == "as" {
                    j += 2;
                    at(j)
                } else {
                    at(j)
                };
                imports.insert(alias, name);
            }
            skip = j + 1;
            continue;
        }
        if t.text == "."
            && (quoted(at(i + 1)).is_some()
                || matches!(at(i + 1), "&" | "with" | "metaClass" | "invokeMethod"))
        {
            into.missed(file.path, OPEN);
        }
        if i > 0 && at(i - 1) == "." {
            continue;
        }
        file.budget.spend(256 + file.path.len()).ok_or(SPENT)?;
        let place = |symbol: &str| Occurrence {
            evidence: Evidence::Source,
            location: file.path.to_owned(),
            line: Some(t.line),
            symbol: symbol.to_owned(),
            caller: None,
            source: None,
        };
        let emit = |into: &mut Cryptography, on: &str, symbol: &str, value: Option<String>| {
            let Some(value) =
                value.filter(|v| !super::is_unknown(on, v) || super::names::is_nothing(on, v))
            else {
                into.missed(file.path, CHOSEN);
                return;
            };
            uses(into, on, &value, &BTreeSet::new(), &place(symbol));
        };
        let word = t.text;
        if word.len() > 512 {
            continue;
        }
        if quoted(word).is_some() && at(i + 1) == "." {
            match (at(i + 2), at(i + 3), at(i + 4)) {
                (method @ ("md5" | "sha256"), "(", ")") => emit(
                    into,
                    "MessageDigest",
                    "EncodingGroovyMethods.digest",
                    Some(method.to_string()),
                ),
                ("digest", "(", _) if at(i + 5) == ")" => emit(
                    into,
                    "MessageDigest",
                    "EncodingGroovyMethods.digest",
                    literal(at(i + 4), None),
                ),
                ("execute", "(", ")") => {
                    if let Some(line) = literal(word, None) {
                        keep_command(
                            into,
                            commands::Command {
                                words: vec![vec![commands::Part::Text(line)]],
                                is_line: true,
                                is_all: true,
                                is_changed: false,
                                from: None,
                                at: place("String.execute"),
                            },
                        );
                    } else {
                        into.missed(file.path, OPEN)
                    }
                }
                ("toURL", "(", ")") if at(i + 5) == "." && at(i + 6) == "text" => {
                    emit(into, CONNECTION, "URL.text", literal(word, None))
                }
                _ => {}
            }
        }
        if word == "new"
            && at(i + 1) == "URL"
            && at(i + 2) == "("
            && at(i + 4) == ")"
            && at(i + 5) == "."
            && at(i + 6) == "text"
        {
            emit(into, CONNECTION, "URL.text", literal(at(i + 3), None));
            continue;
        }
        if !word.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
            continue;
        }
        let mut j = i;
        let mut path = class_alias
            .as_ref()
            .filter(|(key, _)| *key == word)
            .map(|(_, owner)| owner)
            .or_else(|| imports.get(word))
            .cloned()
            .unwrap_or_else(|| word.to_string());
        while at(j + 1) == "."
            && at(j + 2).starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        {
            if path.len() > 512 || at(j + 2).len() > 200 {
                return Err(LIMIT);
            }
            j += 2;
            path.push('/');
            path.push_str(at(j));
        }
        let constructor = i > 0 && at(i - 1) == "new";
        if !constructor && !path.contains('/') {
            continue;
        }
        let (owner, method) = if constructor {
            (path.as_str(), "<init>")
        } else {
            path.rsplit_once('/').unwrap()
        };
        // A receiver from a previous method is not visible here.
        let declaration = || {
            (i.saturating_sub(64)..i)
                .rev()
                .take_while(|&n| at(n) != "}")
                .find(|&n| at(n) == owner)
        };
        if method == "enabledProtocols" && at(j + 1) == "=" {
            let typed = declaration();
            if typed.is_some_and(|n| n > 0 && at(n - 1) == "SSLSocket")
                && at(j + 2) == "["
                && at(j + 4) == "]"
            {
                emit(
                    into,
                    "SSLContext",
                    "SSLSocket.setEnabledProtocols",
                    literal(at(j + 3), None),
                );
            } else {
                into.missed(file.path, OPEN)
            }
            continue;
        }
        if at(j + 1) != "(" {
            continue;
        }
        if matches!(method, "md5" | "sha256") && at(j + 2) == ")" {
            let typed = declaration().is_some_and(|n| n > 0 && at(n - 1) == "String");
            if typed {
                emit(
                    into,
                    "MessageDigest",
                    "EncodingGroovyMethods.digest",
                    Some(method.to_owned()),
                );
            } else {
                into.missed(file.path, OPEN)
            }
            continue;
        }
        let mut asked = asks(owner, method, FACTORY_KIND, 1);
        if asked.is_none() && !owner.contains('/') && current != Some(owner) {
            for prefix in &stars {
                file.budget
                    .spend(owner.len() + prefix.len() + 32)
                    .ok_or(SPENT)?;
                if let Some(found) = asks(&format!("{prefix}{owner}"), method, FACTORY_KIND, 1) {
                    asked = Some(found);
                    break;
                }
            }
        }
        if let Some(asked) = asked {
            let value = matches!(at(j + 3), "," | ")")
                .then(|| literal(at(j + 2), last))
                .flatten();
            emit(into, asked.on, asked.symbol, value);
        } else if method == "getInstance" {
            into.missed(file.path, OPEN)
        }
    }
    Ok(())
}
