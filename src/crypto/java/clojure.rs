//! Clojure 1.12 reader forms and direct Java interop. Never load a namespace,
//! expand a macro, resolve a Var or execute a reader tag.
use super::{asks, uses, Cryptography, Evidence, File, Occurrence, CHOSEN, FACTORY_KIND};
use crate::SPENT;
use std::collections::{BTreeMap, BTreeSet};

const OPEN: &str = "has a Clojure form or indirect call that could not be read";
const LIMIT: &str = "has more Clojure source than could be read";
type Read<T> = Result<T, &'static str>;

pub(in crate::crypto) fn matches(name: &str) -> bool {
    name.ends_with(".clj") || name.ends_with(".cljc") || name == "deps.edn"
}

#[derive(Clone, Copy)]
struct Form<'a> {
    text: &'a str,
    line: u32,
    end: usize,
}

// Record the end of a collection once. Quoted, discarded and commented
// forms can then be skipped without rescanning the rest of the program.
fn forms<'a>(mut source: &'a str, mut line: u32, file: &File) -> Read<Vec<Form<'a>>> {
    if source.len() > 4 << 20 {
        return Err(LIMIT);
    }
    file.budget.spend(source.len()).ok_or(SPENT)?;
    let mut out = Vec::<Form>::new();
    let mut stack = Vec::new();
    while !source.is_empty() {
        let first = source.as_bytes()[0];
        let mut keep = true;
        let n = match first {
            b if b.is_ascii_whitespace() || b == b',' => {
                keep = false;
                1
            }
            b';' => {
                keep = false;
                source.find('\n').unwrap_or(source.len())
            }
            b'"' => {
                let mut p = 1;
                loop {
                    match source.as_bytes().get(p).ok_or(OPEN)? {
                        b'"' => break p + 1,
                        b'\\' => p += 2,
                        _ => p += 1,
                    }
                }
            }
            b'(' | b'[' | b'{' => {
                if stack.len() >= 96 {
                    return Err(LIMIT);
                }
                stack.push((first, out.len()));
                1
            }
            b')' | b']' | b'}' => {
                let (open, start) = stack.pop().ok_or(OPEN)?;
                if !matches!((open, first), (b'(', b')') | (b'[', b']') | (b'{', b'}')) {
                    return Err(OPEN);
                }
                keep = false;
                out[start].end = out.len();
                1
            }
            b'#' if source.starts_with("#_") => 2,
            b'#' | b'\\' | b'`' | b'~' => return Err(OPEN),
            b'\'' => 1,
            _ => source
                .find(|c: char| c.is_whitespace() || "()[]{},;\"".contains(c))
                .unwrap_or(source.len()),
        };
        if n == 0 {
            return Err(OPEN);
        }
        let text = &source[..n];
        if keep {
            if out.len() >= 131072 {
                return Err(LIMIT);
            }
            file.budget.spend(96).ok_or(SPENT)?;
            out.push(Form {
                text,
                line,
                end: out.len() + 1,
            });
        }
        line += text.bytes().filter(|b| *b == b'\n').count() as u32;
        source = &source[n..];
    }
    if !stack.is_empty() {
        return Err(OPEN);
    }
    Ok(out)
}

fn literal(word: &str) -> Option<&str> {
    word.strip_prefix('"')?.strip_suffix('"')
}

fn code(into: &mut Cryptography, file: &File, items: &[Form]) -> Read<()> {
    let mut imports = BTreeMap::<&str, String>::new();
    let mut skip = 0;
    for (i, t) in items.iter().enumerate() {
        if i < skip {
            continue;
        }
        if matches!(t.text, "'" | "#_") {
            let next = items.get(i + 1).ok_or(OPEN)?;
            if matches!(next.text, "'" | "#_") {
                return Err(OPEN);
            }
            skip = next.end;
            continue;
        }
        if t.text != "(" || t.end <= i + 1 {
            continue;
        }
        let call = items[i + 1].text;
        if call.len() > 512 {
            return Err(LIMIT);
        }
        let args = &items[i + 2..t.end];
        if matches!(
            call,
            "comment" | "quote" | "clojure.core/comment" | "defproject"
        ) {
            skip = t.end;
            continue;
        }
        if matches!(call, "ns" | "in-ns") {
            imports.clear();
        }
        if matches!(call, "import" | ":import") {
            let mut j = i + 2;
            while j < t.end {
                let part = items[j];
                if part.text.len() > 256 {
                    return Err(LIMIT);
                }
                if matches!(part.text, "[" | "(") {
                    if part.end <= j + 2 {
                        return Err(OPEN);
                    }
                    let prefix = items[j + 1].text;
                    if prefix.len() > 256 {
                        return Err(LIMIT);
                    }
                    for name in &items[j + 2..part.end] {
                        if name.text.len() > 128 {
                            return Err(LIMIT);
                        }
                        file.budget.spend(512).ok_or(SPENT)?;
                        imports.insert(name.text, format!("{}.{}", prefix, name.text));
                    }
                } else if let Some((_, short)) = part.text.rsplit_once('.') {
                    imports.insert(short, part.text.to_owned());
                }
                j = part.end;
            }
            skip = t.end;
            continue;
        }
        if matches!(
            call,
            "defmacro"
                | "clojure.core/defmacro"
                | "eval"
                | "clojure.core/eval"
                | "apply"
                | ".getInstance"
                | ".setEnabledProtocols"
                | ".setEnabledCipherSuites"
                | "set!"
        ) {
            into.missed(file.path, OPEN);
            if matches!(call, "defmacro" | "clojure.core/defmacro") {
                skip = t.end
            }
            continue;
        }
        let (class, method, args) = if call == "." {
            // Clojure 1.12 accepts both (. Class method arg) and
            // (. Class (method arg)). Never infer a class from a receiver.
            let [class, member, rest @ ..] = args else {
                return Err(OPEN);
            };
            if class.text.len() > 256 || member.text.len() > 256 {
                return Err(LIMIT);
            }
            if member.text == "(" {
                let [method, args @ ..] = rest else {
                    return Err(OPEN);
                };
                if member.end != t.end || method.text.len() > 256 {
                    return Err(OPEN);
                }
                (class.text, method.text, args)
            } else {
                (class.text, member.text, rest)
            }
        } else if let Some((class, method)) = call.split_once('/') {
            (class, method, args)
        } else if let Some(class) = call.strip_suffix('.') {
            (class, "<init>", args)
        } else {
            continue;
        };
        file.budget.spend(1024 + file.path.len()).ok_or(SPENT)?;
        let full = imports.get(class).map_or(class, String::as_str);
        let owner = full.replace('.', "/");
        let Some(asked) = asks(&owner, method, FACTORY_KIND, 1) else {
            if call == "." || method == "getInstance" {
                into.missed(file.path, OPEN)
            }
            continue;
        };
        let Some(value) = args.first().and_then(|arg| literal(arg.text)).filter(|v| {
            v.len() <= 512
                && (!super::is_unknown(asked.on, v) || super::names::is_nothing(asked.on, v))
        }) else {
            into.missed(file.path, CHOSEN);
            continue;
        };
        uses(
            into,
            asked.on,
            value,
            &BTreeSet::new(),
            &Occurrence {
                evidence: if into.is_source {
                    Evidence::Source
                } else {
                    Evidence::OwnCall
                },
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

// EDN maps are data. Only descend through :aliases -> alias -> :main-opts.
// Each child carries the index of its next sibling, so skipped coordinates
// and vectors do not need a second walk.
fn pairs(items: &[Form], index: usize) -> Read<Vec<(usize, usize)>> {
    let map = items.get(index).filter(|v| v.text == "{").ok_or(OPEN)?;
    let mut next = index + 1;
    let mut result = Vec::new();
    while next < map.end {
        let value = items[next].end;
        if value >= map.end {
            return Err(OPEN);
        }
        result.push((next, value));
        next = items[value].end;
    }
    Ok(result)
}

pub(super) fn read(into: &mut Cryptography, file: &File) -> Read<()> {
    let text = std::str::from_utf8(file.bytes).map_err(|_| OPEN)?;
    let items = forms(text, 1, file)?;
    if file.name() != "deps.edn" {
        return code(into, file, &items);
    }
    // Only a literal -e/--eval in :main-opts is code. Never read coordinate
    // names, versions, JVM options or arbitrary strings as executable forms.
    if items.iter().any(|v| v.text == "#_") {
        return Err(OPEN);
    }
    for (key, aliases) in pairs(&items, 0)? {
        if items[key].text != ":aliases" {
            continue;
        }
        for (_, alias) in pairs(&items, aliases)? {
            for (key, opts) in pairs(&items, alias)? {
                if items[key].text != ":main-opts" {
                    continue;
                }
                let list = items.get(opts).filter(|v| v.text == "[").ok_or(OPEN)?;
                let mut j = opts + 1;

                while j < list.end {
                    let option = literal(items[j].text).ok_or(OPEN)?;
                    if matches!(option, "-e" | "--eval") {
                        j += 1;
                        if j >= list.end {
                            return Err(OPEN);
                        }
                        let expr = literal(items[j].text).ok_or(OPEN)?;
                        file.budget.spend(expr.len()).ok_or(SPENT)?;
                        let plain = expr.replace("\\\"", "\"");
                        if plain.contains('\\') {
                            return Err(OPEN);
                        }
                        code(into, file, &forms(&plain, items[j].line, file)?)?;
                    } else if matches!(option, "-i" | "--init" | "--report") {
                        j += 1;
                        if j >= list.end || literal(items[j].text).is_none() {
                            return Err(OPEN);
                        }
                    } else if !option.starts_with('-')
                        || matches!(option, "-m" | "--main" | "-r" | "--repl" | "-")
                    {
                        break;
                    } else {
                        return Err(OPEN);
                    }
                    j += 1;
                }
            }
        }
    }
    Ok(())
}
