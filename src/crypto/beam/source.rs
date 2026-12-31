//! Literal calls in Erlang and Elixir. Share the BEAM operation, TLS and
//! algorithm tables without executing macros or loading modules.
use super::{
    calls::{self, Site},
    format::{Line, Target},
    terms::{Terms, Value},
    Cryptography, File, SPENT,
};
use std::collections::{BTreeMap, BTreeSet};

const OPEN: &str = "has an Erlang or Elixir expression that could not be followed";
const LIMIT: &str = "has more Erlang or Elixir source than could be followed";
type Result<T> = std::result::Result<T, &'static str>;

#[derive(Clone, Copy)]
struct Token<'a> {
    word: &'a str,
    line: u32,
    width: usize,
}
fn at<'a>(t: &[Token<'a>], i: usize) -> &'a str {
    t.get(i).map_or("", |v| v.word)
}
fn word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}
fn interpolation_hint(expression: &str) -> bool {
    [
        ":crypto",
        ":ssl",
        ":public_key",
        "Plug.Crypto",
        "Joken.",
        "Bcrypt.",
        "Argon2.",
        "Finch.",
        "Req.",
        "Mint.",
        ":hackney",
    ]
    .iter()
    .any(|name| expression.contains(name))
}

fn tokens(src: &str, erl: bool) -> Result<(Vec<Token<'_>>, bool)> {
    let mut open = false;
    let bytes = src.as_bytes();
    let mut out: Vec<Token> = Vec::new();
    let mut stack = vec![];
    let (mut n, mut line) = (0, 1);
    while let Some(&b) = bytes.get(n) {
        let start = n;
        n += 1;
        if b.is_ascii_whitespace() {
            line += u32::from(b == b'\n');
            continue;
        }
        if b == if erl { b'%' } else { b'#' } {
            while n < bytes.len() && bytes[n] != b'\n' {
                n += 1;
            }
            continue;
        }
        let row = line;
        // Sigil bodies are data, even when their delimiter is not a quote.
        let sigil = !erl
            && b == b'~'
            && (start == 0 || bytes[start - 1] != b'=')
            && bytes.get(n).is_some_and(u8::is_ascii_alphabetic);
        if sigil || matches!(b, b'"' | b'\'') {
            let interpolate = !erl && (!sigil || bytes[n].is_ascii_lowercase());
            let delimiter = if sigil {
                n += 1;
                let d = *bytes.get(n).ok_or(OPEN)?;
                n += 1;
                d
            } else {
                b
            };
            let close = match delimiter {
                b'(' => b')',
                b'[' => b']',
                b'{' => b'}',
                b'<' => b'>',
                b'/' | b'|' | b'"' | b'\'' => delimiter,
                _ => return Err(OPEN),
            };
            let triple =
                matches!(delimiter, b'"' | b'\'') && bytes.get(n..n + 2) == Some(&[close, close]);
            if triple {
                n += 2;
            }
            let mut interpolation = None;
            let mut depth = 0;
            loop {
                let c = *bytes.get(n).ok_or(OPEN)?;
                n += 1;
                line += u32::from(c == b'\n');
                if c == b'\\' {
                    line += u32::from(bytes.get(n) == Some(&b'\n'));
                    n += 1;
                } else if let Some(first) = interpolation {
                    match c {
                        b'{' => {
                            depth += 1;
                            if depth > 48 {
                                return Err(LIMIT);
                            }
                        }
                        b'}' if depth == 0 => {
                            open |= interpolation_hint(&src[first..n]);
                            interpolation = None;
                        }
                        b'}' => depth -= 1,
                        _ => {}
                    }
                } else if interpolate && c == b'#' && bytes.get(n) == Some(&b'{') {
                    n += 1;
                    interpolation = Some(n);
                } else if c == close && (!triple || bytes.get(n..n + 2) == Some(&[close, close])) {
                    if triple {
                        n += 2;
                    }
                    break;
                }
            }
        } else if word(b) {
            while bytes.get(n).is_some_and(|&c| word(c)) {
                n += 1;
            }
            if !erl && matches!(bytes.get(n), Some(b'!' | b'?')) {
                n += 1;
            }
        } else if matches!(
            (b, bytes.get(n)),
            (b'|', Some(b'>')) | (b'-', Some(b'>')) | (b'<', Some(b'<')) | (b'>', Some(b'>'))
        ) {
            n += 1;
        } else if !b.is_ascii() {
            return Err(OPEN);
        }
        let text = &src[start..n];
        match text {
            "(" | "[" | "{" | "<<" => {
                if stack.len() >= 48 {
                    return Err(LIMIT);
                }
                stack.push(out.len());
            }
            ")" | "]" | "}" | ">>" => {
                let i = stack.pop().ok_or(OPEN)?;
                if !matches!(
                    (out[i].word, text),
                    ("(", ")") | ("[", "]") | ("{", "}") | ("<<", ">>")
                ) {
                    return Err(OPEN);
                }
                out[i].width = out.len() + 1 - i;
            }
            _ => {}
        }
        if out.len() >= 200_000 {
            return Err(LIMIT);
        }
        out.push(Token {
            word: text,
            line: row,
            width: 1,
        });
    }
    if !stack.is_empty() {
        return Err(OPEN);
    }
    Ok((out, open))
}

type Slice<'t, 'a> = &'t [Token<'a>];

fn parts<'t, 'a>(t: Slice<'t, 'a>) -> Result<Vec<Slice<'t, 'a>>> {
    let (mut i, mut start) = (0, 0);
    let mut items = vec![];
    while i < t.len() {
        if t[i].word == "," {
            if items.len() >= 256 {
                return Err(LIMIT);
            }
            items.push(&t[start..i]);
            start = i + 1;
        }
        i += t[i].width;
    }
    if start < t.len() {
        items.push(&t[start..]);
    }
    Ok(items)
}

fn inside<'t, 'a>(t: Slice<'t, 'a>) -> Slice<'t, 'a> {
    &t[1..t[0].width - 1]
}

#[derive(Default, Clone)]
struct Bindings<'a> {
    aliases: BTreeMap<&'a str, String>,
    imports: BTreeMap<(&'a str, usize), String>,
    all: Vec<String>,
    excluded: BTreeSet<(usize, &'a str, usize)>,
    values: BTreeMap<&'a str, Value<'a>>,
}

struct Reader<'a> {
    erl: bool,
    terms: Terms<'a>,
    known: Bindings<'a>,
}

impl<'a> Reader<'a> {
    fn list(&mut self, items: &[Slice<'_, 'a>]) -> Result<Value<'a>> {
        let mut tail = Value::Nil;
        for item in items.iter().rev() {
            let v = self.literal(item)?;
            tail = self.terms.cons(v, tail);
        }
        Ok(tail)
    }

    fn literal(&mut self, t: &[Token<'a>]) -> Result<Value<'a>> {
        let s = at(t, 0);
        if s.is_empty() {
            return Ok(Value::Unknown);
        }
        if !self.erl && at(t, 1) == ":" && s.as_bytes()[0].is_ascii_lowercase() {
            if at(t, 3) == ":" && at(t, 2).as_bytes()[0].is_ascii_lowercase() {
                return Err(OPEN);
            }
            let value = self.literal(&t[2..])?;
            return Ok(self.terms.tuple(Box::new([Value::Atom(s), value])));
        }
        if t[0].width == t.len() && t.len() > 1 {
            let fields = parts(inside(t))?;
            return match s {
                "[" => self.list(&fields),
                "{" => {
                    let mut values = vec![];
                    for field in fields {
                        values.push(self.literal(field)?);
                    }
                    Ok(self.terms.tuple(values.into_boxed_slice()))
                }
                "(" | "<<" if fields.len() == 1 => self.literal(fields[0]),
                _ => Ok(Value::Unknown),
            };
        }
        if t.len() == 2 && matches!((self.erl, s), (true, "?") | (false, "@")) {
            return Ok(self
                .known
                .values
                .get(t[1].word)
                .copied()
                .unwrap_or_default());
        }
        let atom = !self.erl && s == ":" && t.len() == 2;
        let value = if atom {
            t[1].word
        } else if t.len() == 1 {
            s
        } else {
            return Ok(Value::Unknown);
        };
        if value.len() > 1024 || value.contains("\\") || value.contains("#{") {
            return Ok(Value::Unknown);
        }
        if value.starts_with(['\'', '"']) {
            let text = &value[1..value.len() - 1];
            return Ok(if atom || self.erl && value.starts_with('\'') {
                Value::Atom(text)
            } else {
                Value::String(text.as_bytes())
            });
        }
        if let Ok(n) = value.parse() {
            return Ok(Value::Integer(n));
        }
        if atom
            || self.erl && value.as_bytes()[0].is_ascii_lowercase()
            || matches!(value, "true" | "false")
        {
            return Ok(Value::Atom(value));
        }
        Ok(Value::Unknown)
    }

    fn arguments(&mut self, t: &[Token<'a>]) -> Result<Vec<Value<'a>>> {
        let items = parts(t)?;
        let mut args = vec![];
        for (n, item) in items.iter().enumerate() {
            if !self.erl && at(item, 1) == ":" && at(item, 0).as_bytes()[0].is_ascii_lowercase() {
                args.push(self.list(&items[n..])?);
                break;
            }
            args.push(self.literal(item)?);
        }
        Ok(args)
    }

    fn module(&self, t: &[Token<'a>]) -> Result<(String, usize)> {
        let first = at(t, 0);
        if first.len() > 256 {
            return Err(LIMIT);
        }
        if self.erl {
            return Ok((first.to_owned(), 1));
        }
        if first == ":" {
            if at(t, 1).len() > 256 {
                return Err(LIMIT);
            }
            return Ok((at(t, 1).to_owned(), 2));
        }
        let mut path = self
            .known
            .aliases
            .get(first)
            .cloned()
            .unwrap_or_else(|| format!("Elixir.{first}"));
        let mut i = 1;
        while at(t, i) == "."
            && at(t, i + 1)
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_uppercase)
        {
            if path.len() + at(t, i + 1).len() > 256 {
                return Err(LIMIT);
            }
            path.push('.');
            path.push_str(at(t, i + 1));
            i += 2;
        }
        Ok((path, i))
    }

    fn directive(&mut self, t: &[Token<'a>]) -> Result<()> {
        if self.erl {
            let items = parts(inside(&t[1..]))?;
            if let [key, value] = items.as_slice() {
                if at(t, 0) == "define" && key.len() == 1 {
                    let value = self.literal(value)?;
                    self.known.values.insert(key[0].word, value);
                } else if at(t, 0) == "import"
                    && key.len() == 1
                    && key[0].word.len() < 256
                    && at(value, 0) == "["
                {
                    self.only(key[0].word, inside(value))?;
                }
            }
            return Ok(());
        }
        let (module, n) = self.module(&t[1..])?;
        let tail = t.get(1 + n..).unwrap_or_default();
        if t[0].word == "alias" {
            let key = if at(tail, 1) == "as" {
                at(tail, 3)
            } else {
                at(t, n)
            };
            self.known.aliases.insert(key, module);
        } else if at(tail, 0) == "," && at(tail, 1) == "only" && at(tail, 3) == "[" {
            self.only(&module, inside(&tail[3..]))?;
        } else {
            let index = self.known.all.len();
            if at(tail, 0) == "," {
                if at(tail, 1) != "except" || at(tail, 3) != "[" {
                    return if calls::only_makes(&module) {
                        Err(OPEN)
                    } else {
                        Ok(())
                    };
                }
                for pair in parts(inside(&tail[3..]))? {
                    if pair.len() != 3 || pair[1].word != ":" || pair[0].word.len() > 128 {
                        return Err(OPEN);
                    }
                    let arity = pair[2].word.parse().map_err(|_| OPEN)?;
                    self.known.excluded.insert((index, pair[0].word, arity));
                }
            }
            if index >= 32 {
                return Err(LIMIT);
            }
            self.known.all.push(module);
        }
        Ok(())
    }

    fn only(&mut self, module: &str, t: &[Token<'a>]) -> Result<()> {
        for pair in parts(t)? {
            if pair.len() == 3 && matches!(pair[1].word, "/" | ":") {
                if let Ok(arity) = pair[2].word.parse() {
                    self.known
                        .imports
                        .insert((pair[0].word, arity), module.to_owned());
                }
            }
        }
        Ok(())
    }
}

// Only a nearby cryptography name makes a macro or dynamic dispatch relevant.
fn hint(t: &[Token]) -> bool {
    t.iter().take(48).any(|v| {
        v.word.len() <= 128
            && v.word
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphabetic)
            && (v.word.to_ascii_lowercase().contains("crypto")
                || matches!(
                    v.word,
                    "ssl"
                        | "public_key"
                        | "Bcrypt"
                        | "Argon2"
                        | "Joken"
                        | "Finch"
                        | "Req"
                        | "Mint"
                        | "hackney"
                ))
    })
}

pub(in crate::crypto) fn read(into: &mut Cryptography, file: &File) -> Result<()> {
    file.budget.spend(file.bytes.len()).ok_or(SPENT)?;
    let erl = file.path.ends_with(".erl") || file.path.ends_with(".hrl");
    let src = std::str::from_utf8(file.bytes).map_err(|_| OPEN)?;
    let (all, mut open) = tokens(src, erl)?;
    let mut reader = Reader {
        erl,
        terms: Terms::default(),
        known: Bindings::default(),
    };
    let mut module = String::new();
    let mut caller = String::new();
    let mut captures = BTreeMap::new();
    let mut blocks = Vec::new();
    let mut outer = None;
    let mut previous_caller = None;
    let mut copied = 0;
    for (i, token) in all.iter().enumerate() {
        let t = &all[i..];
        let s = token.word;
        let prev = |k| i.checked_sub(k).map_or("", |j| all[j].word);
        file.budget.spend(s.len() + 64).ok_or(SPENT)?;
        if s.len() > 256 {
            continue;
        }
        if erl && prev(1) == "-" && at(t, 1) == "(" {
            match s {
                "module" if at(t, 2).len() <= 128 => module = at(t, 2).to_owned(),
                "define" | "import" => reader.directive(t)?,
                _ => {}
            }
            continue;
        }
        if !erl {
            match s {
                "=" => {
                    captures.remove(prev(1));
                }
                "do" | "fn" if at(t, 1) != ":" && prev(1) != ":" => {
                    if blocks.len() >= 48 {
                        return Err(LIMIT);
                    }
                    let saved = if let Some(outer) = outer.take() {
                        outer
                    } else {
                        let count = reader.known.aliases.len()
                            + reader.known.imports.len()
                            + reader.known.excluded.len()
                            + reader.known.values.len()
                            + reader.known.all.len();
                        copied += count;
                        if copied > 65_536 {
                            return Err(LIMIT);
                        }
                        file.budget
                            .spend(256 * count + module.len() + caller.len())
                            .ok_or(SPENT)?;
                        (
                            reader.known.clone(),
                            module.clone(),
                            previous_caller.take().unwrap_or_else(|| caller.clone()),
                        )
                    };
                    blocks.push(saved);
                }
                "end" if prev(1) != ":" => {
                    if let Some((known, previous, from)) = blocks.pop() {
                        reader.known = known;
                        module = previous;
                        caller = from;
                        captures.clear();
                    }
                }
                "defmodule" if t.len() > 1 => {
                    outer = Some((
                        std::mem::take(&mut reader.known),
                        std::mem::take(&mut module),
                        std::mem::take(&mut caller),
                    ));
                    module = reader.module(&t[1..])?.0;
                    caller.clear();
                    captures.clear();
                    continue;
                }
                "alias" | "import" if t.len() >= 3 => {
                    reader.directive(t)?;
                    continue;
                }
                "@" if t.len() > 2
                    && prev(1) != ":"
                    && t[2].line == token.line
                    && !matches!(at(t, 2), "|>" | "," | ")" | "." | "]" | "}")
                    && (i == 0
                        || all[i - 1].line != token.line
                        || matches!(prev(1), ";" | "do")) =>
                {
                    let width = if at(t, 2) == ":" { 2 } else { t[2].width };
                    if let Some(literal) = t.get(2..2 + width) {
                        let value = reader.literal(literal)?;
                        reader.known.values.insert(t[1].word, value);
                    }
                }
                "use" | "defmacro" | "unquote" | "quote" => {
                    let end = t
                        .iter()
                        .take(48)
                        .take_while(|v| v.line == token.line)
                        .count();
                    open |= hint(&t[..end]);
                }
                "&" if prev(1) == "=" && at(t, 1) == ":" && at(t, 3) == "." && at(t, 5) == "/" => {
                    if let Ok(arity) = at(t, 6).parse::<usize>() {
                        let target = Target {
                            module: at(t, 2),
                            function: at(t, 4),
                            arity,
                        };
                        if calls::relevant(target) {
                            captures.insert(prev(2), target);
                        }
                    }
                }
                _ => {}
            }
        } else if s == "?" && !reader.known.values.contains_key(at(t, 1)) {
            let end = t
                .iter()
                .take(48)
                .take_while(|v| v.line == token.line)
                .count();
            open |= hint(&t[..end]);
        }
        if s != "(" || i == 0 {
            continue;
        }
        let function = prev(1);
        if function.len() > 128 {
            continue;
        }
        let body = inside(t);
        file.budget.spend(body.len() * 16).ok_or(SPENT)?;
        if (erl && at(t, token.width) == "->" && prev(2) != ":")
            || (!erl && matches!(prev(2), "def" | "defp"))
        {
            captures.clear();
            let arity = parts(body)?.len();
            if !erl && at(t, token.width) == "do" {
                previous_caller = Some(std::mem::take(&mut caller));
            }
            caller = format!("{module}:{function}/{arity}");
            continue;
        }
        let mut start = i - 1;
        let mut remote = None;
        if erl && prev(2) == ":" && i >= 3 && prev(3).len() <= 128 {
            start = i - 3;
            remote = Some(prev(3).to_owned());
        } else if !erl && prev(2) == "." && i >= 3 {
            start = i - 3;
            while start >= 2 && all[start - 1].word == "." && i - start < 32 {
                start -= 2;
            }
            if start > 0 && all[start - 1].word == ":" {
                start -= 1;
            }
            if all[start].word == ":" || all[start].word.as_bytes()[0].is_ascii_uppercase() {
                let (path, n) = reader.module(&all[start..i - 2])?;
                if start + n == i - 2 {
                    remote = Some(path);
                }
            }
            if remote.is_none() {
                continue;
            }
        }
        let captured = if function == "." {
            captures.get(prev(2)).copied()
        } else {
            None
        };
        let apply = function == "apply" && remote.is_none();
        if remote.is_none()
            && captured.is_none()
            && !apply
            && reader.known.all.is_empty()
            && reader.known.imports.is_empty()
        {
            continue;
        }
        let mut args = reader.arguments(body)?;
        if !erl && start >= 2 && all[start - 1].word == "|>" {
            let before = if start >= 3 && matches!(all[start - 3].word, ":" | "@") {
                start - 3
            } else {
                start - 2
            };
            args.insert(0, reader.literal(&all[before..start - 1])?);
        }
        let target = if let Some(target) = captured {
            if target.arity != args.len() {
                open = true;
                continue;
            }
            target
        } else if apply {
            let [Value::Atom(m), Value::Atom(f), list] = *args.as_slice() else {
                open |= hint(body);
                continue;
            };
            let Some(params) = reader.terms.list(list, 128, file.budget) else {
                open |= calls::only_makes(m);
                continue;
            };
            let target = Target {
                module: m,
                function: f,
                arity: params.len(),
            };
            args = params;
            target
        } else {
            let target = |module| Target {
                module,
                function,
                arity: args.len(),
            };
            if let Some(path) = remote.as_deref() {
                target(path)
            } else if let Some(path) = reader.known.imports.get(&(function, args.len())) {
                target(path)
            } else {
                let mut matches = reader
                    .known
                    .all
                    .iter()
                    .enumerate()
                    .filter(|(index, path)| {
                        calls::relevant(target(path.as_str()))
                            && !reader
                                .known
                                .excluded
                                .contains(&(*index, function, args.len()))
                    })
                    .map(|(_, path)| path);
                let Some(path) = matches.next() else {
                    continue;
                };
                if matches.next().is_some() {
                    open = true;
                    continue;
                }
                target(path)
            }
        };
        if !calls::relevant(target) {
            continue;
        }
        let mut site = Site {
            into,
            file,
            caller: &caller,
            line: Line {
                number: Some(token.line),
                source: None,
            },
            source: true,
        };
        site.call(
            target,
            |n| args.get(n).copied().unwrap_or_default(),
            &reader.terms,
        )?;
    }
    if reader.terms.limited() {
        return Err(LIMIT);
    }
    if open {
        return Err(OPEN);
    }
    Ok(())
}
