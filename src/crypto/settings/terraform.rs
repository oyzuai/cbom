//! The language of Terraform and OpenTofu, which other tools use too. What an
//! expression comes to isn't worked out: a value is only known when it is
//! written where it is used.

use super::{
    super::Evidence,
    meaning::{is_crypto, Reader, BROKEN, OPEN, OPEN_NAMED, TOO_MUCH},
    names,
    tree::{Thing, Tree},
};
use crate::Budget;

const MAX_NESTING: usize = 128;

#[derive(Debug, PartialEq)]
enum Token {
    Name(String),
    /// Whether its line ends are written as `\n`.
    Text(String, bool),
    Mark(char),
    Line,
}

type Tokens<'t> = &'t [(Token, u32)];

pub(super) fn read(reader: &mut Reader, text: &str) {
    let mut lexer = Lexer {
        text,
        at: 0,
        line: 1,
        out: Vec::new(),
    };
    let whole = lexer.all();
    let (tokens, line) = (lexer.out, lexer.line);
    let mut parser = Parser {
        tree: Tree::new(),
        calls: Vec::new(),
        budget: reader.file.budget,
    };
    // A bracket too many can hide what follows, so it is no small matter.
    let end = parser.body(&tokens, 0, true);
    match (whole, end) {
        (Some(()), Ok(())) => {}
        (_, Err(Stop::Deep(line))) => reader.missed(
            "",
            line,
            "has blocks or expressions nested deeper than is followed",
        ),
        (_, Err(Stop::TooMuch(line))) => reader.missed("", line, TOO_MUCH),
        (_, Err(Stop::Broken(line))) => reader.missed("", line, BROKEN),
        (None, _) => reader.missed("", line, BROKEN),
    }
    for (function, algorithm, line) in parser.calls {
        for algorithm in names::algorithms(algorithm).unwrap_or_default() {
            reader.found(algorithm, None, function, line, Evidence::OwnCall);
        }
    }
    parser.tree.tell(reader);
}

struct Lexer<'t> {
    text: &'t str,
    at: usize,
    line: u32,
    out: Vec<(Token, u32)>,
}

impl Lexer<'_> {
    fn all(&mut self) -> Option<()> {
        while let Some(letter) = self.text[self.at..].chars().next() {
            let rest = &self.text[self.at..];
            let line = self.line;
            let token = match letter {
                '\n' => {
                    self.at += 1;
                    self.line += 1;
                    Token::Line
                }
                '#' => {
                    self.at += rest.find('\n').unwrap_or(rest.len());
                    continue;
                }
                '/' if rest.starts_with("//") => {
                    self.at += rest.find('\n').unwrap_or(rest.len());
                    continue;
                }
                '/' if rest.starts_with("/*") => {
                    let end = rest.find("*/")? + 2;
                    self.line += rest[..end].matches('\n').count() as u32;
                    self.at += end;
                    continue;
                }
                '"' => {
                    self.at += 1;
                    let (text, flat) = self.quoted()?;
                    Token::Text(text, flat)
                }
                '<' if rest.starts_with("<<") && self.is_document() => {
                    let text = self.document()?;
                    // The text begins in the line after.
                    self.out.push((Token::Text(text, false), line + 1));
                    self.out.push((Token::Line, self.line));
                    continue;
                }
                _ if letter.is_alphanumeric() || letter == '_' => {
                    let is_part = |c: char| c.is_alphanumeric() || "_-.".contains(c);
                    let end = rest.find(|c| !is_part(c)).unwrap_or(rest.len());
                    self.at += end;
                    Token::Name(rest[..end].to_owned())
                }
                _ if letter.is_whitespace() => {
                    self.at += letter.len_utf8();
                    continue;
                }
                _ => {
                    self.at += letter.len_utf8();
                    Token::Mark(letter)
                }
            };
            self.out.push((token, line));
        }
        Some(())
    }

    /// Up to the closing quote, with a mark for each value that is put in.
    fn quoted(&mut self) -> Option<(String, bool)> {
        let (mut out, mut flat) = (String::new(), false);
        loop {
            let rest = &self.text[self.at..];
            let at = rest.find(['"', '\\', '$', '%', '\n'])?;
            out.push_str(&rest[..at]);
            self.at += at;
            let rest = &rest[at..];
            match rest.as_bytes()[0] {
                b'"' => {
                    self.at += 1;
                    return Some((out, flat));
                }
                b'\n' => return None,
                b'\\' => {
                    let next = rest[1..].chars().next()?;
                    self.at += 1 + next.len_utf8();
                    flat |= next == 'n';
                    out.push(match next {
                        'n' => '\n',
                        't' | 'r' => ' ',
                        other => other,
                    });
                }
                _ => self.put_in(&mut out)?,
            }
        }
    }

    /// At a `$` or `%`: `${...}` is a value, and `$${` is only text.
    fn put_in(&mut self, out: &mut String) -> Option<()> {
        let rest = &self.text[self.at..];
        let sign = rest.chars().next()?;
        if !rest[1..].starts_with('{') || out.ends_with(sign) {
            out.push(sign);
            self.at += 1;
            return Some(());
        }
        let bytes = rest.as_bytes();
        let (mut deep, mut quoted, mut at) = (0, false, 1);
        loop {
            match bytes.get(at)? {
                b'\\' if quoted => at += 1,
                b'"' => quoted = !quoted,
                b'{' => deep += 1,
                b'}' => {
                    deep -= 1;
                    if deep == 0 {
                        break;
                    }
                }
                b'\n' => self.line += 1,
                _ => {}
            }
            at += 1;
        }
        let inner = &rest[2..at];
        let is_named = self.calls_in(inner);
        out.push(if is_named { OPEN_NAMED } else { OPEN });
        self.at += at + 1;
        Some(())
    }

    /// Functions that are called within a text, and whether it names anything
    /// else that is about cryptography.
    fn calls_in(&mut self, inner: &str) -> bool {
        let mut rest = inner.to_owned();
        for (function, algorithm) in CALLS {
            let mut calls = inner.match_indices(function);
            let is_call = calls.any(|(at, _)| {
                let before = inner[..at].chars().next_back();
                inner[at + function.len()..].starts_with('(')
                    && !before.is_some_and(|c| c.is_alphanumeric() || c == '_')
            });
            if is_call {
                let name = Token::Name(format!("\n{function}\n{algorithm}"));
                self.out.push((name, self.line));
                rest = rest.replace(&format!("{function}("), "(");
            }
        }
        is_crypto(&rest)
    }

    fn is_document(&self) -> bool {
        let rest = self.text[self.at + 2..].trim_start_matches('-');
        rest.starts_with(|c: char| c.is_alphabetic() || c == '_')
    }

    /// `<<EOF` and all lines up to `EOF`.
    fn document(&mut self) -> Option<String> {
        let rest = &self.text[self.at..];
        let head = rest.find('\n')?;
        let end = rest[2..head].trim_start_matches('-').trim();
        let is_indented = rest[2..].starts_with('-');
        self.at += head + 1;
        self.line += 1;
        let mut out = String::new();
        loop {
            let rest = &self.text[self.at..];
            if rest.is_empty() {
                return None;
            }
            let stop = rest.find('\n').unwrap_or(rest.len());
            if rest[..stop].trim() == end {
                self.at += stop;
                return Some(if is_indented { outdented(&out) } else { out });
            }
            // A value that is put in can go over several lines.
            while let Some(at) = self.text[self.at..].find(['$', '%', '\n']) {
                let rest = &self.text[self.at..];
                out.push_str(&rest[..at]);
                self.at += at;
                if rest[at..].starts_with('\n') {
                    break;
                }
                self.put_in(&mut out)?;
            }
            if self.text[self.at..].starts_with('\n') {
                self.at += 1;
                self.line += 1;
                out.push('\n');
            } else {
                return None;
            }
        }
    }
}

/// The lines without the spaces that all of them begin with.
fn outdented(text: &str) -> String {
    let spaces = |line: &str| line.len() - line.trim_start().len();
    let written = text.lines().filter(|line| !line.trim().is_empty());
    let least = written.map(spaces).min().unwrap_or(0);
    let lines = text.lines().map(|line| line.get(least..).unwrap_or(""));
    lines.fold(String::new(), |out, line| out + line + "\n")
}

/// Functions of the language that do cryptography.
const CALLS: &[(&str, &str)] = &[
    ("md5", "MD5"),
    ("filemd5", "MD5"),
    ("sha1", "SHA-1"),
    ("filesha1", "SHA-1"),
    ("uuidv5", "SHA-1"),
    ("sha256", "SHA-256"),
    ("filesha256", "SHA-256"),
    ("base64sha256", "SHA-256"),
    ("filebase64sha256", "SHA-256"),
    ("sha512", "SHA-512"),
    ("filesha512", "SHA-512"),
    ("base64sha512", "SHA-512"),
    ("filebase64sha512", "SHA-512"),
    ("bcrypt", "bcrypt"),
    ("rsadecrypt", "RSA1_5"),
];

/// Functions that give back what they are given, only in another form.
const SAME: &[&str] = &[
    "jsonencode",
    "yamlencode",
    "tolist",
    "toset",
    "tomap",
    "merge",
    "concat",
    "flatten",
    "compact",
    "distinct",
    "sensitive",
    "nonsensitive",
];

enum Stop {
    Broken(u32),
    Deep(u32),
    TooMuch(u32),
}

type Read = Result<(), Stop>;

struct Parser<'b> {
    budget: &'b Budget,
    tree: Tree,
    calls: Vec<(&'static str, &'static str, u32)>,
}

impl Parser<'_> {
    /// Settings and blocks of settings. Those at the top are things.
    fn body(&mut self, mut tokens: Tokens, level: usize, is_top: bool) -> Read {
        while let Some((token, line)) = tokens.first() {
            let line = *line;
            match token {
                Token::Line | Token::Mark(',') => tokens = &tokens[1..],
                Token::Name(call) if call.starts_with('\n') => {
                    self.call(&tokens[..1]);
                    tokens = &tokens[1..];
                }
                Token::Name(name) | Token::Text(name, _) => {
                    let after = tokens[1..]
                        .iter()
                        .position(|(token, _)| !matches!(token, Token::Name(_) | Token::Text(..)));
                    let after = 1 + after.ok_or(Stop::Broken(line))?;
                    match tokens[after].0 {
                        Token::Mark('=' | ':') if after == 1 => {
                            let value = &tokens[after + 1..];
                            let end = self.end(value, false)?;
                            self.value(level, Some(name), &value[..end], line)?;
                            tokens = &value[end..];
                        }
                        Token::Mark('{') => {
                            let end = self.end(&tokens[after..], true)?;
                            let inner = &tokens[after + 1..after + end - 1];
                            self.block(level, &tokens[..after], inner, is_top, line)?;
                            tokens = &tokens[after + end..];
                        }
                        _ => return Err(Stop::Broken(line)),
                    }
                }
                Token::Mark('(') => {
                    // A name that is worked out.
                    let end = self.end(tokens, true)?;
                    let rest = &tokens[end..];
                    let Some((Token::Mark('=' | ':'), _)) = rest.first() else {
                        return Err(Stop::Broken(line));
                    };
                    let stop = self.end(&rest[1..], false)?;
                    let name = open(&tokens[..end]).to_string();
                    self.value(level, Some(&name), &rest[1..1 + stop], line)?;
                    tokens = &rest[1 + stop..];
                }
                Token::Mark(_) => return Err(Stop::Broken(line)),
            }
        }
        Ok(())
    }

    fn block(
        &mut self,
        level: usize,
        head: Tokens,
        inner: Tokens,
        is_top: bool,
        line: u32,
    ) -> Read {
        let words: Vec<&str> = head
            .iter()
            .filter_map(|(token, _)| match token {
                Token::Name(text) | Token::Text(text, _) => Some(text.as_str()),
                _ => None,
            })
            .collect();
        let made = match (is_top, &words[..]) {
            // They set nothing. Where they are used is reported.
            (true, ["variable" | "output", ..]) => return Ok(()),
            (true, ["resource" | "data" | "ephemeral", kind, name]) => {
                let thing = Thing {
                    kind: (*kind).to_owned(),
                    name: (*name).to_owned(),
                    line,
                    skip: false,
                };
                self.tree.thing(level, thing)
            }
            (true, [kind, names @ ..]) => {
                let thing = Thing {
                    kind: (*kind).to_owned(),
                    name: names.join("."),
                    line,
                    skip: false,
                };
                self.tree.thing(level, thing)
            }
            (_, ["dynamic", name]) => self.tree.inside(level, Some(name)),
            (_, ["content"]) => Some(level),
            (_, words) => self.tree.inside(level, words.first().copied()),
        };
        self.body(inner, made.ok_or(Stop::TooMuch(line))?, false)
    }

    /// Pays for looking at some tokens, which is done again for each bracket
    /// around them.
    fn work(&self, count: usize, line: u32) -> Read {
        self.budget.spend(count).ok_or(Stop::TooMuch(line))
    }

    /// How many tokens belong to a value, or to what the first one opens.
    fn end(&self, tokens: Tokens, is_open: bool) -> Result<usize, Stop> {
        let mut deep = 0_usize;
        for (at, (token, line)) in tokens.iter().enumerate() {
            match token {
                Token::Mark('(' | '[' | '{') => {
                    if deep == MAX_NESTING {
                        self.work(at, *line)?;
                        return Err(Stop::Deep(*line));
                    }
                    deep += 1;
                }
                Token::Mark(')' | ']' | '}') if deep == 0 => {
                    self.work(at, *line)?;
                    return if is_open {
                        Err(Stop::Broken(*line))
                    } else {
                        Ok(at)
                    };
                }
                Token::Mark(')' | ']' | '}') => {
                    deep -= 1;
                    if deep == 0 && is_open {
                        self.work(at, *line)?;
                        return Ok(at + 1);
                    }
                }
                Token::Line | Token::Mark(',') if deep == 0 && !is_open => {
                    self.work(at, *line)?;
                    return Ok(at);
                }
                _ => {}
            }
        }
        self.work(tokens.len(), tokens.last().map_or(1, |(_, line)| *line))?;
        match tokens.last() {
            Some((_, line)) if deep > 0 || is_open => Err(Stop::Broken(*line)),
            _ => Ok(tokens.len()),
        }
    }

    fn call(&mut self, tokens: Tokens) {
        for (at, (token, line)) in tokens.iter().enumerate() {
            let Token::Name(name) = token else { continue };
            let known = CALLS.iter().find(|(function, algorithm)| {
                let is_call = matches!(tokens.get(at + 1), Some((Token::Mark('('), _)));
                is_call && function == name || *name == format!("\n{function}\n{algorithm}")
            });
            self.calls
                .extend(known.map(|(function, algorithm)| (*function, *algorithm, *line)));
        }
    }

    fn value(&mut self, level: usize, name: Option<&str>, tokens: Tokens, line: u32) -> Read {
        let full = |made: Option<_>| made.ok_or(Stop::TooMuch(line));
        let is_blank = |token: &Token| match token {
            Token::Line => true,
            Token::Name(name) => name.starts_with('\n'),
            _ => false,
        };
        self.work(tokens.len(), line)?;
        self.call(if name.is_some() { tokens } else { &[] });
        let start = tokens.iter().position(|(token, _)| !is_blank(token));
        let Some(start) = start else { return Ok(()) };
        let end = tokens.iter().rposition(|(token, _)| !is_blank(token));
        let tokens = &tokens[start..=end.unwrap_or(start)];
        let line = tokens[0].1;
        let mut after = tokens[1..].iter().map(|(token, _)| token);
        let first = after.find(|token| !is_blank(token));
        let is_for = matches!(first, Some(Token::Name(word)) if word == "for");
        match &tokens[0].0 {
            Token::Text(text, flat) if tokens.len() == 1 => {
                let added = self.tree.add(level, name, text.clone(), line, *flat);
                return full(added);
            }
            Token::Name(text) if tokens.len() == 1 && is_plain(text) => {
                let added = self.tree.add(level, name, text.clone(), line, false);
                return full(added);
            }
            Token::Mark('[') if !is_for && self.end(tokens, true)? == tokens.len() => {
                let inner = self.tree.inside(level, name).ok_or(Stop::TooMuch(line))?;
                return self.parts(inner, &tokens[1..tokens.len() - 1], line);
            }
            Token::Mark('{') if !is_for && self.end(tokens, true)? == tokens.len() => {
                let inner = self.tree.inside(level, name).ok_or(Stop::TooMuch(line))?;
                return self.body(&tokens[1..tokens.len() - 1], inner, false);
            }
            Token::Name(function)
                if SAME.contains(&function.as_str())
                    && matches!(tokens.get(1), Some((Token::Mark('('), _)))
                    && self.end(&tokens[1..], true)? == tokens.len() - 1 =>
            {
                let mut rest = &tokens[2..tokens.len() - 1];
                while !rest.is_empty() {
                    let end = self.argument(rest)?;
                    self.value(level, name, &rest[..end], line)?;
                    rest = &rest[(end + 1).min(rest.len())..];
                }
                return Ok(());
            }
            _ => {}
        }
        let added = self
            .tree
            .add(level, name, open(tokens).to_string(), line, false);
        full(added)
    }

    fn parts(&mut self, level: usize, mut rest: Tokens, line: u32) -> Read {
        while !rest.is_empty() {
            let end = self.argument(rest)?;
            self.value(level, None, &rest[..end], line)?;
            rest = &rest[(end + 1).min(rest.len())..];
        }
        Ok(())
    }

    /// The same as `end`, where a new line means nothing.
    fn argument(&self, tokens: Tokens) -> Result<usize, Stop> {
        let mut at = 0;
        loop {
            at += self.end(&tokens[at..], false)?;
            match tokens.get(at) {
                Some((Token::Line, _)) => at += 1,
                _ => return Ok(at),
            }
        }
    }
}

/// `true`, `null`, `12`, and not `var.x`.
fn is_plain(text: &str) -> bool {
    matches!(text, "true" | "false" | "null") || text.starts_with(|c: char| c.is_ascii_digit())
}

/// What stands for an expression.
fn open(tokens: Tokens) -> char {
    let is_named = |token: &Token| match token {
        Token::Name(text) => !text.starts_with('\n') && is_crypto(text),
        Token::Text(text, _) => is_crypto(text),
        _ => false,
    };
    match tokens.iter().any(|(token, _)| is_named(token)) {
        true => OPEN_NAMED,
        false => OPEN,
    }
}
