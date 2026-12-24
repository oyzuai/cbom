//! Bicep, the language for what is set up at Azure. As in Terraform, what an
//! expression comes to isn't worked out: a value is only known when it is
//! written where it is used.

use super::{
    meaning::{is_crypto, is_open, Reader, BROKEN, OPEN, OPEN_NAMED, TOO_MUCH},
    tree::{Thing, Tree},
};

const REMOTE: &str = "is from another place, which is not read";

#[derive(Clone, Debug, PartialEq)]
enum Token {
    Name(String),
    Text(String),
    Mark(char),
    Line,
}

type Tokens<'t> = &'t [(Token, u32)];

pub(super) fn read(reader: &mut Reader, text: &str) {
    if reader.file.budget.spend(text.len()).is_none() {
        return reader.missed("", 1, TOO_MUCH);
    }
    let mut lexer = Lexer {
        text,
        at: 0,
        line: 1,
        out: Vec::new(),
    };
    let whole = lexer.all();
    let line = lexer.line;
    let tokens = lexer.out;
    let mut parser = Parser {
        ends: ends(&tokens),
        tokens: &tokens,
        tree: Tree::new(),
        files: Vec::new(),
        is_values: reader.file.path.ends_with(".bicepparam"),
    };
    let read = parser.all();
    match (whole, read) {
        (Some(()), Ok(())) => {}
        (_, Err(Stop::TooMuch(line))) => reader.missed("", line, TOO_MUCH),
        (_, Err(Stop::Broken(line))) => reader.missed("", line, BROKEN),
        (None, Ok(())) => reader.missed("", line, BROKEN),
    }
    for (path, line) in &parser.files {
        // `br/public:`, `br:a.azurecr.io/b:v1`, `ts:`
        match path.starts_with("br") && path.contains(':')
            || path.starts_with("ts") && path.contains(':')
        {
            true => reader.missed("module", *line, REMOTE),
            false => reader.includes(path, *line),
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
    fn skip(&mut self, length: usize) {
        let skipped = &self.text[self.at..self.at + length];
        self.line += skipped.matches('\n').count() as u32;
        self.at += length;
    }

    fn all(&mut self) -> Option<()> {
        while let Some(letter) = self.text[self.at..].chars().next() {
            let rest = &self.text[self.at..];
            let line = self.line;
            let token = match letter {
                '\n' => {
                    self.skip(1);
                    Token::Line
                }
                // `#disable-next-line`
                '#' => {
                    self.at += rest.find('\n').unwrap_or(rest.len());
                    continue;
                }
                '/' if rest.starts_with("//") => {
                    self.at += rest.find('\n').unwrap_or(rest.len());
                    continue;
                }
                '/' if rest.starts_with("/*") => {
                    self.skip(rest.find("*/")? + 2);
                    continue;
                }
                '\'' if rest.starts_with("'''") => {
                    let end = 3 + rest[3..].find("'''")?;
                    // More quotes at the end are a part of it.
                    let more = rest[end + 3..].bytes().take_while(|b| *b == b'\'').count();
                    let text = &rest[3..end + more];
                    // It begins in the next line, if the first has nothing.
                    let own = text.strip_prefix('\n').unwrap_or(text);
                    let from = line + u32::from(own.len() != text.len());
                    self.out.push((Token::Text(own.to_owned()), from));
                    self.skip(end + more + 3);
                    continue;
                }
                '\'' => Token::Text(self.quoted()?),
                _ if letter.is_alphanumeric() || letter == '_' => {
                    let is_part = |c: char| c.is_alphanumeric() || c == '_';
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
    fn quoted(&mut self) -> Option<String> {
        self.at += 1;
        let mut out = String::new();
        loop {
            let rest = &self.text[self.at..];
            let at = rest.find(['\'', '\\', '$', '\n'])?;
            out.push_str(&rest[..at]);
            self.at += at;
            let rest = &rest[at..];
            match rest.as_bytes()[0] {
                b'\'' => {
                    self.at += 1;
                    return Some(out);
                }
                b'\n' => return None,
                b'\\' => {
                    let next = rest[1..].chars().next()?;
                    self.at += 1 + next.len_utf8();
                    out.push(match next {
                        'n' => '\n',
                        't' | 'r' => ' ',
                        other => other,
                    });
                }
                _ if rest.starts_with("${") => {
                    let end = put_in(rest)?;
                    let is_named = is_crypto(&rest[2..end]);
                    out.push(if is_named { OPEN_NAMED } else { OPEN });
                    self.skip(end + 1);
                }
                _ => {
                    out.push('$');
                    self.at += 1;
                }
            }
        }
    }
}

/// Where `${...}` is closed. There can be texts in it, with more in those.
fn put_in(text: &str) -> Option<usize> {
    // The bracket of a value, or the quote of a text.
    let mut open = Vec::new();
    let mut at = 1;
    loop {
        let is_text = open.last() == Some(&b'\'');
        match text.as_bytes().get(at)? {
            b'\\' if is_text => at += 1,
            b'\'' if is_text => {
                open.pop();
            }
            b'$' if is_text && text.as_bytes().get(at + 1) == Some(&b'{') => {
                open.push(b'{');
                at += 1;
            }
            _ if is_text => {}
            b'\'' => open.push(b'\''),
            b'{' => open.push(b'{'),
            b'}' => {
                open.pop();
                if open.is_empty() {
                    return Some(at);
                }
            }
            _ => {}
        }
        at += 1;
    }
}

/// Where each bracket is closed, by where it is opened. Nothing for one that
/// isn't, or that another one closes.
fn ends(tokens: Tokens) -> Vec<usize> {
    let mut ends = vec![0; tokens.len()];
    let mut open: Vec<(usize, char)> = Vec::new();
    for (at, (token, _)) in tokens.iter().enumerate() {
        match token {
            Token::Mark('(') => open.push((at, ')')),
            Token::Mark('[') => open.push((at, ']')),
            Token::Mark('{') => open.push((at, '}')),
            Token::Mark(close @ (')' | ']' | '}')) => match open.pop() {
                Some((start, needed)) if needed == *close => ends[start] = at,
                _ => return ends,
            },
            _ => {}
        }
    }
    ends
}

enum Stop {
    Broken(u32),
    TooMuch(u32),
}

type Read<T> = Result<T, Stop>;

struct Parser<'t> {
    tokens: Tokens<'t>,
    ends: Vec<usize>,
    tree: Tree,
    /// Other files that are used, and where.
    files: Vec<(String, u32)>,
    /// A file with the values of parameters.
    is_values: bool,
}

/// Functions that give back what they are given, only in another form.
const SAME: &[&str] = &[
    "any",
    "array",
    "base64",
    "concat",
    "flatten",
    "json",
    "shallowMerge",
    "string",
    "union",
];

/// Those that read a file.
const LOADS: &[&str] = &[
    "loadFileAsBase64",
    "loadJsonContent",
    "loadTextContent",
    "loadYamlContent",
];

impl Parser<'_> {
    fn is(&self, at: usize, mark: char) -> bool {
        matches!(self.tokens.get(at), Some((Token::Mark(own), _)) if *own == mark)
    }

    fn name(&self, at: usize) -> &str {
        match self.tokens.get(at) {
            Some((Token::Name(name), _)) => name,
            _ => "",
        }
    }

    fn text(&self, at: usize) -> Option<&str> {
        match self.tokens.get(at) {
            Some((Token::Text(text), _)) => Some(text),
            _ => None,
        }
    }

    fn line(&self, at: usize) -> u32 {
        let last = self.tokens.last();
        self.tokens.get(at).or(last).map_or(1, |(_, line)| *line)
    }

    fn close(&self, at: usize) -> Read<usize> {
        match self.ends.get(at) {
            Some(end) if *end > 0 => Ok(*end),
            _ => Err(Stop::Broken(self.line(at))),
        }
    }

    /// Where a value ends that begins here: at the end of its line, unless the
    /// next one goes on with it.
    fn end(&self, mut at: usize, stop: usize) -> Read<usize> {
        let goes_on = |token: Option<&(Token, u32)>| {
            matches!(
                token,
                Some((Token::Mark('?' | ':' | '&' | '|' | '=' | '+'), _))
            )
        };
        while at < stop {
            match &self.tokens[at].0 {
                Token::Mark('(' | '[' | '{') => at = self.close(at)?,
                Token::Mark(',') => break,
                Token::Line => {
                    let next = at + self.lines(at, stop);
                    let is_before = at > 0 && goes_on(self.tokens.get(at - 1));
                    if next >= stop || !is_before && !goes_on(self.tokens.get(next)) {
                        break;
                    }
                    at = next;
                    continue;
                }
                _ => {}
            }
            at += 1;
        }
        Ok(at.min(stop))
    }

    /// How many ends of lines follow.
    fn lines(&self, at: usize, stop: usize) -> usize {
        let rest = &self.tokens[at.min(stop)..stop];
        let is_line = |(token, _): &&(Token, u32)| *token == Token::Line;
        rest.iter().take_while(is_line).count()
    }

    fn all(&mut self) -> Read<()> {
        let stop = self.tokens.len();
        let mut at = 0;
        while at < stop {
            let line = self.line(at);
            let end = match &self.tokens[at].0 {
                Token::Line | Token::Mark(',') => at + 1,
                Token::Mark('@') => self.decorator(at, stop)?,
                Token::Name(word) => match word.as_str() {
                    "resource" | "module" => self.resource(0, at, stop)?,
                    "var" | "param" => {
                        let is_kept = word == "var" || self.is_values;
                        // `var name = value`, `param name type = value`
                        let end = self.end(at, stop)?;
                        let set = (at..end).find(|at| self.is(*at, '='));
                        if let Some(set) = set.filter(|_| is_kept) {
                            let thing = Thing {
                                kind: word.clone(),
                                name: String::new(),
                                line,
                                skip: false,
                            };
                            let level = self.tree.thing(0, thing).ok_or(Stop::TooMuch(line))?;
                            let name = self.name(at + 1).to_owned();
                            self.value(level, Some(&name), set + 1, end)?;
                        }
                        end
                    }
                    // `output`, `type`, `func`, `metadata`, `targetScope`
                    _ => self.end(at, stop)?,
                },
                Token::Text(_) | Token::Mark(_) => return Err(Stop::Broken(line)),
            };
            at = end.max(at + 1);
        }
        Ok(())
    }

    /// `@description('...')`, `@sys.secure()`
    fn decorator(&self, at: usize, stop: usize) -> Read<usize> {
        let mut at = at + 1;
        while at < stop && (!self.name(at).is_empty() || self.is(at, '.')) {
            at += 1;
        }
        match self.is(at, '(') {
            true => Ok(self.close(at)? + 1),
            false => Ok(at),
        }
    }

    /// `resource name 'type@version' = {...}`, also with `if (...)` or for each
    /// of a list.
    fn resource(&mut self, up: usize, at: usize, stop: usize) -> Read<usize> {
        let line = self.line(at);
        let end = self.end(at, stop)?;
        let broken = || Stop::Broken(line);
        let is_module = self.name(at) == "module";
        let name = self.name(at + 1).to_owned();
        let kind = self.text(at + 2).ok_or_else(broken)?.to_owned();
        let set = (at + 3..end)
            .find(|at| self.is(*at, '='))
            .ok_or_else(broken)?;
        if is_module {
            self.files.push((kind.clone(), line));
        }
        let kind = match is_module {
            true => "module",
            false => kind.split('@').next().unwrap_or_default(),
        };
        let thing = Thing {
            kind: kind.to_owned(),
            name,
            line,
            // It was made elsewhere, and is only asked for here.
            skip: (at + 3..set).any(|at| self.name(at) == "existing"),
        };
        let level = self.tree.thing(up, thing).ok_or(Stop::TooMuch(line))?;
        self.value(level, None, set + 1, end)?;
        Ok(end)
    }

    /// What is in `{...}`.
    fn body(&mut self, level: usize, mut at: usize, stop: usize) -> Read<()> {
        while at < stop {
            let line = self.line(at);
            let end = match &self.tokens[at].0 {
                Token::Line | Token::Mark(',') => at + 1,
                Token::Mark('@') => self.decorator(at, stop)?,
                // `...other`
                Token::Mark('.') => {
                    while self.is(at, '.') {
                        at += 1;
                    }
                    let end = self.end(at, stop)?;
                    self.value(level, None, at, end)?;
                    end
                }
                Token::Name(word) if word == "resource" && !self.is(at + 1, ':') => {
                    self.resource(level, at, stop)?
                }
                Token::Name(name) | Token::Text(name) if self.is(at + 1, ':') => {
                    let end = self.end(at + 2, stop)?;
                    let name = name.clone();
                    self.value(level, Some(&name), at + 2, end)?;
                    end
                }
                _ => return Err(Stop::Broken(line)),
            };
            at = end.max(at + 1);
        }
        Ok(())
    }

    fn value(&mut self, level: usize, name: Option<&str>, at: usize, stop: usize) -> Read<()> {
        // Lines without anything, before and after it.
        let mut at = at + self.lines(at, stop);
        // `if (condition) {...}`
        while at < stop && self.name(at) == "if" && self.is(at + 1, '(') {
            at = self.close(at + 1)? + 1;
            at += self.lines(at, stop);
        }
        let rest = &self.tokens[at.min(stop)..stop];
        let is_line = |(token, _): &&(Token, u32)| *token == Token::Line;
        let stop = stop - rest.iter().rev().take_while(is_line).count();
        if at >= stop {
            return Ok(());
        }
        let line = self.line(at);
        let full = |made: Option<()>| made.ok_or(Stop::TooMuch(line));
        let is_alone = at + 1 == stop;
        let is_whole = |at: usize| self.close(at).map(|end| end + 1 == stop);
        match &self.tokens[at].0 {
            Token::Text(text) if is_alone => {
                return full(self.tree.add(level, name, text.clone(), line, false));
            }
            Token::Name(word) if is_alone && is_plain(word) => {
                return full(self.tree.add(level, name, word.clone(), line, false));
            }
            Token::Mark('{') if is_whole(at)? => {
                let inner = match name {
                    None => level,
                    name => self.tree.inside(level, name).ok_or(Stop::TooMuch(line))?,
                };
                return self.body(inner, at + 1, stop - 1);
            }
            Token::Mark('[') if is_whole(at)? => {
                let inner = self.tree.inside(level, name).ok_or(Stop::TooMuch(line))?;
                return self.items(inner, at + 1, stop - 1);
            }
            Token::Mark('(') if is_whole(at)? => return self.value(level, name, at + 1, stop - 1),
            Token::Name(function) if self.is(at + 1, '(') && is_whole(at + 1)? => {
                if LOADS.contains(&function.as_str()) {
                    if let Some(path) = self.text(at + 2) {
                        self.files.push((path.to_owned(), line));
                        return Ok(());
                    }
                }
                if SAME.contains(&function.as_str()) {
                    return self.parts(level, name, at + 2, stop - 1);
                }
            }
            _ => {}
        }
        let mark = open(&self.tokens[at..stop]).to_string();
        full(self.tree.add(level, name, mark, line, false))
    }

    /// What a list has in it.
    fn items(&mut self, level: usize, at: usize, stop: usize) -> Read<()> {
        let first = at + self.lines(at, stop);
        if self.name(first) == "for" {
            // `[for (name, index) in list: value]`
            let mut at = first;
            while at < stop && !self.is(at, ':') {
                at = match self.is(at, '(') || self.is(at, '[') || self.is(at, '{') {
                    true => self.close(at)? + 1,
                    false => at + 1,
                };
            }
            return self.value(level, None, at + 1, stop);
        }
        self.parts(level, None, at, stop)
    }

    fn parts(&mut self, level: usize, name: Option<&str>, mut at: usize, stop: usize) -> Read<()> {
        while at < stop {
            if matches!(self.tokens[at].0, Token::Line | Token::Mark(',')) {
                at += 1;
                continue;
            }
            while self.is(at, '.') {
                at += 1;
            }
            let end = self.end(at, stop)?;
            match (name, self.is(at, '{')) {
                // Each is a group of its own.
                (None, true) => {
                    let line = self.line(at);
                    let inner = self.tree.inside(level, None).ok_or(Stop::TooMuch(line))?;
                    self.value(inner, None, at, end)?;
                }
                _ => self.value(level, name, at, end)?,
            }
            at = end.max(at + 1);
        }
        Ok(())
    }
}

/// `true`, `null`, `12`, and not the name of something.
fn is_plain(text: &str) -> bool {
    matches!(text, "true" | "false" | "null") || text.starts_with(|c: char| c.is_ascii_digit())
}

/// What stands for an expression.
fn open(tokens: Tokens) -> char {
    let is_named = |token: &Token| match token {
        Token::Name(text) | Token::Text(text) => {
            is_crypto(text) || is_open(text) && text.contains(OPEN_NAMED)
        }
        _ => false,
    };
    match tokens.iter().any(|(token, _)| is_named(token)) {
        true => OPEN_NAMED,
        false => OPEN,
    }
}
