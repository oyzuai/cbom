//! What the languages of Puppet and Chef have in common: words, texts, lists and
//! resources with settings in them. As in Terraform, what an expression comes to
//! isn't worked out: a value is only known when it is written where it is used.

use super::{
    super::algorithms::size,
    meaning::{
        is_certificate, is_crypto, is_open, is_tls, low, Reader, BROKEN, CHOSEN, KEYED, OPEN,
        OPEN_NAMED, TOO_MUCH,
    },
    names::{self, Algorithms},
    puppet, shell,
    tree::{cut, Thing, Tree},
    Format,
};

#[derive(Clone, Debug, PartialEq)]
pub(super) enum Token {
    Name(String),
    Variable(String),
    /// Whether its line ends are written as `\n`.
    Text(String, bool),
    Mark(char),
    /// More than one letter: `=>`, `==`.
    Sign(&'static str),
    /// The end of a statement, which only Ruby has.
    Line,
}

pub(super) type Tokens<'t> = &'t [(Token, u32)];

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Language {
    Puppet,
    Ruby,
}

const SIGNS: &[&str] = &[
    "<<|", "|>>", "<=>", "===", "||=", "&&=", "=>", "+>", "==", "=~", "!=", "!~", "->", "~>", "<-",
    "<~", "<=", ">=", "<|", "|>", "<<", ">>", "+=", "-=", "&&", "||", "&.", "..",
];

/// A text that begins in the next line, up to the line that has only this word.
struct Waiting {
    /// The token that stands for it.
    at: usize,
    tag: String,
    has_values: bool,
    /// What all of its lines begin with isn't a part of it.
    is_indented: bool,
}

struct Lexer<'t> {
    text: &'t str,
    language: Language,
    at: usize,
    line: u32,
    deep: usize,
    waiting: Vec<Waiting>,
    out: Vec<(Token, u32)>,
}

/// The words of a file. Without `true` they end where it isn't written correctly.
pub(super) fn tokens(
    reader: &mut Reader,
    text: &str,
    language: Language,
) -> Option<Vec<(Token, u32)>> {
    if reader.file.budget.spend(text.len()).is_none() {
        reader.missed("", 1, TOO_MUCH);
        return None;
    }
    let mut lexer = Lexer {
        text,
        language,
        at: 0,
        line: 1,
        deep: 0,
        waiting: Vec::new(),
        out: Vec::new(),
    };
    if lexer.all().is_none() || !lexer.waiting.is_empty() {
        reader.missed("", lexer.line, BROKEN);
    }
    Some(lexer.out)
}

impl<'t> Lexer<'t> {
    fn rest(&self) -> &'t str {
        &self.text[self.at..]
    }

    fn skip(&mut self, length: usize) {
        let skipped = &self.text[self.at..self.at + length];
        self.line += skipped.matches('\n').count() as u32;
        self.at += length;
    }

    fn all(&mut self) -> Option<()> {
        let is_ruby = self.language == Language::Ruby;
        while let Some(letter) = self.rest().chars().next() {
            let rest = self.rest();
            let line = self.line;
            let next = rest[letter.len_utf8()..].chars().next().unwrap_or(' ');
            match letter {
                '\n' => {
                    self.skip(1);
                    if is_ruby && self.deep == 0 && !self.goes_on() {
                        self.out.push((Token::Line, line));
                    }
                    self.waited()?;
                }
                '#' => self.at += rest.find('\n').unwrap_or(rest.len()),
                '=' if is_ruby && rest.starts_with("=begin") && self.begins_line() => {
                    let end = rest.find("\n=end")? + 5;
                    self.skip(end);
                    let rest = self.rest();
                    self.at += rest.find('\n').unwrap_or(rest.len());
                }
                '\\' if next == '\n' => self.skip(2),
                _ if letter.is_whitespace() => self.at += letter.len_utf8(),
                '\'' | '"' => {
                    self.at += 1;
                    let text = self.quoted(letter, letter, letter == '"')?;
                    self.push_text(text, line);
                }
                '`' if is_ruby => {
                    self.at += 1;
                    self.quoted('`', '`', false)?;
                    self.out.push((Token::Mark('`'), line));
                }
                '@' if !is_ruby && next == '(' => self.document_of_puppet()?,
                '<' if is_ruby && self.document_of_ruby() => {}
                '%' if is_ruby && !self.after_value() && self.percent(line)? => {}
                '/' if self.is_pattern(next) => {
                    self.at += 1;
                    let mark = self.quoted('/', '/', false)?;
                    self.out.push((Token::Mark('/'), line));
                    drop(mark);
                }
                '$' if starts_name(next) || next == ':' => {
                    let length = name_length(&rest[1..], self.language);
                    self.at += 1 + length;
                    let name = rest[1..1 + length].to_owned();
                    self.out.push((Token::Variable(name), line));
                }
                '@' if is_ruby && (starts_name(next) || next == '@') => {
                    let start = 1 + usize::from(next == '@');
                    let length = name_length(&rest[start..], self.language);
                    self.at += start + length;
                    let name = rest[start..start + length].to_owned();
                    self.out.push((Token::Variable(name), line));
                }
                // `:sha256`, and not `a ? b : c` or `A::B`.
                ':' if is_ruby && starts_name(next) && !self.is_joined() => {
                    let length = name_length(&rest[1..], self.language);
                    self.at += 1 + length;
                    let name = rest[1..1 + length].to_owned();
                    self.out.push((Token::Text(name, false), line));
                }
                ':' if !is_ruby && rest.starts_with("::") => {
                    let length = name_length(&rest[2..], self.language);
                    self.at += 2 + length;
                    let name = rest[2..2 + length].to_owned();
                    self.out.push((Token::Name(name), line));
                }
                _ if starts_name(letter) || letter.is_ascii_digit() => {
                    let length = name_length(rest, self.language).max(letter.len_utf8());
                    self.at += length;
                    self.out
                        .push((Token::Name(rest[..length].to_owned()), line));
                }
                _ => {
                    match letter {
                        '(' | '[' | '{' => self.deep += 1,
                        ')' | ']' | '}' => self.deep = self.deep.saturating_sub(1),
                        _ => {}
                    }
                    let sign = SIGNS.iter().find(|sign| rest.starts_with(**sign));
                    self.at += sign.map_or(letter.len_utf8(), |sign| sign.len());
                    let token = sign.map_or(Token::Mark(letter), |sign| Token::Sign(sign));
                    self.out.push((token, line));
                }
            }
        }
        if is_ruby {
            self.out.push((Token::Line, self.line));
        }
        Some(())
    }

    fn push_text(&mut self, text: String, line: u32) {
        // A line in it that isn't one in the file was written as `\n`.
        let is_flat = self.line == line && text.contains('\n');
        self.out.push((Token::Text(text, is_flat), line));
    }

    fn begins_line(&self) -> bool {
        self.at == 0 || self.text.as_bytes()[self.at - 1] == b'\n'
    }

    /// Whether this belongs to what stands right before it.
    fn is_joined(&self) -> bool {
        let before = self.at.checked_sub(1).map(|at| self.text.as_bytes()[at]);
        before.is_some_and(|b| b.is_ascii_alphanumeric() || b"_:)]'\"".contains(&b))
    }

    /// Whether the statement goes on in the next line.
    fn goes_on(&self) -> bool {
        match self.out.last() {
            Some((Token::Mark(mark), _)) => {
                !matches!(mark, ')' | ']' | '}' | '`' | '/' | '?' | '|')
            }
            Some((Token::Sign(_) | Token::Line, _)) | None => true,
            _ => false,
        }
    }

    fn after_value(&self) -> bool {
        match self.out.last() {
            Some((Token::Name(name), _)) => !matches!(
                &**name,
                "case"
                    | "node"
                    | "if"
                    | "unless"
                    | "when"
                    | "and"
                    | "or"
                    | "not"
                    | "in"
                    | "default"
            ),
            Some((Token::Mark(mark), _)) => matches!(mark, ')' | ']' | '`' | '/'),
            Some((Token::Variable(_) | Token::Text(..), _)) => true,
            _ => false,
        }
    }

    /// A pattern to search with, and no division.
    fn is_pattern(&self, next: char) -> bool {
        let is_name = matches!(self.out.last(), Some((Token::Name(_), _)));
        // `match /a/`
        let is_given = self.language == Language::Ruby && is_name && !self.is_joined();
        !self.after_value() || is_given && !next.is_whitespace()
    }

    /// `%w(a b)`, `%q(...)`, `%r{...}`. `false` for the rest of a division.
    fn percent(&mut self, line: u32) -> Option<bool> {
        let rest = self.rest();
        let mut letters = rest[1..].chars();
        let first = letters.next().unwrap_or(' ');
        let (kind, begin) = match first.is_ascii_alphabetic() {
            true => (first, letters.next().unwrap_or(' ')),
            false => ('Q', first),
        };
        let end = match begin {
            '(' => ')',
            '[' => ']',
            '{' => '}',
            '<' => '>',
            '|' | '!' | '/' => begin,
            _ => return Some(false),
        };
        if !matches!(kind, 'w' | 'W' | 'i' | 'I' | 'q' | 'Q' | 'r' | 's') {
            return Some(false);
        }
        self.at += 2 + usize::from(first.is_ascii_alphabetic());
        let text = self.quoted(begin, end, matches!(kind, 'W' | 'I' | 'Q'))?;
        match kind {
            'w' | 'W' | 'i' | 'I' => {
                self.out.push((Token::Mark('['), line));
                for word in text.split_whitespace() {
                    self.out.push((Token::Text(word.to_owned(), false), line));
                    self.out.push((Token::Mark(','), line));
                }
                self.out.push((Token::Mark(']'), line));
            }
            'r' => self.out.push((Token::Mark('/'), line)),
            _ => self.push_text(text, line),
        }
        Some(true)
    }

    /// Up to the closing letter, with a mark for each value that is put in.
    fn quoted(&mut self, begin: char, end: char, has_values: bool) -> Option<String> {
        let mut out = String::new();
        let mut deep = 0_usize;
        loop {
            let letter = self.rest().chars().next()?;
            if letter == end && deep == 0 {
                self.at += letter.len_utf8();
                return Some(out);
            }
            if letter == '\\' {
                let next = self.rest()[1..].chars().next()?;
                self.skip(1 + next.len_utf8());
                match next {
                    'n' if has_values => out.push('\n'),
                    't' | 'r' | 's' if has_values => out.push(' '),
                    _ if next == end || next == '\\' || has_values => out.push(next),
                    _ => out.extend(['\\', next]),
                }
                continue;
            }
            if begin != end {
                deep += usize::from(letter == begin);
                deep -= usize::from(letter == end);
            }
            if !(has_values && self.put_in(&mut out)?) {
                out.push(letter);
                self.skip(letter.len_utf8());
            }
        }
    }

    /// `${...}`, `$name` and `#{...}` in a text. `false` when there is none here.
    fn put_in(&mut self, out: &mut String) -> Option<bool> {
        let rest = self.rest();
        let start = match self.language {
            Language::Puppet => "${",
            Language::Ruby => "#{",
        };
        let length = if rest.starts_with(start) {
            closes(rest)? + 1
        } else if self.language == Language::Puppet && rest.starts_with('$') {
            match name_length(&rest[1..], self.language) {
                0 => return Some(false),
                length => 1 + length,
            }
        } else {
            return Some(false);
        };
        out.push(match is_crypto(&rest[..length]) {
            true => OPEN_NAMED,
            false => OPEN,
        });
        self.skip(length);
        Some(true)
    }

    /// `@("END"/L)`
    fn document_of_puppet(&mut self) -> Option<()> {
        let rest = self.rest();
        let end = rest.find([')', '\n'])?;
        let inner = rest[2..end].trim();
        let inner = inner.split('/').next().unwrap_or(inner).trim();
        let (tag, has_values) = match inner.strip_prefix('"') {
            Some(inner) => (inner.split('"').next()?, true),
            None => (inner.split(':').next()?, false),
        };
        self.waiting.push(Waiting {
            at: self.out.len(),
            tag: tag.trim().to_owned(),
            has_values,
            is_indented: false,
        });
        self.out
            .push((Token::Text(String::new(), false), self.line));
        self.at += end + 1;
        Some(())
    }

    /// `<<~END`, `<<-'END'`
    fn document_of_ruby(&mut self) -> bool {
        let Some(rest) = self.rest().strip_prefix("<<") else {
            return false;
        };
        let inner = rest.trim_start_matches(['~', '-']);
        let before = rest.len() - inner.len();
        let quote = inner.chars().next().filter(|c| matches!(c, '\'' | '"'));
        let name = inner.trim_start_matches(['\'', '"']);
        let length = name.bytes().take_while(|b| is_part(*b)).count();
        let is_tag = name.starts_with(|c: char| c.is_ascii_uppercase() || c == '_');
        // `list <<VALUE` could be meant too, but nobody writes it so.
        if before > 1 || !is_tag && quote.is_none() || length == 0 {
            return false;
        }
        self.waiting.push(Waiting {
            at: self.out.len(),
            tag: name[..length].to_owned(),
            has_values: quote != Some('\''),
            is_indented: rest.starts_with('~'),
        });
        self.out
            .push((Token::Text(String::new(), false), self.line));
        self.at += 2 + before + length + 2 * usize::from(quote.is_some());
        self.at = self.at.min(self.text.len());
        true
    }

    /// Reads the texts that begin in this line.
    fn waited(&mut self) -> Option<()> {
        for waiting in std::mem::take(&mut self.waiting) {
            let (start, line) = (self.at, self.line);
            let mut margin = usize::from(waiting.is_indented);
            let end = loop {
                let rest = self.rest();
                if rest.is_empty() {
                    return None;
                }
                let length = rest.find('\n').unwrap_or(rest.len());
                let row = &rest[..length];
                let from = self.at;
                self.skip((length + 1).min(rest.len()));
                // Puppet has `| END`, `|- END` and `- END` besides.
                let mut own = row.trim_start();
                let mut spaces = 0;
                if self.language == Language::Puppet {
                    if let Some(after) = own.strip_prefix('|') {
                        spaces = row.len() - own.len();
                        own = after.trim_start();
                    }
                    own = own.strip_prefix('-').unwrap_or(own).trim_start();
                }
                if own.trim_end() == waiting.tag {
                    margin = margin.max(spaces);
                    break from;
                }
            };
            let body = &self.text[start..end];
            let least = match self.language {
                Language::Ruby if margin > 0 => body
                    .lines()
                    .filter(|row| !row.trim().is_empty())
                    .map(|row| row.len() - row.trim_start().len())
                    .min()
                    .unwrap_or(0),
                _ => margin,
            };
            let mut text = String::new();
            for row in body.lines() {
                let spaces = row.len() - row.trim_start().len();
                text.push_str(&row[spaces.min(least)..]);
                text.push('\n');
            }
            if waiting.has_values {
                text = values_in(&text, self.language)?;
            }
            self.out[waiting.at] = (Token::Text(text, false), line);
        }
        Some(())
    }
}

/// A text with a mark for each value that is put in.
fn values_in(text: &str, language: Language) -> Option<String> {
    let mut lexer = Lexer {
        text,
        language,
        at: 0,
        line: 1,
        deep: 0,
        waiting: Vec::new(),
        out: Vec::new(),
    };
    let mut out = String::new();
    while let Some(letter) = lexer.rest().chars().next() {
        let next = lexer.rest()[letter.len_utf8()..].chars().next();
        if letter == '\\' && matches!(next, Some('$' | '#' | '\\')) {
            out.extend(next);
            lexer.at += 2;
        } else if !lexer.put_in(&mut out)? {
            out.push(letter);
            lexer.at += letter.len_utf8();
        }
    }
    Some(out)
}

fn starts_name(letter: char) -> bool {
    letter.is_alphabetic() || letter == '_'
}

fn is_part(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte >= 0x80
}

/// How long the name is that begins here. Those of Puppet have `::` in them, and
/// those of Ruby can end with `?` or `!`.
fn name_length(text: &str, language: Language) -> usize {
    let bytes = text.as_bytes();
    let mut at = 0;
    loop {
        at += bytes[at..].iter().take_while(|b| is_part(**b)).count();
        let is_joined =
            bytes[at..].starts_with(b"::") && bytes.get(at + 2).is_some_and(|b| is_part(*b));
        if language == Language::Puppet && is_joined {
            at += 2;
            continue;
        }
        let is_marked = matches!(bytes.get(at), Some(b'?' | b'!'));
        let is_marked = is_marked && at > 0 && !matches!(bytes.get(at + 1), Some(b'=' | b'~'));
        return at + usize::from(language == Language::Ruby && is_marked);
    }
}

/// Where the first bracket of a text is closed. There can be texts in it, with
/// more in those.
fn closes(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut open = Vec::new();
    let mut at = text.find('{')?;
    loop {
        let quote = open.last().copied().filter(|last| b"'\"".contains(last));
        let byte = *bytes.get(at)?;
        match quote {
            Some(_) if byte == b'\\' => at += 1,
            Some(quote) if byte == quote => {
                open.pop();
            }
            Some(b'"') if byte == b'{' && matches!(bytes[at - 1], b'$' | b'#') => open.push(b'{'),
            Some(_) => {}
            None => match byte {
                b'\'' | b'"' | b'{' => open.push(byte),
                b'}' => {
                    open.pop();
                    if open.is_empty() {
                        return Some(at);
                    }
                }
                _ => {}
            },
        }
        at += 1;
    }
}

/// A resource while it is read, by the names of its settings.
pub(super) struct Resource<'t> {
    pub kind: String,
    /// What it is called, if that is written there.
    pub title: Option<&'t str>,
    pub line: u32,
    /// Each setting, and where its value begins and ends.
    pub given: Vec<(String, usize, usize)>,
}

/// A command that a resource runs.
struct Command {
    /// The setting that it is in.
    name: &'static str,
    /// As it is written, or word by word.
    text: Result<String, Vec<String>>,
    line: u32,
    is_flat: bool,
    format: Format,
}

enum Own {
    Uses(Algorithms),
    Missed(&'static str),
}

pub(super) enum Stop {
    Broken(u32),
    TooMuch(u32),
}

pub(super) type Read<T> = Result<T, Stop>;

/// How deep functions in functions are read.
const MAX_DEEP: usize = 100;

/// Functions that give back what they are given, only in another form.
const SAME: &[&str] = &[
    "Sensitive",
    "any2array",
    "concat",
    "flatten",
    "join",
    "stdlib::to_json",
    "stdlib::to_yaml",
    "to_json",
    "to_yaml",
    "unique",
    "variables",
];

pub(super) struct Parser<'t> {
    pub tokens: Tokens<'t>,
    /// Where each bracket is closed, by where it is opened.
    ends: Vec<usize>,
    /// How many of the words up to each one are about cryptography.
    named: Vec<usize>,
    pub tree: Tree,
    commands: Vec<Command>,
    own: Vec<(Own, String, u32)>,
    deep: usize,
}

impl<'t> Parser<'t> {
    pub(super) fn new(tokens: Tokens<'t>) -> Self {
        Self {
            tokens,
            ends: ends(tokens),
            named: named(tokens),
            tree: Tree::new(),
            commands: Vec::new(),
            own: Vec::new(),
            deep: 0,
        }
    }

    /// What stands for an expression.
    fn open(&self, at: usize, stop: usize) -> char {
        match self.named[at] < self.named[stop] {
            true => OPEN_NAMED,
            false => OPEN,
        }
    }

    pub(super) fn is(&self, at: usize, mark: char) -> bool {
        matches!(self.tokens.get(at), Some((Token::Mark(own), _)) if *own == mark)
    }

    pub(super) fn is_sign(&self, at: usize, sign: &str) -> bool {
        matches!(self.tokens.get(at), Some((Token::Sign(own), _)) if *own == sign)
    }

    pub(super) fn name(&self, at: usize) -> &'t str {
        match self.tokens.get(at) {
            Some((Token::Name(name), _)) => name,
            _ => "",
        }
    }

    pub(super) fn line(&self, at: usize) -> u32 {
        let last = self.tokens.last();
        self.tokens.get(at).or(last).map_or(1, |(_, line)| *line)
    }

    pub(super) fn close(&self, at: usize) -> Read<usize> {
        match self.ends.get(at) {
            Some(end) if *end > 0 => Ok(*end),
            _ => Err(Stop::Broken(self.line(at))),
        }
    }

    pub(super) fn is_open(&self, at: usize) -> bool {
        matches!(self.tokens.get(at), Some((Token::Mark('(' | '[' | '{'), _)))
    }

    /// Where the first of these marks is, and not in brackets.
    pub(super) fn find(&self, mut at: usize, stop: usize, marks: &[char]) -> Read<usize> {
        while at < stop {
            if let Token::Mark(mark) = &self.tokens[at].0 {
                if marks.contains(mark) {
                    return Ok(at);
                }
            }
            at = match self.is_open(at) {
                true => self.close(at)? + 1,
                false => at + 1,
            };
        }
        Ok(stop)
    }

    /// The single word or text that a value is.
    pub(super) fn plain(&self, at: usize, stop: usize) -> Option<&'t str> {
        match self.tokens.get(at) {
            Some((Token::Name(text) | Token::Text(text, _), _)) if at + 1 == stop => Some(text),
            _ => None,
        }
    }

    /// Reads a value into the settings, by its name in what it is in.
    pub(super) fn value(
        &mut self,
        level: usize,
        name: Option<&str>,
        mut at: usize,
        mut stop: usize,
    ) -> Read<()> {
        // `(value)`
        while at < stop && self.is(at, '(') && self.close(at)? + 1 == stop {
            (at, stop) = (at + 1, stop - 1);
        }
        if at >= stop {
            return Ok(());
        }
        let line = self.line(at);
        if self.deep >= MAX_DEEP {
            return Err(Stop::TooMuch(line));
        }
        let is_whole = |at: usize| self.close(at).map(|end| end + 1 == stop);
        match &self.tokens[at].0 {
            Token::Text(..) => {
                if let Some((text, is_flat)) = self.joined(at, stop) {
                    // A number says something about it: since which version it is there.
                    let is_file = |name: &str| {
                        let low = low(name);
                        is_certificate(&low) || low.ends_with("curve") || low.ends_with("ciphers")
                    };
                    let is_number = text.bytes().all(|b| b.is_ascii_digit() || b == b'.');
                    if is_number && name.is_some_and(is_file) {
                        return Ok(());
                    }
                    return self.add(level, name, text, line, is_flat);
                }
            }
            Token::Name(word) if at + 1 == stop => match &**word {
                "undef" | "nil" => return Ok(()),
                // The name of a type, or of something that has the value.
                word if word.starts_with(|c: char| c.is_uppercase()) => {}
                word if self.is_ruby() && !is_constant(word) => {}
                word => return self.add(level, name, word.to_owned(), line, false),
            },
            Token::Mark('{') if is_whole(at)? => {
                let inner = match name {
                    None => level,
                    name => self.inside(level, name, line)?,
                };
                return self.pairs(inner, at + 1, stop - 1);
            }
            Token::Mark('[') if is_whole(at)? => {
                let inner = self.inside(level, name, line)?;
                return self.items(inner, None, at + 1, stop - 1);
            }
            // What it does is told where it is called.
            Token::Name(function)
                if self.is(at + 1, '(')
                    && is_whole(at + 1)?
                    && !self.is_ruby()
                    && (puppet::is_known(function)
                        || function == "Deferred"
                            && self.plain(at + 2, at + 3).is_some_and(puppet::is_known)) =>
            {
                return Ok(());
            }
            Token::Name(function)
                if SAME.contains(&&**function) && self.is(at + 1, '(') && is_whole(at + 1)? =>
            {
                return self.given(level, name, at + 2, stop - 1);
            }
            _ => {}
        }
        let mark = self.open(at, stop).to_string();
        // Often there is nothing in what is only handed on.
        if let Some(name) = name.filter(|name| is_tls(name) && is_certificate(&low(name))) {
            self.chosen(&cut(name), line);
            return Ok(());
        }
        self.add(level, name, mark, line, false)
    }

    fn is_ruby(&self) -> bool {
        matches!(self.tokens.last(), Some((Token::Line, _)))
    }

    /// What a function or a setting is given: values, or names with theirs.
    pub(super) fn given(
        &mut self,
        level: usize,
        name: Option<&str>,
        at: usize,
        stop: usize,
    ) -> Read<()> {
        self.deep += 1;
        let read = match self.pair(at, self.find(at, stop, &[','])?) {
            Some(_) => {
                let inner = match name {
                    None => level,
                    name => self.inside(level, name, self.line(at))?,
                };
                self.pairs(inner, at, stop)
            }
            None => self.items(level, name, at, stop),
        };
        self.deep -= 1;
        read
    }

    /// Texts beside each other are one: `'a' \ 'b'`, `'a' + 'b'`.
    fn joined(&self, at: usize, stop: usize) -> Option<(String, bool)> {
        const SAME: &[&str] = &["chomp", "freeze", "strip", "to_s", "unwrap"];
        let mut out = String::new();
        let mut is_flat = false;
        let mut at = at;
        while at < stop {
            match &self.tokens[at].0 {
                Token::Text(text, flat) => {
                    out.push_str(text);
                    is_flat |= flat;
                }
                Token::Mark('+') => {}
                Token::Mark('.') if SAME.contains(&self.name(at + 1)) => at += 1,
                _ => return None,
            }
            at += 1;
        }
        Some((out, is_flat))
    }

    pub(super) fn add(
        &mut self,
        level: usize,
        name: Option<&str>,
        value: String,
        line: u32,
        is_flat: bool,
    ) -> Read<()> {
        let added = self.tree.add(level, name, value, line, is_flat);
        added.ok_or(Stop::TooMuch(line))
    }

    pub(super) fn inside(&mut self, level: usize, name: Option<&str>, line: u32) -> Read<usize> {
        self.tree.inside(level, name).ok_or(Stop::TooMuch(line))
    }

    fn items(&mut self, level: usize, name: Option<&str>, mut at: usize, stop: usize) -> Read<()> {
        while at < stop {
            let end = self.find(at, stop, &[','])?;
            match (name, self.is(at, '{')) {
                // Each is a group of its own.
                (None, true) => {
                    let inner = self.inside(level, None, self.line(at))?;
                    self.value(inner, None, at, end)?;
                }
                _ => self.value(level, name, at, end)?,
            }
            at = end + 1;
        }
        Ok(())
    }

    /// `name => value`, `name: value`: the name, and where the value begins.
    pub(super) fn pair(&self, at: usize, stop: usize) -> Option<(&'t str, usize)> {
        let name = match &self.tokens.get(at)?.0 {
            Token::Name(name) | Token::Text(name, _) => name,
            Token::Variable(_) => "?",
            _ => return None,
        };
        let is_set = self.is_sign(at + 1, "=>") || self.is_sign(at + 1, "+>");
        let is_set = is_set || self.is_ruby() && self.is(at + 1, ':');
        (at + 1 < stop && is_set).then_some((name, at + 2))
    }

    fn pairs(&mut self, level: usize, mut at: usize, stop: usize) -> Read<()> {
        while at < stop {
            let end = self.find(at, stop, &[','])?;
            if let Some((name, from)) = self.pair(at, end) {
                self.value(level, Some(name), from, end)?;
            }
            at = end + 1;
        }
        Ok(())
    }

    /// The value of a setting that a resource is given, if it is written there.
    pub(super) fn of(&self, resource: &Resource, names: &[&str]) -> Option<&'t str> {
        let mut given = resource.given.iter();
        let (_, at, stop) = given.find(|(name, ..)| names.contains(&&**name))?;
        self.plain(*at, *stop)
    }

    /// Reads a resource, once all that is set in it is known.
    pub(super) fn resource(&mut self, resource: &Resource) -> Read<()> {
        let line = resource.line;
        let kind = &*resource.kind;
        const GONE: &[&str] = &["absent", "delete", "purged", "remove", "uninstall"];
        let state = self.of(resource, &["ensure", "action"]);
        if state.is_some_and(|state| GONE.contains(&state)) {
            return Ok(());
        }
        let runs = RUNS.iter().find(|(name, ..)| *name == kind);
        // What a command is called can be the command itself.
        let title = resource.title.filter(|_| runs.is_none());
        let is_shown = |title: &&str| {
            title.len() < 200 && !title.contains(|c: char| c.is_whitespace() || is_mark(c))
        };
        let thing = Thing {
            kind: kind.to_owned(),
            name: title.filter(is_shown).unwrap_or_default().to_owned(),
            line,
            skip: self.keys(resource)?,
        };
        let level = self.tree.thing(0, thing).ok_or(Stop::TooMuch(line))?;
        // The language of what is run, and which settings have it.
        let format = runs.and_then(|(_, format, names)| {
            let shell = self.of(resource, &["provider", "interpreter"]);
            let format = match shell.unwrap_or_default() {
                "powershell" | "pwsh" => Format::Powershell,
                "windows" | "cmd" => Format::Batch,
                "ruby" | "python" | "perl" => return None,
                _ => *format,
            };
            Some((format, *names))
        });
        let is_command = matches!(kind, "exec" | "execute");
        let is_given = resource.given.iter().any(|(name, ..)| name == "command");
        if let (Some((format, _)), Some(title), true) =
            (format, resource.title, is_command && !is_given)
        {
            self.commands.push(Command {
                name: "command",
                text: Ok(title.to_owned()),
                line,
                is_flat: false,
                format,
            });
        }
        // The name of what is set can be that of the resource.
        let has = |name: &str| resource.given.iter().any(|(own, ..)| own == name);
        if let Some(title) = title {
            if has("value") && !has("name") && !has("key") && !has("setting") {
                self.add(level, Some("name"), title.to_owned(), line, false)?;
            }
            if (has("content") || has("line")) && !has("path") && !has("target") {
                self.add(level, Some("path"), title.to_owned(), line, false)?;
            }
        }
        for (name, at, stop) in &resource.given {
            if ABOUT.contains(&&**name) {
                continue;
            }
            // Code in another language is a text like others.
            let own = format.filter(|(_, names)| names.contains(&&**name));
            let own = own.map(|(format, _)| format);
            let guard = GUARDS.contains(&&**name).then_some(Format::Shell);
            if let Some(format) = own.or(guard) {
                self.command(*at, *stop, format)?;
                continue;
            }
            // What a file has is in the language that its path says.
            if matches!(&**name, "content" | "line") {
                if let Some((text, is_flat)) = self.joined(*at, *stop) {
                    let path = self.of(resource, &["path", "target"]).or(title);
                    let format = path.and_then(|path| super::format(path, text.as_bytes()));
                    if let Some(format) = format {
                        self.commands.push(Command {
                            name: "content",
                            text: Ok(text),
                            line: self.line(*at),
                            is_flat,
                            format,
                        });
                        continue;
                    }
                }
            }
            let name = match (kind, &**name) {
                // What goes into the file beside it.
                (_, "line") => "content",
                ("concat::fragment", "target") => "path",
                (_, "setting") if has("value") => "name",
                (_, name) => name,
            };
            self.given(level, Some(name), *at, *stop)?;
        }
        Ok(())
    }

    /// A command as one text, or word by word.
    pub(super) fn command(&mut self, at: usize, stop: usize, format: Format) -> Read<()> {
        let line = self.line(at);
        if let Some((text, is_flat)) = self.joined(at, stop) {
            self.commands.push(Command {
                name: "command",
                text: Ok(text),
                line,
                is_flat,
                format,
            });
        } else if self.is(at, '[') && self.close(at)? + 1 == stop {
            return self.listed(at + 1, stop - 1, format);
        }
        Ok(())
    }

    /// A command that is given word by word.
    pub(super) fn words(&mut self, at: usize, stop: usize) -> Read<()> {
        let words = self.list(at, stop)?;
        if !words.is_empty() {
            self.commands.push(Command {
                name: "command",
                text: Err(words),
                line: self.line(at),
                is_flat: false,
                format: Format::Shell,
            });
        }
        Ok(())
    }

    fn list(&self, mut at: usize, stop: usize) -> Read<Vec<String>> {
        let mut words = Vec::new();
        while at < stop {
            let end = self.find(at, stop, &[','])?;
            match self.plain(at, end) {
                Some(word) => words.push(word.to_owned()),
                None if at < end => words.push(self.open(at, end).to_string()),
                None => {}
            }
            at = end + 1;
        }
        Ok(words)
    }

    /// Chef has the words of one command in a list. Puppet has them too, and also
    /// several commands: `unless => ['a b', ['c', 'd']]`.
    fn listed(&mut self, at: usize, stop: usize, format: Format) -> Read<()> {
        let line = self.line(at);
        let words = self.list(at, stop)?;
        let is_one = !words.iter().any(|word| word.contains(' '));
        if self.is_ruby() || is_one && !self.is(at, '[') {
            return self.words(at, stop);
        }
        let mut item = at;
        while item < stop {
            let end = self.find(item, stop, &[','])?;
            match self.is(item, '[') {
                true => self.words(item + 1, end.saturating_sub(1))?,
                false => {
                    if let Some((text, is_flat)) = self.joined(item, end) {
                        self.commands.push(Command {
                            name: "command",
                            text: Ok(text),
                            line,
                            is_flat,
                            format,
                        });
                    }
                }
            }
            item = end + 1;
        }
        Ok(())
    }

    /// Resources that make keys. What they take when nothing is said is what
    /// their own code has. `true` when that is all there is to say.
    fn keys(&mut self, resource: &Resource) -> Read<bool> {
        let kind = &*resource.kind;
        let Some(made) = KEYS.iter().find(|made| made.kind == kind) else {
            return Ok(false);
        };
        let line = resource.line;
        let given = |name: &str| resource.given.iter().find(|(own, ..)| own == name);
        // Its value, or that nothing knows it.
        let value = |name: &str, default: &'static str| match given(name) {
            None => Some(default),
            Some((_, at, stop)) => self.plain(*at, *stop).filter(|value| !is_open(value)),
        };
        let (kind_of_key, bits, curve) = (
            value(made.choice, made.algorithm),
            value(made.size, made.bits),
            value(made.curve_name, made.curve),
        );
        let found = match kind_of_key {
            Some("ec") => curve.and_then(names::algorithms),
            Some(algorithm) => bits.and_then(|bits| {
                let bits = size(bits.parse().ok()?)?;
                let own = names::algorithms(&algorithm.to_ascii_uppercase())?;
                Some(own.iter().map(|own| own.with(Some(bits))).collect())
            }),
            None => None,
        };
        let mut made_here = Vec::new();
        let is_other = made.signs && (given("key_file").is_some() || given("csr_file").is_some());
        let own = match found {
            // It takes the key that is there, of whatever kind.
            _ if is_other => Own::Missed(KEYED),
            Some(algorithms) => Own::Uses(algorithms),
            None => Own::Missed(CHOSEN),
        };
        made_here.push((own, kind.to_owned(), line));
        // The key itself is only encrypted with a password.
        if let Some((name, default)) = made.cipher.filter(|_| given("key_pass").is_some()) {
            let cipher = value(name, default).and_then(names::algorithms);
            let own = cipher.map_or(Own::Missed(CHOSEN), Own::Uses);
            made_here.push((own, format!("{kind}.{name}"), line));
        }
        if made.signs && !is_other {
            made_here.push((Own::Missed(KEYED), kind.to_owned(), line));
        }
        self.own.append(&mut made_here);
        Ok(true)
    }

    /// What a function does by its name.
    pub(super) fn uses(&mut self, algorithms: Option<Algorithms>, shown: &str, line: u32) {
        let own = algorithms.map_or(Own::Missed(KEYED), Own::Uses);
        self.own.push((own, shown.to_owned(), line));
    }

    pub(super) fn chosen(&mut self, shown: &str, line: u32) {
        self.own.push((Own::Missed(CHOSEN), shown.to_owned(), line));
    }

    pub(super) fn tell(self, reader: &mut Reader, read: Read<()>) {
        match read {
            Ok(()) => {}
            Err(Stop::TooMuch(line)) => reader.missed("", line, TOO_MUCH),
            Err(Stop::Broken(line)) => reader.missed("", line, BROKEN),
        }
        self.tree.tell(reader);
        for command in self.commands {
            match command.text {
                Ok(text) => super::embedded(
                    reader,
                    command.name,
                    &text,
                    command.line,
                    command.is_flat,
                    Some(command.format),
                ),
                Err(words) => shell::command(reader, words, command.line),
            }
        }
        for (own, shown, line) in self.own {
            match own {
                Own::Uses(algorithms) => reader.set(&algorithms, &shown, line),
                Own::Missed(reason) => reader.missed(&shown, line, reason),
            }
        }
    }
}

/// What runs commands, in which language, and which settings have them.
const RUNS: &[(&str, Format, &[&str])] = &[
    ("bash", Format::Shell, &["code"]),
    ("batch", Format::Batch, &["code"]),
    ("cron", Format::Shell, &["command"]),
    ("cron::job", Format::Shell, &["command"]),
    ("cron_d", Format::Shell, &["command"]),
    ("csh", Format::Shell, &["code"]),
    (
        "exec",
        Format::Shell,
        &["command", "onlyif", "refresh", "unless"],
    ),
    ("execute", Format::Shell, &["command"]),
    ("ksh", Format::Shell, &["code"]),
    ("powershell_script", Format::Powershell, &["code"]),
    ("script", Format::Shell, &["code"]),
];

/// What says nothing about what is set: how resources hang together, and which
/// hash a file must have.
const ABOUT: &[&str] = &[
    "*",
    "action",
    "alias",
    "audit",
    "before",
    "checksum",
    "checksum_value",
    "creates",
    "ensure",
    "loglevel",
    "noop",
    "notify",
    "require",
    "schedule",
    "stage",
    "subscribe",
    "tag",
];

/// Whether a resource does something of its own without any setting.
pub(super) fn is_whole(kind: &str) -> bool {
    kind == "execute" || KEYS.iter().any(|made| made.kind == kind)
}

/// Commands that decide whether something is done.
const GUARDS: &[&str] = &["not_if", "only_if"];

/// A resource that makes a key, and what it takes by itself.
struct Makes {
    kind: &'static str,
    /// Which setting says what kind of key it is.
    choice: &'static str,
    algorithm: &'static str,
    size: &'static str,
    bits: &'static str,
    curve_name: &'static str,
    curve: &'static str,
    cipher: Option<(&'static str, &'static str)>,
    /// It signs something with it, and no setting says with which hash.
    signs: bool,
}

const fn makes(
    kind: &'static str,
    [choice, algorithm]: [&'static str; 2],
    [size, bits]: [&'static str; 2],
    [curve_name, curve]: [&'static str; 2],
    cipher: Option<(&'static str, &'static str)>,
    signs: bool,
) -> Makes {
    Makes {
        kind,
        choice,
        algorithm,
        size,
        bits,
        curve_name,
        curve,
        cipher,
        signs,
    }
}

const PRIME: &str = "prime256v1";
const DES3: Option<(&str, &str)> = Some(("key_cipher", "des3"));
/// By the code of Puppet's module for OpenSSL and of Chef itself.
const KEYS: &[Makes] = &[
    makes(
        "dhparam",
        ["", "dh"],
        ["size", "512"],
        ["", ""],
        None,
        false,
    ),
    makes(
        "openssl::dhparam",
        ["", "dh"],
        ["size", "2048"],
        ["", ""],
        None,
        false,
    ),
    makes(
        "ssl_pkey",
        ["authentication", "rsa"],
        ["size", "2048"],
        ["curve", "secp384r1"],
        None,
        false,
    ),
    makes(
        "openssl::certificate::x509",
        ["", "rsa"],
        ["key_size", "3072"],
        ["", ""],
        None,
        true,
    ),
    makes(
        "openssl_dhparam",
        ["", "dh"],
        ["key_length", "2048"],
        ["", ""],
        None,
        false,
    ),
    makes(
        "openssl_rsa_private_key",
        ["", "rsa"],
        ["key_length", "2048"],
        ["", ""],
        DES3,
        false,
    ),
    makes(
        "openssl_rsa_key",
        ["", "rsa"],
        ["key_length", "2048"],
        ["", ""],
        DES3,
        false,
    ),
    makes(
        "openssl_ec_private_key",
        ["", "ec"],
        ["", ""],
        ["key_curve", PRIME],
        DES3,
        false,
    ),
    makes(
        "openssl_x509_certificate",
        ["key_type", "rsa"],
        ["key_length", "2048"],
        ["key_curve", PRIME],
        None,
        true,
    ),
    makes(
        "openssl_x509",
        ["key_type", "rsa"],
        ["key_length", "2048"],
        ["key_curve", PRIME],
        None,
        true,
    ),
    makes(
        "openssl_x509_request",
        ["key_type", "ec"],
        ["key_length", "2048"],
        ["key_curve", PRIME],
        None,
        true,
    ),
];

fn is_mark(letter: char) -> bool {
    matches!(letter, OPEN | OPEN_NAMED)
}

/// `true`, `12`, and not the name of something.
fn is_constant(word: &str) -> bool {
    matches!(word, "true" | "false") || word.starts_with(|c: char| c.is_ascii_digit())
}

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

/// Counted once, since an expression can be in many others.
fn named(tokens: Tokens) -> Vec<usize> {
    let is_named = |token: &Token| match token {
        Token::Name(text) | Token::Text(text, _) | Token::Variable(text) => is_crypto(text),
        _ => false,
    };
    let mut count = 0;
    let mut named = vec![0];
    for (token, _) in tokens {
        count += usize::from(is_named(token));
        named.push(count);
    }
    named
}
