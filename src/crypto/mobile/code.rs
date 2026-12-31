//! Words, texts and brackets of Dart and Swift, which write most things alike.

use super::{Language, BROKEN};
use crate::{Budget, SPENT};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Kind {
    Word,
    Number,
    Sign,
    /// A whole text, or a piece of one between two holes.
    Text,
    Open,
    Close,
    /// Around the pieces and holes of a text: `"SHA-$bits"`.
    Pieces,
    /// Around what is put into a text.
    Hole,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Token {
    pub kind: Kind,
    pub start: u32,
    pub end: u32,
    pub line: u32,
    /// The bracket that belongs to this one, or the number of the text.
    pub other: u32,
}

#[derive(Default)]
pub(super) struct Code {
    pub tokens: Vec<Token>,
    pub texts: Vec<String>,
}

/// Each token takes many times what a short one does in the file.
const MAX_TOKENS: usize = 4 << 20;
/// Real code has a tenth of these inside of each other.
const MAX_DEPTH: usize = 10_000;

/// Nobody writes more than a few around a text.
const MAX_HASHES: usize = 64;

/// Longer ones first.
const SIGNS: &[&str] = &[
    "...", "..<", "??=", "=>", "->", "..", "?.", "??", "==", "!=", "<=", "&&", "||", "+=", "::",
];

/// What the scanner is in, with the token where that began.
enum In {
    /// Between brackets, with the one that ends it.
    Bracket(u8, u32),
    /// In a text.
    Text(Quote, u32),
}

/// How a text ends, and what is special in it.
#[derive(Clone, Copy)]
struct Quote {
    sign: u8,
    /// One or three.
    count: usize,
    /// `#"…"#` of Swift.
    hashes: usize,
    is_raw: bool,
}

struct Scanner<'a> {
    bytes: &'a [u8],
    language: Language,
    at: usize,
    line: u32,
    code: Code,
    around: Vec<In>,
}

pub(super) fn read(text: &str, language: Language, budget: &Budget) -> Result<Code, &'static str> {
    let mut scanner = Scanner {
        bytes: text.as_bytes(),
        language,
        at: 0,
        line: 1,
        code: Code::default(),
        around: Vec::new(),
    };
    if text.starts_with("#!") {
        scanner.skip_line();
    }
    loop {
        budget.spend(1).ok_or(SPENT)?;
        if scanner.code.tokens.len() > MAX_TOKENS || scanner.around.len() > MAX_DEPTH {
            return Err(SPENT);
        }
        if let Some(In::Text(quote, start)) = scanner.around.last() {
            let (quote, start) = (*quote, *start);
            scanner.text(quote, start).ok_or(BROKEN)?;
        } else if !scanner.code().ok_or(BROKEN)? {
            return match scanner.around.is_empty() {
                true => Ok(scanner.code),
                false => Err(BROKEN),
            };
        }
    }
}

/// Words of Swift with a value behind them.
const BEFORE_VALUES: &[&[u8]] = &[
    b"await", b"case", b"else", b"guard", b"if", b"in", b"is", b"return", b"switch", b"throw",
    b"try", b"where", b"while", b"yield",
];

/// How long the pattern is that begins here, if one can, and whether it has
/// something in it that would be read in another way if it isn't one.
fn pattern_end(rest: &[u8]) -> Option<(usize, bool)> {
    if matches!(rest.get(1)?, b' ' | b'\t' | b'\n' | b'\r') {
        return None;
    }
    let (mut at, mut depth, mut has_code) = (1, 0_usize, false);
    loop {
        match rest.get(at)? {
            b'\n' | b'\r' => return None,
            b'\\' => at += 1,
            b'/' => break,
            b'(' => depth += 1,
            // `reduce(1, /)`
            b')' => depth = depth.checked_sub(1)?,
            b'"' | b'{' | b'}' | b'`' | b'#' => has_code = true,
            _ => {}
        }
        at += 1;
    }
    let is_apart = matches!(rest[at - 1], b' ' | b'\t');
    (!is_apart).then_some((at + 1, has_code))
}

fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'$' || byte >= 0x80
}

impl Scanner<'_> {
    fn ahead(&self, count: usize) -> u8 {
        self.bytes.get(self.at + count).copied().unwrap_or(0)
    }

    fn starts(&self, with: &[u8]) -> bool {
        self.bytes[self.at..].starts_with(with)
    }

    /// A `\r` alone ends a line as well.
    fn is_line_end(&self, at: usize) -> bool {
        match self.bytes[at] {
            b'\n' => true,
            b'\r' => self.bytes.get(at + 1) != Some(&b'\n'),
            _ => false,
        }
    }

    fn step(&mut self, count: usize) {
        let end = (self.at + count).min(self.bytes.len());
        let lines = (self.at..end).filter(|at| self.is_line_end(*at));
        self.line += lines.count() as u32;
        self.at = end;
    }

    fn skip_line(&mut self) {
        while self.at < self.bytes.len() && !self.is_line_end(self.at) {
            self.at += 1;
        }
    }

    fn push(&mut self, kind: Kind, start: usize, line: u32, other: u32) -> u32 {
        self.code.tokens.push(Token {
            kind,
            start: start as u32,
            end: self.at as u32,
            line,
            other,
        });
        self.code.tokens.len() as u32 - 1
    }

    fn close(&mut self, kind: Kind, start: usize, open: u32) {
        let index = self.push(kind, start, self.line, open);
        self.code.tokens[open as usize].other = index;
    }

    /// One token of code. `false` at the end.
    fn code(&mut self) -> Option<bool> {
        let (start, line, byte) = (self.at, self.line, self.ahead(0));
        if self.at >= self.bytes.len() {
            return Some(false);
        }
        if byte.is_ascii_whitespace() {
            self.step(1);
            return Some(true);
        }
        if self.starts(b"//") {
            self.skip_line();
            return Some(true);
        }
        if self.starts(b"/*") {
            self.comment()?;
            return Some(true);
        }
        if let Some((quote, length)) = self.quote() {
            self.step(length);
            let open = self.push(Kind::Pieces, start, line, 0);
            self.around.push(In::Text(quote, open));
            return Some(true);
        }
        if self.language == Language::Swift && self.pattern()? {
            self.push(Kind::Number, start, line, 0);
            return Some(true);
        }
        match byte {
            b'(' | b'[' | b'{' => {
                self.at += 1;
                let open = self.push(Kind::Open, start, line, 0);
                let end = match byte {
                    b'(' => b')',
                    b'[' => b']',
                    _ => b'}',
                };
                self.around.push(In::Bracket(end, open));
            }
            b')' | b']' | b'}' => {
                let Some(In::Bracket(end, open)) = self.around.pop() else {
                    return None;
                };
                if end != byte {
                    return None;
                }
                let is_hole = self.code.tokens[open as usize].kind == Kind::Hole;
                self.at += 1;
                self.close(if is_hole { Kind::Hole } else { Kind::Close }, start, open);
            }
            b'`' => {
                self.at += 1;
                // Newer Swift allows any text here.
                while !matches!(self.ahead(0), 0 | b'`' | b'\n') {
                    self.at += 1;
                }
                if self.ahead(0) != b'`' || self.at == start + 1 {
                    return None;
                }
                // The name is what is between them.
                self.push(Kind::Word, start + 1, line, 0);
                self.at += 1;
            }
            b'0'..=b'9' => {
                while is_word(self.ahead(0))
                    || self.ahead(0) == b'.' && self.ahead(1).is_ascii_digit()
                {
                    self.at += 1;
                }
                self.push(Kind::Number, start, line, 0);
            }
            _ if is_word(byte) || byte == b'#' && is_word(self.ahead(1)) => {
                self.at += 1;
                while is_word(self.ahead(0)) {
                    self.at += 1;
                }
                self.push(Kind::Word, start, line, 0);
            }
            _ => {
                let long = SIGNS.iter().find(|sign| self.starts(sign.as_bytes()));
                self.at += long.map_or(1, |sign| sign.len());
                self.push(Kind::Sign, start, line, 0);
            }
        }
        Some(true)
    }

    fn comment(&mut self) -> Option<()> {
        let mut depth = 0;
        loop {
            if self.at >= self.bytes.len() {
                return None;
            } else if self.starts(b"/*") {
                depth += 1;
                self.step(2);
            } else if self.starts(b"*/") {
                depth -= 1;
                self.step(2);
                if depth == 0 {
                    return Some(());
                }
            } else {
                self.step(1);
            }
        }
    }

    /// The start of a text, and how long that is.
    fn quote(&self) -> Option<(Quote, usize)> {
        let (mut at, mut hashes, mut is_raw) = (0, 0, false);
        match self.language {
            Language::Dart if self.ahead(0) == b'r' && matches!(self.ahead(1), b'"' | b'\'') => {
                (at, is_raw) = (1, true);
            }
            Language::Dart => {}
            Language::Swift => {
                while self.ahead(at) == b'#' && at < MAX_HASHES {
                    at += 1;
                }
                hashes = at;
            }
        }
        let sign = self.ahead(at);
        if sign != b'"' && (sign != b'\'' || self.language == Language::Swift) {
            return None;
        }
        let is_long = self.ahead(at + 1) == sign && self.ahead(at + 2) == sign;
        let count = if is_long { 3 } else { 1 };
        let quote = Quote {
            sign,
            count,
            hashes,
            is_raw,
        };
        Some((quote, at + count))
    }

    /// `/[a-z"]+/` or `#/…/#` of Swift. `None` if it can't be told whether one
    /// is here, and what a quote in it means then.
    fn pattern(&mut self) -> Option<bool> {
        let rest = &self.bytes[self.at..];
        let hashes = rest.iter().take(MAX_HASHES + 1);
        let hashes = hashes.take_while(|byte| **byte == b'#').count();
        if hashes > MAX_HASHES {
            return None;
        }
        if rest.get(hashes) != Some(&b'/') {
            return Some(false);
        }
        if hashes > 0 {
            // This form can go over many lines.
            let end = [b"/".as_slice(), &rest[..hashes]].concat();
            let mut at = hashes + 1;
            while !rest.get(at..)?.starts_with(&end) {
                at += if *rest.get(at)? == b'\\' { 2 } else { 1 };
            }
            self.step(at + end.len());
            return Some(true);
        }
        let Some((length, has_code)) = pattern_end(rest) else {
            return Some(false);
        };
        let before = self.at.checked_sub(1).map(|at| self.bytes[at]);
        let is_apart = before.is_none_or(|byte| byte.is_ascii_whitespace());
        if self.is_value_next() {
            self.at += length;
            return Some(true);
        }
        // `a /b/ c` is one for newer compilers, and two divisions for others.
        (!is_apart || !has_code).then_some(false)
    }

    /// Whether a value begins behind the last token, and not a sign between two.
    fn is_value_next(&self) -> bool {
        let Some(token) = self.code.tokens.last() else {
            return true;
        };
        let (start, end) = (token.start as usize, token.end as usize);
        match token.kind {
            Kind::Open => true,
            // `text!/2`, and not `!/a/`
            Kind::Sign if matches!(&self.bytes[start..end], b"!" | b"?" | b">") => {
                let before = start.checked_sub(1).map(|at| self.bytes[at]);
                before
                    .is_none_or(|byte| byte.is_ascii_whitespace() || b"([{,;:=!&|".contains(&byte))
            }
            Kind::Sign => &self.bytes[start..end] != b".",
            // A hole begins with the same kind that it ends with.
            Kind::Hole | Kind::Pieces => token.other == 0,
            Kind::Word => BEFORE_VALUES.contains(&&self.bytes[start..end]),
            _ => false,
        }
    }

    /// A piece of a text, up to its end or to a hole in it.
    fn text(&mut self, quote: Quote, open: u32) -> Option<()> {
        let (start, line) = (self.at, self.line);
        let mut out: Vec<u8> = Vec::new();
        let add = |scanner: &mut Self, out: Vec<u8>| {
            let text = String::from_utf8_lossy(&out).into_owned();
            let number = scanner.code.texts.len() as u32;
            scanner.code.texts.push(text);
            scanner.push(Kind::Text, start, line, number);
        };
        let closing = |scanner: &Self| {
            let all = scanner.bytes.get(scanner.at..)?;
            let is_end = all.len() >= quote.count + quote.hashes
                && all[..quote.count].iter().all(|byte| *byte == quote.sign)
                && all[quote.count..][..quote.hashes]
                    .iter()
                    .all(|byte| *byte == b'#');
            is_end.then_some(quote.count + quote.hashes)
        };
        loop {
            if let Some(length) = closing(self) {
                add(self, out);
                let end = self.at;
                self.step(length);
                self.around.pop();
                // One without holes is only itself.
                if self.code.tokens.len() as u32 == open + 2 {
                    let whole = self.code.tokens.pop()?;
                    let first = self.code.tokens.last_mut()?;
                    *first = Token {
                        start: first.start,
                        line: first.line,
                        end: self.at as u32,
                        ..whole
                    };
                } else {
                    self.close(Kind::Pieces, end, open);
                }
                return Some(());
            }
            let byte = self.ahead(0);
            if self.at >= self.bytes.len() || byte == b'\n' && quote.count == 1 {
                return None;
            }
            let is_escape = byte == b'\\'
                && !quote.is_raw
                && self.bytes[self.at + 1..]
                    .iter()
                    .take(quote.hashes)
                    .filter(|byte| **byte == b'#')
                    .count()
                    == quote.hashes;
            let is_hole = match self.language {
                Language::Swift => is_escape && self.ahead(1 + quote.hashes) == b'(',
                Language::Dart => {
                    let after = self.ahead(1);
                    byte == b'$'
                        && !quote.is_raw
                        && (after == b'{' || is_word(after) && !after.is_ascii_digit())
                }
            };
            if is_hole {
                add(self, out);
                self.hole(quote);
                return Some(());
            }
            if is_escape {
                self.step(1 + quote.hashes);
                self.escape(&mut out);
                continue;
            }
            out.push(byte);
            self.step(1);
        }
    }

    fn hole(&mut self, quote: Quote) {
        let (start, line) = (self.at, self.line);
        let end = match self.language {
            Language::Swift => {
                self.step(2 + quote.hashes);
                b')'
            }
            Language::Dart if self.ahead(1) == b'{' => {
                self.step(2);
                b'}'
            }
            Language::Dart => {
                // `$name` has nothing around it.
                self.at += 1;
                let open = self.push(Kind::Hole, start, line, 0);
                let start = self.at;
                while is_word(self.ahead(0)) && self.ahead(0) != b'$' {
                    self.at += 1;
                }
                self.push(Kind::Word, start, line, 0);
                self.close(Kind::Hole, self.at, open);
                return;
            }
        };
        let open = self.push(Kind::Hole, start, line, 0);
        self.around.push(In::Bracket(end, open));
    }

    /// What stands behind the sign for something special.
    fn escape(&mut self, out: &mut Vec<u8>) {
        let byte = self.ahead(0);
        self.step(1);
        match byte {
            b'n' => out.push(b'\n'),
            b't' => out.push(b'\t'),
            b'r' => out.push(b'\r'),
            b'0' if self.language == Language::Swift => out.push(0),
            b'x' | b'u' => {
                let is_long = self.ahead(0) == b'{';
                let most = match (is_long, byte) {
                    (true, _) => {
                        self.at += 1;
                        8
                    }
                    (_, b'x') => 2,
                    _ => 4,
                };
                let mut number = 0_u32;
                for _ in 0..most {
                    let Some(digit) = char::from(self.ahead(0)).to_digit(16) else {
                        break;
                    };
                    number = number << 4 | digit;
                    self.at += 1;
                }
                if is_long && self.ahead(0) == b'}' {
                    self.at += 1;
                }
                let letter = char::from_u32(number).unwrap_or(char::REPLACEMENT_CHARACTER);
                out.extend(letter.to_string().as_bytes());
            }
            // The line goes on in the next.
            b'\n' => {}
            _ => out.push(byte),
        }
    }
}
