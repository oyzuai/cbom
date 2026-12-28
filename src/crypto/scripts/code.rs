//! The words, texts and brackets of a script, which is far less than its grammar
//! and needs no recursion that a hostile file could exhaust. Each language has a
//! scanner of its own that writes the same kinds of tokens. Whatever can't be
//! told apart, or brackets that don't fit together, make the whole file one that
//! wasn't read.

use super::Language;
use crate::{Budget, SPENT};
use std::collections::BTreeSet;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Kind {
    Name,
    /// With the sign in front: `$x`, `@x`.
    Variable,
    Text,
    Number,
    /// A pattern to search with.
    Pattern,
    Open,
    Close,
    Sign,
    /// The end of a line that ends a statement.
    End,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Token {
    pub kind: Kind,
    /// Something was between it and the one before.
    pub spaced: bool,
    pub start: u32,
    pub end: u32,
    /// The bracket on the other side.
    pub pair: u32,
    /// Which of the texts it is.
    pub text: u32,
}

pub(super) const NONE: u32 = u32::MAX;
/// In place of the number of a text: brackets around the parts of one.
pub(super) const PARTS: u32 = u32::MAX - 1;
/// Stands for each part of a text that isn't known.
pub(super) const HOLE: char = '\0';

/// More than any real file has, which keeps everything about it in memory.
const MAX_BYTES: usize = 64 << 20;
const MAX_TOKENS: usize = 12_000_000;
/// The longest text that could be the name of anything.
const MAX_TEXT: usize = 300;

pub(super) const LARGE: &str = "is a script that is too large to be read";

pub(super) struct Code {
    pub tokens: Vec<Token>,
    pub texts: Vec<String>,
    pub missed: BTreeSet<&'static str>,
    /// Where the page around the code is.
    pub page: Vec<(usize, usize)>,
}

/// Where a text with values in it ends.
#[derive(Clone, Copy, Debug)]
pub(super) enum Stop {
    /// At this letter, unless this other one began a pair of them in it.
    Quote { end: u8, begin: u8, depth: u32 },
    /// At this place, and the code goes on at the other.
    Place(usize, usize),
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Frame {
    /// By the letter that closes it, and whether it is a value and no block.
    Bracket(u8, bool),
    Parts(Stop),
    /// Code in a text.
    Value,
    /// Code up to this place, which goes on at the other.
    Until(usize, usize),
}

pub(super) struct Scanner<'a> {
    pub language: Language,
    /// The code is in a page or template.
    pub is_page: bool,
    pub page: Vec<(usize, usize)>,
    pub bytes: &'a [u8],
    pub budget: &'a Budget,
    pub at: usize,
    pub tokens: Vec<Token>,
    pub texts: Vec<String>,
    pub missed: BTreeSet<&'static str>,
    pub frames: Vec<(Frame, u32)>,
    /// Whether what stands before is a value, so that `/` divides it.
    pub after_value: bool,
    /// Where the last token ended.
    behind: usize,
    /// Texts that begin on the next line: the word that ends each, whether it can
    /// be indented, and whether there are values in it.
    /// The last is the token that stands for them.
    pub waiting: Vec<(Vec<u8>, bool, bool, usize)>,
    /// `?` that still wait for their `:`.
    pub choices: u32,
}

pub(super) fn read<'a>(
    bytes: &'a [u8],
    language: Language,
    is_page: bool,
    budget: &'a Budget,
) -> Result<Code, &'static str> {
    if bytes.len() > MAX_BYTES {
        return Err(LARGE);
    }
    let mut scanner = Scanner {
        language,
        is_page,
        page: Vec::new(),
        bytes,
        budget,
        at: 0,
        tokens: Vec::new(),
        texts: Vec::new(),
        missed: BTreeSet::new(),
        frames: Vec::new(),
        after_value: false,
        behind: 0,
        waiting: Vec::new(),
        choices: 0,
    };
    let damaged = language.damaged();
    if bytes.starts_with(b"\xef\xbb\xbf") {
        scanner.at = 3;
    }
    if scanner.rest().starts_with(b"#!") {
        scanner.line();
    }
    match language {
        Language::Php if is_page => scanner.page_of_php(),
        Language::Ruby if is_page => scanner.page_of_ruby(),
        _ => {}
    }
    while scanner.at < bytes.len() {
        if scanner.tokens.len() > MAX_TOKENS {
            return Err(LARGE);
        }
        let start = scanner.at;
        let read = match scanner.frames.last() {
            Some((Frame::Parts(stop), _)) => {
                let stop = *stop;
                scanner.parts(stop)
            }
            Some((Frame::Until(end, next), _)) if scanner.at >= *end => {
                let (is_end, next) = (scanner.at == *end, *next);
                let closed = scanner.close(0).filter(|()| is_end);
                scanner.at = next;
                scanner.behind = next;
                closed
            }
            _ => match language {
                Language::Php => scanner.php(),
                Language::Ruby => scanner.ruby(),
                Language::Perl => scanner.perl(),
                Language::Lua => scanner.lua(),
            },
        };
        if budget.is_spent() {
            return Err(SPENT);
        }
        read.ok_or(damaged)?;
        // An empty text that ends where it begins takes nothing.
        budget
            .spend(scanner.at.abs_diff(start).max(1))
            .ok_or(SPENT)?;
    }
    if !scanner.frames.is_empty() || !scanner.waiting.is_empty() {
        return Err(damaged);
    }
    Ok(Code {
        tokens: scanner.tokens,
        texts: scanner.texts,
        missed: scanner.missed,
        page: scanner.page,
    })
}

pub(super) fn is_name(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte >= 0x80
}

pub(super) fn starts_name(byte: u8) -> bool {
    is_name(byte) && !byte.is_ascii_digit()
}

impl<'a> Scanner<'a> {
    pub fn rest(&self) -> &'a [u8] {
        self.bytes.get(self.at..).unwrap_or_default()
    }

    /// The byte so many places on, or zero behind the end.
    pub fn peek(&self, ahead: usize) -> u8 {
        self.bytes.get(self.at + ahead).copied().unwrap_or(0)
    }

    pub fn begins_line(&self) -> bool {
        self.at == 0 || self.bytes[self.at - 1] == b'\n'
    }

    pub fn is_spaced(&self) -> bool {
        self.at > self.behind || self.at == 0
    }

    pub fn written(&self, token: &Token) -> &'a [u8] {
        &self.bytes[token.start as usize..token.end as usize]
    }

    /// The last token as it is written.
    pub fn last(&self) -> &'a [u8] {
        self.tokens.last().map_or(b"", |last| self.written(last))
    }

    pub fn last_kind(&self) -> Option<Kind> {
        self.tokens.last().map(|last| last.kind)
    }

    /// Adds what was read from `start` to where the scanner is now.
    pub fn push(&mut self, kind: Kind, start: usize) {
        self.at = self.at.min(self.bytes.len());
        self.tokens.push(Token {
            kind,
            spaced: start > self.behind || start == 0,
            start: start as u32,
            end: self.at as u32,
            pair: 0,
            text: NONE,
        });
        self.behind = self.at;
        self.after_value = !matches!(kind, Kind::Open | Kind::Sign | Kind::End);
    }

    /// A text whose value is known, or that is none that could name anything.
    pub fn push_text(&mut self, start: usize, text: Option<String>) {
        self.push(Kind::Text, start);
        if let (Some(text), Some(last)) = (text, self.tokens.last_mut()) {
            last.text = self.texts.len() as u32;
            self.texts.push(text);
        }
    }

    pub fn sign(&mut self, length: usize) {
        let start = self.at;
        self.at += length;
        self.push(Kind::Sign, start);
    }

    /// Something that ends a statement without being written.
    pub fn end(&mut self) {
        if !matches!(self.last_kind(), None | Some(Kind::End)) {
            self.push(Kind::End, self.at);
        }
        self.after_value = false;
        self.choices = 0;
    }

    pub fn open(&mut self, frame: Frame, length: usize) {
        let start = self.at;
        self.at += length;
        self.frames.push((frame, self.tokens.len() as u32));
        self.push(Kind::Open, start);
        if let (Frame::Parts(_), Some(last)) = (frame, self.tokens.last_mut()) {
            last.text = PARTS;
        }
    }

    /// The end of what began last.
    pub fn close(&mut self, length: usize) -> Option<()> {
        let (frame, open) = self.frames.pop()?;
        let start = self.at;
        self.at += length;
        let own = self.tokens.len() as u32;
        self.push(Kind::Close, start);
        self.tokens[own as usize].pair = open;
        self.tokens[open as usize].pair = own;
        self.after_value = !matches!(frame, Frame::Bracket(_, false) | Frame::Value);
        Some(())
    }

    /// Any of `([{` and `)]}`.
    pub fn bracket(&mut self, is_value: bool) -> Option<()> {
        let byte = self.peek(0);
        let end = match byte {
            b'(' => b')',
            b'[' => b']',
            b'{' => b'}',
            _ => {
                return match self.frames.last()?.0 {
                    Frame::Bracket(end, _) if end == byte => self.close(1),
                    Frame::Value if byte == b'}' => self.close(1),
                    _ => None,
                }
            }
        };
        self.open(Frame::Bracket(end, is_value), 1);
        Some(())
    }

    /// To the end of the line, and not over it.
    pub fn line(&mut self) {
        let end = self.rest().iter().position(|byte| *byte == b'\n');
        self.at = end.map_or(self.bytes.len(), |end| self.at + end);
    }

    pub fn find(&self, wanted: &[u8]) -> Option<usize> {
        let first = *wanted.first()?;
        let rest = self.rest();
        let mut from = 0;
        while let Some(at) = rest.get(from..)?.iter().position(|byte| *byte == first) {
            if rest[from + at..].starts_with(wanted) {
                return Some(self.at + from + at);
            }
            from += at + 1;
        }
        None
    }

    /// A name, whose first letter was looked at.
    pub fn word(&mut self) -> &'a [u8] {
        let start = self.at;
        while is_name(self.peek(0)) && self.at < self.bytes.len() {
            self.at += 1;
        }
        &self.bytes[start..self.at]
    }

    pub fn number(&mut self) {
        let start = self.at;
        let mut whole = true;
        while self.at < self.bytes.len() {
            let byte = self.peek(0);
            let is_hex = self.bytes[start..self.at].len() > 1 && self.bytes[start + 1] | 32 == b'x';
            let is_signed = matches!(byte, b'+' | b'-')
                && self.at > start
                && !is_hex
                && self.bytes[self.at - 1] | 32 == b'e';
            if byte == b'.' && whole && self.peek(1).is_ascii_digit() {
                whole = false;
            } else if !is_signed && !byte.is_ascii_alphanumeric() && byte != b'_' {
                break;
            }
            self.at += 1;
        }
        self.push(Kind::Number, start);
    }

    /// The longest of these signs that is here, or a single letter.
    pub fn any_sign(&mut self, signs: &[&[u8]]) -> Option<()> {
        let rest = self.rest();
        let known = signs.iter().find(|sign| rest.starts_with(sign));
        let length = known.map_or(1, |sign| sign.len());
        if !rest.first()?.is_ascii_graphic() {
            return None;
        }
        self.sign(length);
        Some(())
    }

    /// Where a text ends that begins behind the next letter. A backslash hides
    /// the letter behind it.
    pub fn quote_end(&self, from: usize, begin: u8, end: u8) -> Option<usize> {
        let (mut at, mut depth) = (from, 0_u32);
        loop {
            let Some(&byte) = self.bytes.get(at) else {
                // The next one could look as far.
                self.budget.spend(at - from);
                return None;
            };
            if byte == b'\\' {
                at += 1;
            } else if byte == end {
                if depth == 0 {
                    return Some(at);
                }
                depth -= 1;
            } else if byte == begin {
                depth += 1;
            }
            at += 1;
        }
    }

    /// A text that has no values in it, between two letters.
    pub fn plain(&mut self, start: usize, begin: u8, end: u8) -> Option<()> {
        let from = self.at;
        let to = self.quote_end(from, begin, end)?;
        self.at = to + 1;
        let raw = &self.bytes[from..to];
        self.push_text(start, unescaped(raw, false));
        Some(())
    }

    /// The part of a text up to the next value in it, or its end.
    fn parts(&mut self, stop: Stop) -> Option<()> {
        let start = self.at;
        let (mut at, mut stop) = (start, stop);
        let value = loop {
            if let Stop::Place(end, _) = stop {
                if at >= end {
                    at = end;
                    break None;
                }
            }
            let byte = *self.bytes.get(at)?;
            if byte == b'\\' {
                at += 2;
                continue;
            }
            if let Stop::Quote { end, begin, depth } = &mut stop {
                if byte == *end {
                    if *depth == 0 {
                        break None;
                    }
                    *depth -= 1;
                } else if byte == *begin {
                    *depth += 1;
                }
            }
            if matches!(byte, b'#' | b'$' | b'@' | b'{') {
                let rest = &self.bytes[at..];
                let found = match self.language {
                    Language::Ruby => ruby_value(rest),
                    Language::Perl => perl_value(rest),
                    _ => php_value(rest),
                };
                if found.is_some() {
                    break found;
                }
            }
            at += 1;
        };
        if let Some((Frame::Parts(kept), _)) = self.frames.last_mut() {
            *kept = stop;
        }
        if at > start {
            self.at = at;
            let text = unescaped(&self.bytes[start..at], true);
            self.push_text(start, text);
        }
        match (value, stop) {
            // The bracket is one of the code.
            (Some(Inside::Code(length)), _) => {
                self.open(Frame::Value, length);
            }
            (Some(Inside::Variable(length)), _) => {
                let start = self.at;
                self.at += length;
                self.push(Kind::Variable, start);
            }
            (Some(Inside::Part(length)), _) => {
                let start = self.at;
                self.at += length;
                self.push_text(start, Some(HOLE.to_string()));
            }
            (None, Stop::Quote { .. }) => self.close(1)?,
            (None, Stop::Place(_, next)) => {
                self.close(0)?;
                self.at = next;
                self.behind = next;
                self.after_value = false;
                if !self.waiting.is_empty() {
                    self.waited()?;
                }
            }
        }
        Some(())
    }

    /// A text of whole lines up to one that has only this word on it. `None` if
    /// there is no such line.
    pub fn lines(&self, from: usize, word: &[u8], is_indented: bool) -> Option<(usize, usize)> {
        let mut at = from;
        while at < self.bytes.len() {
            let rest = &self.bytes[at..];
            let end = rest.iter().position(|byte| *byte == b'\n');
            let end = end.unwrap_or(rest.len());
            let line = rest[..end].strip_suffix(b"\r").unwrap_or(&rest[..end]);
            let line = if is_indented {
                line.trim_ascii_start()
            } else {
                line
            };
            if line == word {
                return Some((at, (at + end + 1).min(self.bytes.len())));
            }
            self.budget.spend(end + 1)?;
            at += end + 1;
        }
        None
    }

    /// The texts that waited for this line to begin.
    pub fn waited(&mut self) -> Option<()> {
        if self.waiting.is_empty() {
            return None;
        }
        let mut waiting = std::mem::take(&mut self.waiting).into_iter();
        for (word, is_indented, has_values, token) in waiting.by_ref() {
            let (end, next) = self.lines(self.at, &word, is_indented)?;
            if has_values {
                self.tokens[token].pair = self.tokens.len() as u32;
                self.open(Frame::Parts(Stop::Place(end, next)), 0);
                break;
            }
            let text = String::from_utf8_lossy(&self.bytes[self.at..end]);
            self.tokens[token].text = self.texts.len() as u32;
            self.texts.push(text.replace(HOLE, "\u{fffd}"));
            self.at = next;
            self.behind = next;
        }
        self.waiting = waiting.collect();
        Some(())
    }
}

/// What a text has at this place.
#[derive(Clone, Copy)]
enum Inside {
    /// Code, behind so many letters.
    Code(usize),
    Variable(usize),
    /// Something of a variable, which isn't followed.
    Part(usize),
}

fn ruby_value(rest: &[u8]) -> Option<Inside> {
    match rest {
        [b'#', b'{', ..] => Some(Inside::Code(2)),
        [b'#', b'@' | b'$', next, ..] if starts_name(*next) || *next == b'@' => {
            Some(Inside::Part(1))
        }
        _ => None,
    }
}

fn length(rest: &[u8]) -> usize {
    rest.iter().take_while(|byte| is_name(**byte)).count()
}

fn php_value(rest: &[u8]) -> Option<Inside> {
    match rest {
        [b'{', b'$', ..] => Some(Inside::Code(1)),
        [b'$', b'{', ..] => Some(Inside::Code(2)),
        [b'$', next, ..] if starts_name(*next) => {
            let name = 1 + length(&rest[1..]);
            let after = &rest[name..];
            let is_part = after.starts_with(b"[")
                || (after.starts_with(b"->") || after.starts_with(b"?->"))
                    && after
                        .iter()
                        .find(|b| !b"?->".contains(b))
                        .copied()
                        .is_some_and(starts_name);
            Some(if is_part {
                Inside::Part(name)
            } else {
                Inside::Variable(name)
            })
        }
        _ => None,
    }
}

fn perl_value(rest: &[u8]) -> Option<Inside> {
    match rest {
        [b'$' | b'@', b'{', ..] => Some(Inside::Code(2)),
        [b'$' | b'@', next, ..] if starts_name(*next) => {
            let name = 1 + length(&rest[1..]);
            let after = &rest[name..];
            let is_part = rest[0] == b'@'
                || [&b"["[..], b"{", b"->[", b"->{", b"::"]
                    .iter()
                    .any(|start| after.starts_with(start));
            Some(if is_part {
                Inside::Part(name)
            } else {
                Inside::Variable(name)
            })
        }
        _ => None,
    }
}

/// What a text says, as far as it could name something.
pub(super) fn unescaped(raw: &[u8], is_rich: bool) -> Option<String> {
    if raw.len() > MAX_TEXT {
        return None;
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut at = 0;
    while let Some(byte) = raw.get(at) {
        at += 1;
        if *byte != b'\\' {
            out.push(*byte);
            continue;
        }
        let Some(next) = raw.get(at) else {
            out.push(b'\\');
            break;
        };
        at += 1;
        if !is_rich {
            // Only quotes and backslashes are written so.
            if next.is_ascii_alphanumeric() {
                out.push(b'\\');
            }
            out.push(*next);
            continue;
        }
        let number = |digits: &[u8], base: u32| {
            u32::from_str_radix(std::str::from_utf8(digits).ok()?, base).ok()
        };
        let letter = match next {
            b'n' => u32::from(b'\n'),
            b't' => u32::from(b'\t'),
            b'r' => u32::from(b'\r'),
            b'e' => 0x1b,
            b'x' | b'u' => {
                let is_long = raw.get(at) == Some(&b'{');
                at += usize::from(is_long);
                let most = match (is_long, next) {
                    (true, _) => 8,
                    (_, b'x') => 2,
                    _ => 4,
                };
                let digits = raw[at..].iter().take(most);
                let digits = digits.take_while(|byte| byte.is_ascii_hexdigit()).count();
                let letter = number(&raw[at..at + digits], 16)?;
                at += digits + usize::from(is_long);
                letter
            }
            b'0'..=b'7' => {
                let digits = raw[at - 1..].iter().take(3);
                let digits = digits
                    .take_while(|byte| matches!(byte, b'0'..=b'7'))
                    .count();
                let letter = number(&raw[at - 1..at - 1 + digits], 8)?;
                at += digits - 1;
                letter
            }
            other => u32::from(*other),
        };
        if letter < 0x80 {
            out.push(letter as u8);
        } else {
            let letter = char::from_u32(letter).unwrap_or(char::REPLACEMENT_CHARACTER);
            out.extend(letter.encode_utf8(&mut [0; 4]).as_bytes());
        }
    }
    let text = String::from_utf8(out).ok()?;
    // A hole says that something isn't known, and this is.
    Some(text.replace(HOLE, "\u{fffd}"))
}
