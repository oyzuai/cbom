//! DNS master files and BIND TSIG key declarations.

use super::{
    algorithms::Algorithm, material, name, Cryptography, Evidence, File, Occurrence, SPENT,
};
use std::borrow::Cow;

macro_rules! word {
    ($text:expr, $($wanted:literal),+ $(,)?) => {
        $( $text.as_bytes().eq_ignore_ascii_case(&crate::mark(const { &crate::turned($wanted) })) )||+
    };
}

mod bind;
mod dkim;
mod ech;
mod private;
mod zone;

pub(super) use private::private_key;

/// Whether every line was one of DNS, or `None` for a file of something else.
pub(super) fn read(into: &mut Cryptography, file: &File, ssh: bool) -> Option<bool> {
    // Comments and names can be in an older encoding.
    let text = String::from_utf8_lossy(file.bytes);
    let text = text.trim_start_matches('\u{feff}');
    let Some(whole) = zone::read(into, file, text) else {
        return bind::read(into, file, text);
    };
    if whole && ssh {
        if file.budget.spend(file.bytes.len()).is_none() {
            into.missed(file.path, SPENT);
        } else {
            for line in file.bytes.split(|&byte| byte == b'\n') {
                material::ssh_key(into, file, line);
            }
        }
    }
    Some(whole)
}

fn found(into: &mut Cryptography, file: &File, line: u32, symbol: &str, algorithm: Algorithm) {
    into.found(algorithm, None, place(file, line, symbol));
}

fn place(file: &File, line: u32, symbol: &str) -> Occurrence {
    Occurrence {
        evidence: Evidence::Config,
        location: name(file.path),
        line: Some(line),
        symbol: name(symbol),
        caller: None,
        source: None,
    }
}

fn algorithm(label: &str) -> Option<Algorithm> {
    use super::algorithms::named;
    match label {
        "ECDSA-P-256" => named("ECDSA").map(|algorithm| algorithm.with(Some("P-256"))),
        "ECDSA-P-384" => named("ECDSA").map(|algorithm| algorithm.with(Some("P-384"))),
        name => named(name),
    }
}

fn missed(into: &mut Cryptography, file: &File, line: u32, reason: impl Into<Cow<'static, str>>) {
    into.missed(&format!("{}:{line}", name(file.path)), reason);
}

fn character_bytes(part: &str, out: &mut Vec<u8>) -> Option<()> {
    let part = part
        .strip_prefix('"')
        .and_then(|part| part.strip_suffix('"'))
        .unwrap_or(part);
    let mut bytes = part.bytes();
    while let Some(byte) = bytes.next() {
        let value = if byte == b'\\' {
            let first = bytes.next()?;
            if first.is_ascii_digit() {
                let (second, third) = (bytes.next()?, bytes.next()?);
                if !second.is_ascii_digit() || !third.is_ascii_digit() {
                    return None;
                }
                u8::try_from(
                    u16::from(first - b'0') * 100
                        + u16::from(second - b'0') * 10
                        + u16::from(third - b'0'),
                )
                .ok()?
            } else {
                first
            }
        } else {
            byte
        };
        out.push(value);
    }
    Some(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Syntax {
    Zone,
    Bind,
}

#[derive(Clone, Copy)]
struct Token<'a> {
    text: &'a str,
    line: u32,
    indented: bool,
}

/// Tokens borrow the input. Quoted and escaped punctuation stays inside a word.
struct Lexer<'a> {
    text: &'a str,
    at: usize,
    line: u32,
    start: usize,
    syntax: Syntax,
}

impl<'a> Lexer<'a> {
    fn new(text: &'a str, syntax: Syntax) -> Self {
        Self {
            text,
            at: 0,
            line: 1,
            start: 0,
            syntax,
        }
    }

    fn newline(&mut self) {
        self.at += if self.text.as_bytes()[self.at..].starts_with(b"\r\n") {
            2
        } else {
            1
        };
        self.start = self.at;
        self.line += 1;
    }

    fn punctuation(&self, byte: u8) -> bool {
        match self.syntax {
            Syntax::Zone => matches!(byte, b'(' | b')' | b';'),
            Syntax::Bind => matches!(byte, b'{' | b'}' | b';' | b'#'),
        }
    }

    fn comment(&self, bytes: &[u8]) -> bool {
        match self.syntax {
            Syntax::Zone => bytes.starts_with(b";"),
            Syntax::Bind => bytes.starts_with(b"#") || bytes.starts_with(b"//"),
        }
    }

    fn next(&mut self) -> Result<Option<Token<'a>>, u32> {
        let bytes = self.text.as_bytes();
        while let Some(&byte) = bytes.get(self.at) {
            let start = self.at;
            let line = self.line;
            let indented = start != self.start;
            if matches!(byte, b'\n' | b'\r') {
                self.newline();
                if self.syntax == Syntax::Zone {
                    return Ok(Some(Token {
                        text: "\n",
                        line,
                        indented,
                    }));
                }
            } else if byte.is_ascii_whitespace() {
                self.at += 1;
            } else if self.comment(&bytes[start..]) {
                while bytes
                    .get(self.at)
                    .is_some_and(|b| !matches!(b, b'\n' | b'\r'))
                {
                    self.at += 1;
                }
            } else if self.syntax == Syntax::Bind && bytes[start..].starts_with(b"/*") {
                self.at += 2;
                while let Some(&byte) = bytes.get(self.at) {
                    if bytes[self.at..].starts_with(b"*/") {
                        break;
                    }
                    if matches!(byte, b'\n' | b'\r') {
                        self.newline();
                    } else {
                        self.at += 1;
                    }
                }
                if self.at == bytes.len() {
                    return Err(line);
                }
                self.at += 2;
            } else {
                if self.punctuation(byte) {
                    self.at += 1;
                } else {
                    let mut quoted = false;
                    while let Some(&byte) = bytes.get(self.at) {
                        match byte {
                            b'\\' => {
                                self.at += 1;
                                match bytes.get(self.at) {
                                    Some(b'\r' | b'\n') => self.newline(),
                                    Some(_) => self.at += 1,
                                    None => return Err(line),
                                }
                            }
                            b'"' => {
                                quoted = !quoted;
                                self.at += 1;
                            }
                            b'\r' | b'\n' if quoted => self.newline(),
                            byte if !quoted
                                && (byte.is_ascii_whitespace()
                                    || self.punctuation(byte)
                                    || (self.syntax == Syntax::Bind
                                        && (self.comment(&bytes[self.at..])
                                            || bytes[self.at..].starts_with(b"/*")))) =>
                            {
                                break
                            }
                            _ => self.at += 1,
                        }
                    }
                    if quoted {
                        return Err(line);
                    }
                }
                return Ok(Some(Token {
                    text: &self.text[start..self.at],
                    line,
                    indented,
                }));
            }
        }
        Ok(None)
    }
}
