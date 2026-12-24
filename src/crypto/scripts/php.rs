//! How PHP is written.

use super::code::{is_name, starts_name, Frame, Kind, Scanner, Stop};
use crate::crypto::has_script;

const SIGNS: &[&[u8]] = &[
    b"<<<=", b"...", b"===", b"!==", b"<=>", b"**=", b"<<=", b">>=", b"??=", b"?->", b"->", b"=>",
    b"::", b"==", b"!=", b"<>", b"<=", b">=", b"&&", b"||", b"??", b"++", b"--", b"+=", b"-=",
    b"*=", b"/=", b".=", b"%=", b"&=", b"|=", b"^=", b"<<", b">>", b"**", b"|>",
];

const PAGE: &str = "has JavaScript in it, which is not read yet";

impl Scanner<'_> {
    /// The text around the code, up to where that begins.
    pub fn page_of_php(&mut self) {
        let start = self.at;
        let end = loop {
            let Some(at) = self.find(b"<?") else {
                self.at = self.bytes.len();
                break self.at;
            };
            self.at = at + 2;
            let rest = self.rest();
            if rest.starts_with(b"=") {
                self.at += 1;
                break at;
            }
            let is_long = rest
                .get(..3)
                .is_some_and(|name| name.eq_ignore_ascii_case(b"php"));
            if is_long && rest.get(3).is_none_or(u8::is_ascii_whitespace) {
                self.at += 3;
                break at;
            }
            // `<?xml` isn't code, and a bare `<?` is where PHP is told so.
            if rest.first().is_none_or(u8::is_ascii_whitespace) {
                break at;
            }
        };
        if has_script(&self.bytes[start..end]) {
            self.missed.insert(PAGE);
        }
        self.after_value = false;
    }

    pub fn php(&mut self) -> Option<()> {
        let start = self.at;
        let (first, next) = (self.peek(0), self.peek(1));
        match first {
            _ if first.is_ascii_whitespace() => self.at += 1,
            b'?' if next == b'>' => {
                self.end();
                self.at += 2;
                self.page_of_php();
            }
            b'#' if next == b'[' => {
                self.at += 1;
                self.bracket(true)?;
            }
            b'#' => self.remark(),
            b'/' if next == b'/' => self.remark(),
            b'/' if next == b'*' => {
                self.at += 2;
                self.at = self.find(b"*/")? + 2;
            }
            b'\'' => {
                self.at += 1;
                self.plain(start, 0, b'\'')?;
            }
            b'"' | b'`' => {
                let stop = Stop::Quote {
                    end: first,
                    begin: 0,
                    depth: 0,
                };
                self.open(Frame::Parts(stop), 1);
            }
            b'<' if self.rest().starts_with(b"<<<") && self.heredoc().is_some() => {}
            b'(' | b'[' | b'{' | b')' | b']' | b'}' => self.bracket(true)?,
            b'$' if starts_name(next) => {
                self.at += 1;
                self.word();
                self.push(Kind::Variable, start);
            }
            _ if first.is_ascii_digit() || first == b'.' && next.is_ascii_digit() => self.number(),
            _ if starts_name(first) || first == b'\\' && starts_name(next) => {
                while is_name(self.peek(0)) || self.peek(0) == b'\\' && starts_name(self.peek(1)) {
                    self.at += 1;
                }
                let is_member = matches!(self.last(), b"->" | b"?->" | b"::");
                self.push(Kind::Name, start);
                // Whatever is behind it is no code: the files of a phar.
                if !is_member && self.last().eq_ignore_ascii_case(b"__halt_compiler") {
                    if !self.frames.is_empty() {
                        return None;
                    }
                    self.at = self.bytes.len();
                }
            }
            _ => self.any_sign(SIGNS)?,
        }
        Some(())
    }

    /// To the end of the line, or to where the code ends in it.
    fn remark(&mut self) {
        let start = self.at;
        self.line();
        let line = &self.bytes[start..self.at];
        if let Some(end) = line.windows(2).position(|two| two == b"?>") {
            self.at = start + end;
        }
    }

    /// `<<<WORD`, and the lines up to that word.
    fn heredoc(&mut self) -> Option<()> {
        let start = self.at;
        let rest = &self.rest()[3..];
        let rest = rest.trim_ascii_start();
        let quote = *rest.first()?;
        let is_quoted = matches!(quote, b'\'' | b'"');
        let word = &rest[usize::from(is_quoted)..];
        let word = &word[..word.iter().take_while(|byte| is_name(**byte)).count()];
        if word.is_empty() {
            return None;
        }
        let body = start + self.rest().iter().position(|byte| *byte == b'\n')? + 1;
        let mut at = body;
        // The word can be indented, and the code goes on right behind it.
        let end = loop {
            let line = self.bytes.get(at..)?;
            let indent = line
                .iter()
                .take_while(|byte| matches!(byte, b' ' | b'\t'))
                .count();
            let after = line[indent..].strip_prefix(word);
            if after.is_some_and(|after| !after.first().is_some_and(|byte| is_name(*byte))) {
                break (at, at + indent + word.len());
            }
            let length = line.iter().position(|byte| *byte == b'\n')? + 1;
            self.budget.spend(length)?;
            at += length;
        };
        self.at = body;
        if quote == b'\'' {
            self.at = end.1;
            self.push_text(start, None);
        } else {
            self.open(Frame::Parts(Stop::Place(end.0, end.1)), 0);
        }
        Some(())
    }
}
