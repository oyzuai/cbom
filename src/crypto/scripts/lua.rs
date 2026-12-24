//! How Lua is written.

use super::code::{starts_name, unescaped, Kind, Scanner};

const SIGNS: &[&[u8]] = &[
    b"...", b"..", b"==", b"~=", b"<=", b">=", b"//", b"::", b"<<", b">>",
];

impl Scanner<'_> {
    /// How long `[[` or `[==[` is, if one begins here.
    fn long(&self) -> Option<usize> {
        let rest = self.rest().strip_prefix(b"[")?;
        let level = rest.iter().take_while(|byte| **byte == b'=').count();
        (rest.get(level) == Some(&b'[')).then_some(level + 2)
    }

    /// To behind the end of a long text. Gives what is in it.
    fn long_text(&mut self, length: usize) -> Option<(usize, usize)> {
        let mut end = vec![b'='; length];
        end[0] = b']';
        end[length - 1] = b']';
        self.at += length;
        let start = self.at;
        let to = self.find(&end)?;
        self.at = to + length;
        Some((start, to))
    }

    pub fn lua(&mut self) -> Option<()> {
        let start = self.at;
        let (first, next) = (self.peek(0), self.peek(1));
        match first {
            _ if first.is_ascii_whitespace() => self.at += 1,
            b'-' if next == b'-' => {
                self.at += 2;
                match self.long() {
                    Some(length) => {
                        self.long_text(length)?;
                    }
                    None => self.line(),
                }
            }
            b'\'' | b'"' => {
                self.at += 1;
                let end = self.quote_end(self.at, 0, first)?;
                let raw = &self.bytes[self.at..end];
                self.at = end + 1;
                self.push_text(start, text(raw));
            }
            b'[' if self.long().is_some() => {
                let (from, to) = self.long_text(self.long()?)?;
                let raw = &self.bytes[from..to];
                let text = (raw.len() < 300).then(|| {
                    String::from_utf8_lossy(raw)
                        .trim_start_matches('\n')
                        .to_owned()
                });
                self.push_text(start, text);
            }
            b'(' | b'[' | b'{' | b')' | b']' | b'}' => self.bracket(true)?,
            _ if first.is_ascii_digit() || first == b'.' && next.is_ascii_digit() => self.number(),
            _ if starts_name(first) => {
                self.word();
                self.push(Kind::Name, start);
            }
            _ => self.any_sign(SIGNS)?,
        }
        Some(())
    }
}

/// Numbers behind a backslash have ten as their base, unlike anywhere else.
fn text(raw: &[u8]) -> Option<String> {
    let is_number = |two: &[u8]| two[0] == b'\\' && two[1].is_ascii_digit();
    if !raw.windows(2).any(is_number) {
        return unescaped(raw, true);
    }
    if raw.len() > 1200 {
        return None;
    }
    let (mut out, mut at) = (Vec::new(), 0);
    while at < raw.len() {
        if raw[at] == b'\\' && raw.get(at + 1).is_some_and(u8::is_ascii_digit) {
            let digits = raw[at + 1..].iter().take(3);
            let digits = digits.take_while(|byte| byte.is_ascii_digit()).count();
            let number = std::str::from_utf8(&raw[at + 1..=at + digits]).ok()?;
            out.push(number.parse::<u8>().ok()?);
            at += 1 + digits;
        } else {
            out.push(raw[at]);
            at += 1;
        }
    }
    unescaped(&out, true)
}
