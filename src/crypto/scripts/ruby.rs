//! How Ruby is written, also in templates of ERB.

use super::code::{is_name, starts_name, unescaped, Frame, Kind, Scanner, Stop};

const SIGNS: &[&[u8]] = &[
    b"<=>", b"===", b"...", b"**=", b"||=", b"&&=", b"<<=", b">>=", b"::", b"&.", b"->", b"=>",
    b"==", b"!=", b"=~", b"!~", b"<=", b">=", b"&&", b"||", b"..", b"+=", b"-=", b"*=", b"/=",
    b"%=", b"|=", b"&=", b"^=", b"<<", b">>", b"**",
];

/// Names that Ruby lets a method have besides words.
const OPERATORS: &[&[u8]] = &[
    b"[]=", b"[]", b"<=>", b"===", b"==", b"=~", b"!~", b"!=", b"**", b"+@", b"-@", b"~@", b"!@",
    b"<<", b">>", b"<=", b">=", b"+", b"-", b"*", b"/", b"%", b"<", b">", b"!", b"&", b"|", b"^",
    b"~", b"`",
];

/// Words after which a value begins.
fn is_before_value(word: &[u8]) -> bool {
    matches!(
        word,
        b"if"
            | b"unless"
            | b"while"
            | b"until"
            | b"and"
            | b"or"
            | b"not"
            | b"return"
            | b"when"
            | b"in"
            | b"do"
            | b"then"
            | b"else"
            | b"elsif"
            | b"case"
            | b"begin"
            | b"rescue"
            | b"ensure"
            | b"yield"
            | b"super"
            | b"puts"
            | b"raise"
            | b"break"
            | b"next"
    )
}

impl Scanner<'_> {
    /// The text around the code of a template.
    pub fn page_of_ruby(&mut self) {
        self.end();
        loop {
            let start = self.at;
            let found = self.find(b"<%");
            self.page.push((start, found.unwrap_or(self.bytes.len())));
            let Some(at) = found else {
                self.at = self.bytes.len();
                return;
            };
            self.at = at + 2;
            match self.peek(0) {
                b'%' => self.at += 1,
                b'#' => self.at = self.find(b"%>").map_or(self.bytes.len(), |end| end + 2),
                b'=' | b'-' => {
                    self.at += 1;
                    self.at += usize::from(self.peek(0) == b'=');
                    return;
                }
                _ => return,
            }
        }
    }

    /// Whether what comes could be given to the name before it: `puts -x`.
    fn could_be_given(&self) -> bool {
        self.last_kind() == Some(Kind::Name)
            && self.is_spaced()
            && !self.peek(1).is_ascii_whitespace()
            && self.peek(1) != b'='
    }

    fn begins_value(&self) -> bool {
        // `a./(b)` calls the method of this name.
        !self.after_value && self.last() != b"." || self.could_be_given()
    }

    pub fn ruby(&mut self) -> Option<()> {
        let start = self.at;
        let (first, next) = (self.peek(0), self.peek(1));
        match first {
            b'\n' => {
                self.at += 1;
                if self.after_value && !self.goes_on() {
                    self.end();
                }
                if !self.waiting.is_empty() {
                    self.waited()?;
                }
            }
            _ if first.is_ascii_whitespace() => self.at += 1,
            b'\\' if matches!(next, b'\n' | b'\r') => {
                self.at += 2 + usize::from(next == b'\r');
            }
            b'%' if next == b'>' && self.is_page => {
                self.at += 2;
                self.page_of_ruby();
            }
            b'-' if self.is_page && self.rest().starts_with(b"-%>") => {
                self.at += 3;
                self.page_of_ruby();
            }
            b'#' => {
                self.line();
                // In a page the code can end within the line.
                let line = &self.bytes[start..self.at];
                let end = line.windows(2).position(|two| two == b"%>");
                if let Some(end) = end.filter(|_| self.is_page) {
                    self.at = start + end;
                }
            }
            b'=' if self.begins_line() && self.rest().starts_with(b"=begin") => {
                while !self.rest().starts_with(b"=end") {
                    self.line();
                    self.at += 1;
                    if self.at >= self.bytes.len() {
                        return None;
                    }
                }
                self.line();
            }
            b'_' if self.begins_line() && self.is_data() => self.at = self.bytes.len(),
            b'\'' => {
                self.at += 1;
                self.plain(start, 0, b'\'')?;
                self.key();
            }
            b'"' | b'`' => {
                let stop = Stop::Quote {
                    end: first,
                    begin: 0,
                    depth: 0,
                };
                self.open(Frame::Parts(stop), 1);
            }
            b'/' if self.begins_value() => {
                let stop = Stop::Quote {
                    end: b'/',
                    begin: 0,
                    depth: 0,
                };
                self.open(Frame::Parts(stop), 1);
            }
            b'%' if self.begins_value() && self.percent().is_some() => {}
            b'<' if next == b'<' && self.begins_value() && self.heredoc_of_ruby().is_some() => {}
            b'?' if !self.after_value
                && next.is_ascii_graphic()
                && !(is_name(next) && is_name(self.peek(2))) =>
            {
                self.at += 2 + usize::from(next == b'\\');
                self.push(Kind::Text, start);
            }
            b'?' => {
                self.choices += 1;
                self.sign(1);
            }
            b':' if next == b'"' && !self.after_value_here() => {
                let stop = Stop::Quote {
                    end: b'"',
                    begin: 0,
                    depth: 0,
                };
                self.open(Frame::Parts(stop), 2);
            }
            b':' if next == b'\'' && !self.after_value_here() => {
                self.at += 2;
                self.plain(start, 0, b'\'')?;
            }
            // The names of variables: `:@a`, `:$a`.
            b':' if matches!(next, b'@' | b'$') && !self.after_value_here() => {
                self.at += 2;
                self.at += usize::from(self.peek(0) == b'@');
                if self.word().is_empty() {
                    self.at += 1;
                }
                self.push(Kind::Text, start);
            }
            b':' if starts_name(next) && !self.after_value_here() => {
                self.at += 1;
                self.word();
                let text = unescaped(&self.bytes[start + 1..self.at], false);
                self.at += usize::from(matches!(self.peek(0), b'?' | b'!') && self.peek(1) != b'=');
                self.push_text(start, text);
            }
            b':' if next != b':'
                && !self.after_value
                && (self.choices == 0 || !next.is_ascii_whitespace()) =>
            {
                let rest = &self.rest()[1..];
                let sign = OPERATORS.iter().find(|sign| rest.starts_with(sign))?;
                self.at += 1 + sign.len();
                self.push(Kind::Text, start);
            }
            b':' if next != b':' => {
                self.choices = self.choices.saturating_sub(1);
                self.sign(1);
            }
            b'{' => {
                // A block or a hash. A pattern can come behind neither.
                self.bracket(true)?;
            }
            b'(' | b'[' | b')' | b']' | b'}' => self.bracket(true)?,
            b'@' => {
                self.at += 1 + usize::from(next == b'@');
                self.word();
                self.push(Kind::Variable, start);
            }
            b'$' => {
                self.at += 1;
                if starts_name(next) {
                    self.word();
                } else {
                    self.at += 1 + usize::from(next == b'-');
                }
                self.push(Kind::Variable, start);
            }
            _ if first.is_ascii_digit() => self.number(),
            _ if starts_name(first) => self.word_of_ruby(start),
            _ => self.any_sign(SIGNS)?,
        }
        Some(())
    }

    /// Whether a colon here is the second half of a choice, or behind a key.
    fn after_value_here(&self) -> bool {
        self.after_value && (!self.is_spaced() || self.choices > 0)
    }

    /// `"a": 1`
    fn key(&mut self) {
        if self.peek(0) == b':' && self.peek(1) != b':' && self.choices == 0 {
            self.sign(1);
        }
    }

    fn is_data(&self) -> bool {
        let rest = self.rest().strip_prefix(b"__END__");
        rest.is_some_and(|rest| {
            rest.is_empty() || rest.starts_with(b"\n") || rest.starts_with(b"\r")
        })
    }

    /// Whether the next line that isn't empty goes on with this statement.
    fn goes_on(&self) -> bool {
        let mut rest = self.rest();
        loop {
            rest = rest.trim_ascii_start();
            match rest {
                [b'#', ..] => {
                    let end = rest.iter().position(|byte| *byte == b'\n');
                    let Some(end) = end else { return false };
                    rest = &rest[end..];
                }
                [b'.', next, ..] => return *next != b'.',
                [b'&', b'.', ..] => return true,
                [b':', next, ..] if self.choices > 0 => return next.is_ascii_whitespace(),
                [b'?', next, ..] => return next.is_ascii_whitespace(),
                _ => return false,
            }
        }
    }

    fn word_of_ruby(&mut self, start: usize) {
        let word = self.word();
        let is_member = matches!(self.last(), b"." | b"&.") && self.last_kind() == Some(Kind::Sign);
        let is_defined = self.last() == b"def" && self.last_kind() == Some(Kind::Name);
        let after = self.peek(1);
        let is_part = match self.peek(0) {
            b'?' => !(after == b':' && self.peek(2) != b':'),
            b'!' => true,
            _ => false,
        };
        // `a != b` has no name with a mark at its end.
        if is_part && (after != b'=' || matches!(self.peek(2), b'=' | b'~')) {
            self.at += 1;
        } else if is_defined && self.peek(0) == b'=' && !matches!(after, b'=' | b'~' | b'>') {
            // `def a=(b)`, and not `def a = b`
            self.at += usize::from(after == b'(' || starts_name(after));
        }
        self.push(Kind::Name, start);
        if word == b"def" && !is_member && self.peek(0) != b':' {
            self.after_value = false;
            self.defined();
            return;
        }
        let is_key = self.peek(0) == b':' && self.peek(1) != b':';
        if is_key && self.choices == 0 {
            self.sign(1);
        } else {
            self.after_value = is_member || !is_before_value(word);
        }
    }

    /// The name behind `def`, where that isn't a word.
    fn defined(&mut self) {
        while matches!(self.peek(0), b' ' | b'\t') {
            self.at += 1;
        }
        let rest = self.rest();
        // `self.` or the name of a class can be before it.
        let of = rest.iter().take_while(|byte| is_name(**byte)).count();
        if of > 0 {
            let start = self.at;
            if rest.get(of) != Some(&b'.') {
                self.word_of_ruby(start);
                return;
            }
            self.at += of;
            self.push(Kind::Name, start);
            self.sign(1);
        }
        let start = self.at;
        let rest = self.rest();
        if rest.first().copied().is_some_and(starts_name) {
            self.word();
            let after = self.peek(1);
            let is_setter = self.peek(0) == b'=' && (after == b'(' || starts_name(after));
            self.at += usize::from(matches!(self.peek(0), b'?' | b'!') || is_setter);
            self.push(Kind::Name, start);
        } else if let Some(sign) = OPERATORS.iter().find(|sign| rest.starts_with(sign)) {
            self.at += sign.len();
            self.push(Kind::Name, start);
        }
    }

    /// `%w[a b]`, `%q(a)`, `%(a)` and the others.
    fn percent(&mut self) -> Option<()> {
        let start = self.at;
        let kind = self.peek(1);
        let (kind, length) = if kind.is_ascii_alphabetic() {
            (kind, 2)
        } else {
            (b'Q', 1)
        };
        let begin = self.peek(length);
        if !b"wWiIqQrxs".contains(&kind)
            || !begin.is_ascii_punctuation()
            || length == 1 && !b"([{<|!/^".contains(&begin)
        {
            return None;
        }
        let end = closing(begin);
        let pair = if end == begin { 0 } else { begin };
        if matches!(kind, b'w' | b'W' | b'i' | b'I') {
            return self.words(length, pair, end);
        }
        if matches!(kind, b'q' | b's') {
            self.at += length + 1;
            return self.plain(start, pair, end);
        }
        let stop = Stop::Quote {
            end,
            begin: pair,
            depth: 0,
        };
        self.open(Frame::Parts(stop), length + 1);
        Some(())
    }

    /// `<<~WORD` and the like. The lines begin after this one.
    fn heredoc_of_ruby(&mut self) -> Option<()> {
        let start = self.at;
        let rest = &self.rest()[2..];
        let is_indented = matches!(rest.first()?, b'~' | b'-');
        let rest = &rest[usize::from(is_indented)..];
        let quote = Some(*rest.first()?).filter(|byte| matches!(byte, b'"' | b'\'' | b'`'));
        let (word, length) = match quote {
            Some(quote) => {
                let end = rest[1..].iter().take(200).position(|byte| *byte == quote)?;
                (&rest[1..=end], end + 2)
            }
            None => {
                let length = rest.iter().take_while(|byte| is_name(**byte)).count();
                (&rest[..length], length)
            }
        };
        if word.is_empty()
            || word[0].is_ascii_digit()
            || !is_indented && word[0].is_ascii_lowercase()
        {
            return None;
        }
        self.lines(start, word, is_indented)?;
        let has_values = quote != Some(b'\'');
        self.waiting
            .push((word.to_vec(), is_indented, has_values, self.tokens.len()));
        self.at += 2 + usize::from(is_indented) + length;
        self.push(Kind::Text, start);
        Some(())
    }
}

pub(super) fn closing(begin: u8) -> u8 {
    match begin {
        b'(' => b')',
        b'[' => b']',
        b'{' => b'}',
        b'<' => b'>',
        other => other,
    }
}

impl Scanner<'_> {
    /// A list of words between two letters, as if it was written with commas.
    pub fn words(&mut self, length: usize, begin: u8, end: u8) -> Option<()> {
        let from = self.at + length + 1;
        let to = self.quote_end(from, begin, end)?;
        self.open(Frame::Bracket(end, true), length + 1);
        while self.at < to {
            if self.peek(0).is_ascii_whitespace() {
                self.at += 1;
                continue;
            }
            let start = self.at;
            while self.at < to && !self.peek(0).is_ascii_whitespace() {
                self.at += 1;
            }
            let text = unescaped(&self.bytes[start..self.at], false);
            self.push_text(start, text);
        }
        self.close(1)
    }
}
