//! How Perl is written.

use super::{
    code::{is_name, starts_name, Frame, Kind, Scanner, Stop},
    ruby::closing,
};

const SIGNS: &[&[u8]] = &[
    b"<=>", b"**=", b"||=", b"&&=", b"//=", b"...", b"<<=", b">>=", b"->", b"=>", b"++", b"--",
    b"**", b"=~", b"!~", b"==", b"!=", b"<=", b">=", b"&&", b"||", b"//", b"..", b"::", b"+=",
    b"-=", b"*=", b"/=", b".=", b"%=", b"x=", b"&=", b"|=", b"^=", b"<<", b">>",
];

const LOADED: &str = "loads code from behind its end, which is not read";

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
            | b"xor"
            | b"return"
            | b"x"
            | b"lt"
            | b"gt"
            | b"le"
            | b"ge"
            | b"eq"
            | b"ne"
            | b"cmp"
            | b"split"
            | b"grep"
            | b"map"
            | b"join"
            | b"push"
            | b"unshift"
            | b"print"
            | b"when"
            | b"die"
    )
}

impl Scanner<'_> {
    pub fn perl(&mut self) -> Option<()> {
        let start = self.at;
        let (first, next) = (self.peek(0), self.peek(1));
        match first {
            b'\n' => {
                self.at += 1;
                if !self.waiting.is_empty() {
                    self.waited()?;
                }
            }
            _ if first.is_ascii_whitespace() => self.at += 1,
            b'#' => self.line(),
            // Documentation.
            b'=' if self.begins_line() && next.is_ascii_alphabetic() => loop {
                let is_last = self.rest().starts_with(b"=cut");
                self.line();
                self.at = (self.at + 1).min(self.bytes.len());
                if is_last || self.at == self.bytes.len() {
                    break;
                }
            },
            b'_' if self.is_end() => {
                let loads = |name: &[u8]| crate::contains(&self.bytes[..start], name);
                if loads(b"AutoLoader") || loads(b"SelfLoader") {
                    self.missed.insert(LOADED);
                }
                self.at = self.bytes.len();
            }
            b'\'' => {
                self.at += 1;
                self.plain(start, 0, b'\'')?;
            }
            b'"' | b'`' => self.rich(first, 1),
            b'/' if !self.after_value => {
                self.at += 1;
                self.pattern(start, b'/', b'/')?;
            }
            b'<' if next == b'<'
                && !self.after_value_or_name()
                && self.heredoc_of_perl().is_some() => {}
            b'<' if !self.after_value && self.is_line_of_file() => {
                self.at = self.find(b">")? + 1;
                self.push(Kind::Text, start);
            }
            b'{' => {
                // What is behind a name or value is a part of it, and else a block.
                let last = self.last();
                let is_part = matches!(self.last_kind(), Some(Kind::Variable))
                    || matches!(last, b"->" | b"$" | b"@" | b"%" | b"$#" | b"&")
                    || !self.is_spaced() && matches!(last, b"}" | b"]")
                    || matches!(
                        last,
                        b"=" | b"(" | b"," | b"=>" | b"[" | b"return" | b"||" | b"\\"
                    );
                self.bracket(is_part)?;
            }
            b'(' | b'[' | b')' | b']' | b'}' => self.bracket(true)?,
            b'$' if next == b'#' && matches!(self.peek(2), b'$' | b'{') => self.sign(2),
            b'$' => self.scalar(start),
            b'@' if starts_name(next) || next == b':' => self.long_variable(start),
            b'%' | b'&' if !self.after_value && starts_name(next) => {
                if first == b'&' {
                    self.sign(1);
                } else {
                    self.long_variable(start);
                }
            }
            b'%' if !self.after_value && matches!(next, b'+' | b'-' | b'!') => {
                self.at += 2;
                self.push(Kind::Variable, start);
            }
            _ if first.is_ascii_digit()
                || first == b'.' && next.is_ascii_digit() && !self.after_value =>
            {
                self.number_of_perl();
            }
            _ if starts_name(first) => self.word_of_perl(start)?,
            b':' if next == b':' && self.last() == b"sub" => {
                self.at += 2;
                self.long_word();
                self.push(Kind::Name, start);
                self.prototype();
            }
            _ => self.any_sign(SIGNS)?,
        }
        Some(())
    }

    /// `1..5` are two numbers.
    fn number_of_perl(&mut self) {
        self.number();
    }

    fn after_value_or_name(&self) -> bool {
        self.after_value && self.last_kind() != Some(Kind::Name)
    }

    fn is_end(&self) -> bool {
        let rest = self.rest();
        [&b"__END__"[..], b"__DATA__"].iter().any(|word| {
            let rest = rest.strip_prefix(*word);
            rest.is_some_and(|rest| !rest.first().is_some_and(|byte| is_name(*byte)))
        }) && !matches!(self.last(), b"->" | b"{")
    }

    fn rich(&mut self, end: u8, length: usize) {
        let stop = Stop::Quote {
            end,
            begin: 0,
            depth: 0,
        };
        self.open(Frame::Parts(stop), length);
    }

    /// `$x`, `$x::y`, `$_`, `$1`, `$$`, and the sign alone before what it opens.
    fn scalar(&mut self, start: usize) {
        let next = self.peek(1);
        if starts_name(next) || next == b':' && self.peek(2) == b':' {
            self.long_variable(start);
        } else if next == b'{' && self.peek(2) == b'^' || next == b'^' {
            self.at += 2;
            self.at += usize::from(next == b'^') + usize::from(next == b'{');
            if next == b'{' {
                self.at = self.find(b"}").map_or(self.at, |end| end + 1);
            }
            self.push(Kind::Variable, start);
        } else if next == b'$' && (starts_name(self.peek(2)) || matches!(self.peek(2), b'{' | b'$'))
            || matches!(next, b'{' | b' ')
        {
            self.sign(1);
        } else {
            self.at += 2;
            while next.is_ascii_digit() && self.peek(0).is_ascii_digit() {
                self.at += 1;
            }
            self.push(Kind::Variable, start);
        }
    }

    fn long_variable(&mut self, start: usize) {
        self.at += 1;
        self.long_word();
        self.push(Kind::Variable, start);
    }

    /// Names of packages are one word: `Digest::SHA`.
    fn long_word(&mut self) {
        loop {
            self.word();
            if self.peek(0) != b':' || self.peek(1) != b':' {
                return;
            }
            self.at += 2;
        }
    }

    /// `<STDIN>`, `<$file>` and `<>`
    fn is_line_of_file(&self) -> bool {
        let rest = &self.rest()[1..];
        let name = rest
            .iter()
            .take_while(|b| is_name(**b) || b"$:*./~".contains(b))
            .count();
        rest.get(name) == Some(&b'>')
    }

    fn word_of_perl(&mut self, start: usize) -> Option<()> {
        self.long_word();
        let word = &self.bytes[start..self.at];
        let last = self.last();
        let is_member = last == b"->" || last == b"sub";
        // `q => 1` and `{q}` are only names.
        let after = self.rest().trim_ascii_start();
        let is_key = after.starts_with(b"=>")
            || last.ends_with(b"{") && after.starts_with(b"}")
            || last == b"-" && !matches!(self.peek(0), b'(' | b'/' | b'{');
        let quotes = matches!(
            word,
            b"q" | b"qq" | b"qw" | b"qr" | b"qx" | b"m" | b"s" | b"tr" | b"y"
        );
        if quotes && !is_member && !is_key && self.quoted_by_word(start, word).is_some() {
            return Some(());
        }
        self.at = start + word.len();
        self.push(Kind::Name, start);
        if word == b"format" && !is_member && !is_key && self.begins_format() {
            let (_, next) = self.lines(self.at, b".", false)?;
            self.at = next;
            return Some(());
        }
        self.after_value = is_member || is_key || !is_before_value(word);
        if last == b"sub" || word == b"sub" && !is_member {
            self.attributes();
            self.prototype();
            self.attributes();
        }
        Some(())
    }

    fn begins_format(&self) -> bool {
        let rest = self.rest();
        let end = rest
            .iter()
            .take(200)
            .position(|byte| *byte == b'\n')
            .unwrap_or(0);
        rest[..end].trim_ascii_end().ends_with(b"=")
    }

    /// `:Path(/a) :Args(0)`, with anything between the brackets.
    fn attributes(&mut self) {
        loop {
            let rest = self.rest();
            let mut at = rest.len() - rest.trim_ascii_start().len();
            if rest.get(at) != Some(&b':') || rest.get(at + 1) == Some(&b':') {
                return;
            }
            // More can follow without another colon.
            while let Some(byte) = rest
                .get(at)
                .filter(|b| **b == b':' || b.is_ascii_whitespace())
            {
                at += usize::from(!byte.is_ascii_alphanumeric());
            }
            let name = rest[at..].iter().take_while(|byte| is_name(**byte)).count();
            if name == 0 {
                return;
            }
            at += name;
            if rest.get(at) == Some(&b'(') {
                let Some(end) = self.quote_end(self.at + at + 1, b'(', b')') else {
                    return;
                };
                at = end + 1 - self.at;
            }
            self.at += at;
        }
    }

    /// `($$;@)` says what a function takes, and has no names in it.
    fn prototype(&mut self) {
        let rest = self.rest();
        let spaces = rest.len() - rest.trim_ascii_start().len();
        let inside = rest[spaces..].strip_prefix(b"(");
        let Some(inside) = inside else { return };
        let is_one = |byte: &&u8| b"$@%&*;\\[]+_ ".contains(byte);
        let length = inside.iter().take_while(is_one).count();
        if inside.get(length) == Some(&b')') {
            self.at += spaces;
            self.open(Frame::Bracket(b')', false), 1);
            self.at += length;
            self.close(1);
        }
    }

    /// Any of the texts and patterns that begin with a word.
    fn quoted_by_word(&mut self, start: usize, word: &[u8]) -> Option<()> {
        let mut begin = self.peek(0);
        // `m,^/,` has them without a space, and in a list they are names.
        let is_comma = begin == b','
            && matches!(word, b"m" | b"s" | b"qr" | b"tr")
            && !matches!(self.last(), b"," | b"(" | b"$");
        if begin.is_ascii_whitespace() {
            let rest = self.rest();
            let after = rest.trim_ascii_start();
            begin = *after.first()?;
            // Behind a space these begin a remark, or an assignment.
            if matches!(begin, b'#' | b'=' | b',' | b';' | b')') {
                return None;
            }
            self.at += rest.len() - after.len();
        }
        if !begin.is_ascii_punctuation() || matches!(begin, b',' | b';' | b')') && !is_comma {
            return None;
        }
        let end = closing(begin);
        let pair = if end == begin { 0 } else { begin };
        match word {
            b"qw" => {
                // The word belongs to the bracket.
                let length = self.at - start;
                self.at = start;
                self.words(length, pair, end)
            }
            b"q" => {
                self.at += 1;
                self.plain(start, pair, end)
            }
            b"qq" | b"qx" => {
                let length = self.at - start + 1;
                self.at = start;
                let stop = Stop::Quote {
                    end,
                    begin: pair,
                    depth: 0,
                };
                self.open(Frame::Parts(stop), length);
                Some(())
            }
            b"m" | b"qr" => {
                self.at += 1;
                self.pattern(start, pair, end)
            }
            _ => {
                self.at += 1;
                self.at = self.quote_end(self.at, pair, end)? + 1;
                let mut from = self.at;
                if pair != 0 {
                    // The other half has brackets of its own.
                    let rest = self.rest();
                    self.at += rest.len() - rest.trim_ascii_start().len();
                    let begin = self.peek(0);
                    self.at += 1;
                    from = self.at;
                    let end = closing(begin);
                    let pair = if end == begin { 0 } else { begin };
                    self.at = self.quote_end(self.at, pair, end)? + 1;
                } else {
                    self.at = self.quote_end(from, 0, end)? + 1;
                }
                let to = self.at - 1;
                let flags = self.word();
                let next = self.at;
                self.push(Kind::Pattern, start);
                // `s/a/md5($1)/e` runs its other half, and `ee` what that gives.
                if word == b"s" && flags.contains(&b'e') {
                    let half = &self.bytes[from..to];
                    let hides = half
                        .windows(2)
                        .any(|two| two[0] == b'\\' && two[1] == self.bytes[to]);
                    if hides || flags.iter().filter(|flag| **flag == b'e').count() > 1 {
                        self.missed
                            .insert("runs code in a pattern, which is not read");
                    } else {
                        self.at = from;
                        self.open(Frame::Until(to, next), 0);
                    }
                }
                Some(())
            }
        }
    }

    fn pattern(&mut self, start: usize, begin: u8, end: u8) -> Option<()> {
        let begin = if begin == end { 0 } else { begin };
        self.at = self.quote_end(self.at, begin, end)? + 1;
        self.word();
        self.push(Kind::Pattern, start);
        Some(())
    }

    /// `<<"WORD"`, `<<WORD` and `<<~WORD`. The lines begin after this one.
    fn heredoc_of_perl(&mut self) -> Option<()> {
        let start = self.at;
        let rest = &self.rest()[2..];
        let is_indented = rest.first()? == &b'~';
        let rest = &rest[usize::from(is_indented)..];
        // `<< "WORD"` can have a space, and `1 << A` is something else.
        let spaces = rest.iter().take_while(|byte| **byte == b' ').count();
        let spaces = if matches!(rest.get(spaces), Some(b'"' | b'\'')) {
            spaces
        } else {
            0
        };
        let rest = &rest[spaces..];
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
        if quote.is_none() && !word.first().copied().is_some_and(starts_name) {
            return None;
        }
        self.lines(start, word, is_indented)?;
        let has_values = quote != Some(b'\'');
        self.waiting
            .push((word.to_vec(), is_indented, has_values, self.tokens.len()));
        self.at += 2 + usize::from(is_indented) + spaces + length;
        self.push(Kind::Text, start);
        Some(())
    }
}
