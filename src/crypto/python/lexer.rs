//! Python source as a list of tokens, with the blocks that its indentation makes
//! and the expressions inside f-strings.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Kind {
    Name,
    Number,
    /// A string or bytes with its prefix and quotes.
    Text,
    Op,
    Newline,
    Indent,
    Dedent,
    /// An f-string is `FStart (Piece | Open expression Close)* FEnd`.
    FStart,
    Piece,
    Open,
    Close,
    FEnd,
    End,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Token {
    pub kind: Kind,
    pub start: u32,
    pub end: u32,
    pub line: u32,
}

/// CPython allows as many.
const MAX_INDENTS: usize = 100;
const MAX_BRACKETS: usize = 200;
/// f-strings in f-strings.
const MAX_NESTED: usize = 20;

/// What it holds isn't Python.
#[derive(Debug)]
pub(super) struct Bad;

struct Lexer<'s> {
    text: &'s [u8],
    at: usize,
    line: u32,
    brackets: usize,
    nested: usize,
    indents: Vec<usize>,
    tokens: Vec<Token>,
}

pub(super) fn tokens(text: &str) -> Result<Vec<Token>, Bad> {
    let mut lexer = Lexer {
        text: text.as_bytes(),
        at: 0,
        line: 1,
        brackets: 0,
        nested: 0,
        indents: vec![0],
        tokens: Vec::new(),
    };
    lexer.file()?;
    Ok(lexer.tokens)
}

fn is_name(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte >= 0x80
}

impl Lexer<'_> {
    fn peek(&self, ahead: usize) -> u8 {
        self.text.get(self.at + ahead).copied().unwrap_or(0)
    }

    fn push(&mut self, kind: Kind, start: usize, line: u32) {
        self.tokens.push(Token {
            kind,
            start: start as u32,
            end: self.at as u32,
            line,
        });
    }

    fn file(&mut self) -> Result<(), Bad> {
        loop {
            if self.brackets == 0 && self.is_line_start() && !self.indentation()? {
                break;
            }
            self.blanks()?;
            if self.at >= self.text.len() {
                break;
            }
            if matches!(self.peek(0), b'\n' | b'\r') {
                let (start, line) = (self.at, self.line);
                self.newline();
                if self.brackets == 0 {
                    self.push(Kind::Newline, start, line);
                }
                continue;
            }
            self.token()?;
        }
        if self.brackets > 0 {
            return Err(Bad);
        }
        if !self.is_line_start() {
            self.push(Kind::Newline, self.at, self.line);
        }
        while self.indents.len() > 1 {
            self.indents.pop();
            self.push(Kind::Dedent, self.at, self.line);
        }
        self.push(Kind::End, self.at, self.line);
        Ok(())
    }

    fn is_line_start(&self) -> bool {
        self.tokens.last().is_none_or(|last| {
            matches!(last.kind, Kind::Newline | Kind::Indent | Kind::Dedent)
                && last.end as usize <= self.at
        })
    }

    /// `false` at the end of the file. Lines with nothing on them don't count.
    fn indentation(&mut self) -> Result<bool, Bad> {
        // After an indent or dedent the line has already been measured.
        let last = self.tokens.last().map(|last| last.kind);
        if matches!(last, Some(Kind::Indent | Kind::Dedent)) {
            return Ok(true);
        }
        let mut column = 0;
        loop {
            match self.peek(0) {
                b' ' => column += 1,
                b'\t' => column = (column / 8 + 1) * 8,
                0x0c => column = 0,
                b'#' => {
                    self.comment();
                    continue;
                }
                b'\n' | b'\r' => {
                    self.newline();
                    column = 0;
                    continue;
                }
                b'\\' if matches!(self.peek(1), b'\n' | b'\r') => {
                    self.at += 1;
                    self.newline();
                    continue;
                }
                _ if self.at >= self.text.len() => return Ok(false),
                _ => break,
            }
            self.at += 1;
        }
        let current = *self.indents.last().ok_or(Bad)?;
        if column > current {
            if self.indents.len() >= MAX_INDENTS {
                return Err(Bad);
            }
            self.indents.push(column);
            self.push(Kind::Indent, self.at, self.line);
        }
        while self.indents.last().is_some_and(|known| column < *known) {
            self.indents.pop();
            self.push(Kind::Dedent, self.at, self.line);
        }
        if self.indents.last() != Some(&column) {
            return Err(Bad);
        }
        Ok(true)
    }

    fn newline(&mut self) {
        if self.peek(0) == b'\r' && self.peek(1) == b'\n' {
            self.at += 1;
        }
        self.at += 1;
        self.line += 1;
    }

    fn comment(&mut self) {
        while self.at < self.text.len() && !matches!(self.peek(0), b'\n' | b'\r') {
            self.at += 1;
        }
    }

    fn blanks(&mut self) -> Result<(), Bad> {
        loop {
            match self.peek(0) {
                b' ' | b'\t' | 0x0c => self.at += 1,
                b'#' => self.comment(),
                b'\\' if matches!(self.peek(1), b'\n' | b'\r') => {
                    self.at += 1;
                    self.newline();
                }
                b'\\' => return Err(Bad),
                _ => return Ok(()),
            }
        }
    }

    /// One token that isn't about lines.
    fn token(&mut self) -> Result<(), Bad> {
        let (start, line) = (self.at, self.line);
        let first = self.peek(0);
        if first.is_ascii_digit() || first == b'.' && self.peek(1).is_ascii_digit() {
            self.number();
            self.push(Kind::Number, start, line);
            return Ok(());
        }
        if is_name(first) {
            while is_name(self.peek(0)) {
                self.at += 1;
            }
            let prefix = &self.text[start..self.at];
            let quote = matches!(self.peek(0), b'"' | b'\'');
            let known = |letter: &u8| b"rRbBuUfFtT".contains(letter);
            if !quote || prefix.len() > 2 || !prefix.iter().all(known) {
                self.push(Kind::Name, start, line);
                return Ok(());
            }
            let has = |wanted: u8| prefix.iter().any(|b| b.to_ascii_lowercase() == wanted);
            let (raw, formatted) = (has(b'r'), has(b'f') || has(b't'));
            return self.string(start, raw, formatted);
        }
        if matches!(first, b'"' | b'\'') {
            return self.string(start, false, false);
        }
        self.operator()?;
        self.push(Kind::Op, start, line);
        Ok(())
    }

    fn number(&mut self) {
        let digits = |lexer: &mut Self| {
            while lexer.peek(0).is_ascii_digit() || lexer.peek(0) == b'_' {
                lexer.at += 1;
            }
        };
        if self.peek(0) == b'0' && matches!(self.peek(1) | 0x20, b'x' | b'o' | b'b') {
            self.at += 2;
            while self.peek(0).is_ascii_hexdigit() || self.peek(0) == b'_' {
                self.at += 1;
            }
            return;
        }
        digits(self);
        if self.peek(0) == b'.' {
            self.at += 1;
            digits(self);
        }
        if self.peek(0) | 0x20 == b'e' {
            let sign = usize::from(matches!(self.peek(1), b'+' | b'-'));
            if self.peek(1 + sign).is_ascii_digit() {
                self.at += 1 + sign;
                digits(self);
            }
        }
        if self.peek(0) | 0x20 == b'j' {
            self.at += 1;
        }
    }

    fn operator(&mut self) -> Result<(), Bad> {
        const LONG: &[&[u8]] = &[
            b"**=", b"//=", b">>=", b"<<=", b"...", b"**", b"//", b">>", b"<<", b"<=", b">=",
            b"==", b"!=", b"->", b"+=", b"-=", b"*=", b"/=", b"%=", b"&=", b"|=", b"^=", b"@=",
            b":=",
        ];
        let rest = &self.text[self.at..];
        if let Some(found) = LONG.iter().find(|op| rest.starts_with(op)) {
            self.at += found.len();
            return Ok(());
        }
        match self.peek(0) {
            b'(' | b'[' | b'{' => {
                self.brackets += 1;
                if self.brackets > MAX_BRACKETS {
                    return Err(Bad);
                }
            }
            b')' | b']' | b'}' => self.brackets = self.brackets.checked_sub(1).ok_or(Bad)?,
            byte if b"+-*/%@&|^~<>=.,:;".contains(&byte) => {}
            _ => return Err(Bad),
        }
        self.at += 1;
        Ok(())
    }

    /// At the first quote. The token starts with the prefix before it.
    fn string(&mut self, start: usize, raw: bool, formatted: bool) -> Result<(), Bad> {
        let line = self.line;
        let quote = self.peek(0);
        let triple = self.peek(1) == quote && self.peek(2) == quote;
        self.at += if triple { 3 } else { 1 };
        if formatted {
            self.push(Kind::FStart, start, line);
            self.nested += 1;
            if self.nested > MAX_NESTED {
                return Err(Bad);
            }
            self.pieces(quote, triple, raw)?;
            self.nested -= 1;
            return Ok(());
        }
        loop {
            if self.at >= self.text.len() {
                return Err(Bad);
            }
            match self.peek(0) {
                b'\\' => {
                    self.at += 1;
                    self.any()?;
                }
                b'\n' | b'\r' if !triple => return Err(Bad),
                _ if self.ends(quote, triple) => break,
                _ => self.any()?,
            }
        }
        self.push(Kind::Text, start, line);
        Ok(())
    }

    /// Goes past the closing quotes, if they are next.
    fn ends(&mut self, quote: u8, triple: bool) -> bool {
        let count = if triple { 3 } else { 1 };
        let ends = (0..count).all(|ahead| self.peek(ahead) == quote);
        if ends {
            self.at += count;
        }
        ends
    }

    /// One byte of a string, or the end of a line in it.
    fn any(&mut self) -> Result<(), Bad> {
        if self.at >= self.text.len() {
            return Err(Bad);
        }
        if matches!(self.peek(0), b'\n' | b'\r') {
            self.newline();
        } else {
            self.at += 1;
        }
        Ok(())
    }

    fn pieces(&mut self, quote: u8, triple: bool, raw: bool) -> Result<(), Bad> {
        let (mut start, mut line) = (self.at, self.line);
        loop {
            if self.at >= self.text.len() {
                return Err(Bad);
            }
            let end = self.at;
            match self.peek(0) {
                b'\\' => {
                    self.at += 1;
                    if !raw && self.peek(0) == b'N' && self.peek(1) == b'{' {
                        while self.peek(0) != b'}' {
                            self.any()?;
                        }
                    } else if !matches!(self.peek(0), b'{' | b'}') {
                        self.any()?;
                    }
                }
                b'\n' | b'\r' if !triple => return Err(Bad),
                b'{' if self.peek(1) == b'{' => self.at += 2,
                b'}' if self.peek(1) == b'}' => self.at += 2,
                b'}' => return Err(Bad),
                b'{' => {
                    self.push(Kind::Piece, start, line);
                    self.at += 1;
                    self.field(triple)?;
                    (start, line) = (self.at, self.line);
                }
                _ if self.ends(quote, triple) => {
                    let after = std::mem::replace(&mut self.at, end);
                    self.push(Kind::Piece, start, line);
                    self.at = after;
                    self.push(Kind::FEnd, end, self.line);
                    return Ok(());
                }
                _ => self.any()?,
            }
        }
    }

    /// Behind the bracket that opens an expression in an f-string.
    fn field(&mut self, triple: bool) -> Result<(), Bad> {
        self.push(Kind::Open, self.at, self.line);
        self.nested += 1;
        if self.nested > MAX_NESTED {
            return Err(Bad);
        }
        let around = self.brackets;
        loop {
            self.blanks()?;
            if self.at >= self.text.len() {
                return Err(Bad);
            }
            let here = self.brackets == around;
            match self.peek(0) {
                b'\n' | b'\r' => self.newline(),
                b'}' if here => {
                    self.push(Kind::Close, self.at, self.line);
                    self.at += 1;
                    break;
                }
                b'!' if here && self.peek(1) != b'=' => {
                    self.at += 1;
                    while is_name(self.peek(0)) {
                        self.at += 1;
                    }
                }
                b':' if here => {
                    self.push(Kind::Close, self.at, self.line);
                    self.at += 1;
                    self.format(triple)?;
                    break;
                }
                _ => self.token()?,
            }
        }
        self.nested -= 1;
        Ok(())
    }

    /// How the value of an f-string's expression is written, up to its bracket.
    fn format(&mut self, triple: bool) -> Result<(), Bad> {
        loop {
            match self.peek(0) {
                b'}' => {
                    self.at += 1;
                    return Ok(());
                }
                b'{' => {
                    self.at += 1;
                    self.field(triple)?;
                }
                b'\n' | b'\r' if !triple => return Err(Bad),
                _ => self.any()?,
            }
        }
    }
}
