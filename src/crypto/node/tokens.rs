//! The words, texts and brackets of JavaScript and TypeScript. That is far less
//! than its grammar, and needs no recursion that a hostile file could exhaust.
//! Whatever can't be told apart, or brackets that don't fit together, make the
//! whole file one that wasn't read.

use crate::{crypto::linux_kernel::source_code::LineEnds, Budget};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Kind {
    Name,
    /// A text in quotes.
    Text,
    /// What a template has between its values.
    Chunk,
    Number,
    Regex,
    Open,
    Close,
    Sign,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Token {
    pub kind: Kind,
    pub start: u32,
    pub end: u32,
    /// The bracket on the other side.
    pub pair: u32,
}

/// How a file is written, by its name.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Dialect {
    /// It can have JSX in it.
    Script,
    /// `<T>x` is a type in it.
    Typed,
    /// Both.
    TypedMarkup,
}

pub(super) struct Tokens {
    pub all: Vec<Token>,
    /// From which token on the code comes from another file, as bundlers write
    /// in comments, and whether that is a file of a dependency.
    pub origins: Vec<(u32, bool)>,
}

/// More than any real file has, which keeps everything about it in memory.
const MAX_BYTES: usize = 64 << 20;
const MAX_TOKENS: usize = 12_000_000;

const LARGE: &str = "is JavaScript that is too large to be read";
const DAMAGED: &str = "is not JavaScript that can be read";
const ESCAPED: &str = "is JavaScript with names that are written as numbers, and was not read";

enum Frame {
    /// Whether it belongs to `if`, `while`, `for` or `with`.
    Paren(bool),
    Bracket,
    /// Whether it is a value, and not a block.
    Brace(bool),
    Template,
    /// `${` in a template.
    Value,
    /// Between `<` and `>` in JSX, and whether it ends an element.
    Tag(bool),
    /// Between the tags of an element.
    Children,
}

const SIGNS: &[&[u8]] = &[
    b">>>=", b"...", b"===", b"!==", b"**=", b"<<=", b">>=", b">>>", b"&&=", b"||=", b"??=", b"=>",
    b"==", b"!=", b"<=", b">=", b"&&", b"||", b"??", b"?.", b"++", b"--", b"+=", b"-=", b"*=",
    b"/=", b"%=", b"&=", b"|=", b"^=", b"<<", b">>", b"**",
];

/// The words after which a value begins.
pub(super) fn is_before_value(word: &[u8]) -> bool {
    matches!(
        word,
        b"return"
            | b"typeof"
            | b"case"
            | b"in"
            | b"instanceof"
            | b"delete"
            | b"void"
            | b"throw"
            | b"new"
            | b"do"
            | b"else"
            | b"await"
            | b"yield"
            | b"extends"
            | b"default"
    )
}

/// White space, some of which takes more than one byte.
fn space(rest: &[u8]) -> usize {
    match rest {
        [b' ' | b'\t' | 0x0b | 0x0c, ..] => 1,
        [0xc2, 0xa0, ..] => 2,
        [0xef, 0xbb, 0xbf, ..] => 3,
        _ => LineEnds::JavaScript.width(rest),
    }
}

fn is_name(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$' | b'#' | 0x80..)
}

struct Scanner<'a> {
    bytes: &'a [u8],
    at: usize,
    tokens: Vec<Token>,
    frames: Vec<(Frame, u32)>,
    /// Whether what stands before is a value, so that `/` divides it.
    after_value: bool,
    origins: Vec<(u32, bool)>,
}

pub(super) fn read(
    bytes: &[u8],
    dialect: Dialect,
    budget: &Budget,
) -> Result<Tokens, &'static str> {
    if bytes.len() > MAX_BYTES {
        return Err(LARGE);
    }
    let mut scanner = Scanner {
        bytes,
        at: 0,
        tokens: Vec::new(),
        frames: Vec::new(),
        after_value: false,
        origins: Vec::new(),
    };
    if bytes.starts_with(b"#!") {
        scanner.line();
    }
    while scanner.at < bytes.len() {
        if scanner.tokens.len() > MAX_TOKENS {
            return Err(LARGE);
        }
        let start = scanner.at;
        let read = match scanner.frames.last() {
            Some((Frame::Template, _)) => scanner.template(),
            Some((Frame::Tag(closing), _)) => {
                let closing = *closing;
                scanner.tag(closing)
            }
            Some((Frame::Children, _)) => scanner.children(),
            _ => scanner.code(dialect)?,
        };
        read.ok_or(DAMAGED)?;
        budget.spend(scanner.at - start).ok_or(crate::SPENT)?;
    }
    if !scanner.frames.is_empty() {
        return Err(DAMAGED);
    }
    Ok(Tokens {
        all: scanner.tokens,
        origins: scanner.origins,
    })
}

impl Scanner<'_> {
    fn rest(&self) -> &[u8] {
        &self.bytes[self.at..]
    }

    fn push(&mut self, kind: Kind, start: usize) {
        self.tokens.push(Token {
            kind,
            start: start as u32,
            end: self.at as u32,
            pair: 0,
        });
    }

    fn open(&mut self, frame: Frame, length: usize) {
        let start = self.at;
        self.at += length;
        self.frames.push((frame, self.tokens.len() as u32));
        self.push(Kind::Open, start);
        self.after_value = false;
    }

    /// The end of what began with this token.
    fn close(&mut self, open: u32, length: usize) {
        let start = self.at;
        self.at += length;
        let own = self.tokens.len() as u32;
        self.push(Kind::Close, start);
        self.tokens[own as usize].pair = open;
        self.tokens[open as usize].pair = own;
    }

    fn line(&mut self) {
        self.at += LineEnds::JavaScript.offset(self.rest());
    }

    /// Bundlers write before each file where it came from.
    fn comment(&mut self, start: usize) {
        let text = self.bytes[start..self.at].trim_ascii();
        let text = text.strip_prefix(b"#region ").unwrap_or(text);
        let text = text.strip_prefix(b"!*** ").unwrap_or(text);
        let text = text.strip_suffix(b" ***!").unwrap_or(text);
        if let Some(dependency) = origin(text) {
            self.origins.push((self.tokens.len() as u32, dependency));
        }
    }

    fn code(&mut self, dialect: Dialect) -> Result<Option<()>, &'static str> {
        let start = self.at;
        let skipped = space(self.rest());
        if skipped > 0 {
            self.at += skipped;
            return Ok(Some(()));
        }
        let first = self.bytes[start];
        let next = self.bytes.get(start + 1).copied().unwrap_or(0);
        match first {
            // Old pages hide their scripts so. Where code can come next these are
            // nothing else; elsewhere a module could mean `a < !(--b)`.
            b'<' if !self.after_value && self.rest().starts_with(b"<!--") => self.line(),
            b'-' if self.rest().starts_with(b"-->") && self.begins_line() => self.line(),
            b'/' if next == b'/' => {
                self.line();
                self.comment(start + 2);
            }
            b'/' if next == b'*' => {
                let end = find(&self.bytes[start + 2..], b"*/");
                let Some(end) = end else { return Ok(None) };
                self.at = start + 2 + end;
                // Those of webpack have a line for each fact.
                let body = &self.bytes[start + 2..self.at];
                if body.starts_with(b"!***") {
                    let all = body.split(|byte| *byte == b'\n').nth(1);
                    let line = all.unwrap_or_default().trim_ascii();
                    let line = line.strip_prefix(b"!*** ").unwrap_or(line);
                    let line = line.strip_suffix(b" ***!").unwrap_or(line);
                    if let Some(dependency) = origin(line) {
                        self.origins.push((self.tokens.len() as u32, dependency));
                    }
                }
                self.at += 2;
            }
            b'/' if !self.after_value => {
                let read = self.regex();
                self.after_value = true;
                return Ok(read);
            }
            b'"' | b'\'' => {
                let mut at = start + 1;
                loop {
                    match self.bytes.get(at) {
                        Some(b'\\') if self.bytes[at..].starts_with(b"\\\r\n") => at += 3,
                        Some(b'\\') => at += 2,
                        Some(byte) if *byte == first => break,
                        None | Some(b'\n' | b'\r') => return Ok(None),
                        Some(_) => at += 1,
                    }
                }
                self.at = at + 1;
                self.push(Kind::Text, start);
                self.after_value = true;
            }
            b'`' => self.open(Frame::Template, 1),
            b'(' => {
                let control = self.tokens.split_last().is_some_and(|(last, before)| {
                    let of = &self.bytes[last.start as usize..last.end as usize];
                    let is_member = before.last().is_some_and(|token| {
                        self.bytes[token.start as usize..token.end as usize].ends_with(b".")
                    });
                    last.kind == Kind::Name
                        && !is_member
                        && matches!(of, b"if" | b"while" | b"for" | b"with")
                });
                self.open(Frame::Paren(control), 1);
            }
            b'[' => self.open(Frame::Bracket, 1),
            b'{' => {
                let value = !self.after_value
                    && self.tokens.last().is_some_and(|last| {
                        let text = &self.bytes[last.start as usize..last.end as usize];
                        !matches!(
                            text,
                            b";" | b"{" | b"}" | b":" | b"=>" | b")" | b"else" | b"do"
                        )
                    });
                self.open(Frame::Brace(value), 1);
            }
            b')' | b']' | b'}' => {
                let Some((frame, open)) = self.frames.pop() else {
                    return Ok(None);
                };
                self.after_value = match (first, frame) {
                    (b')', Frame::Paren(control)) => !control,
                    (b']', Frame::Bracket) => true,
                    (b'}', Frame::Brace(value)) => value,
                    (b'}', Frame::Value) => false,
                    _ => return Ok(None),
                };
                self.close(open, 1);
            }
            _ if first.is_ascii_digit() || first == b'.' && next.is_ascii_digit() => {
                self.number();
                self.push(Kind::Number, start);
                self.after_value = true;
            }
            _ if is_name(first) || first == b'\\' => {
                while let Some(byte) = self.bytes.get(self.at) {
                    if *byte == b'\\' {
                        self.at += letter(self.rest()).ok_or(ESCAPED)?;
                    } else if is_name(*byte) && space(self.rest()) == 0 {
                        self.at += 1;
                    } else {
                        break;
                    }
                }
                let word = &self.bytes[start..self.at];
                let is_member = self.tokens.last().is_some_and(|last| {
                    let text = &self.bytes[last.start as usize..last.end as usize];
                    last.kind == Kind::Sign && matches!(text, b"." | b"?.")
                });
                self.after_value = is_member || !is_before_value(word);
                self.push(Kind::Name, start);
            }
            b'<' if !self.after_value && self.is_markup(dialect) => {
                self.open(Frame::Tag(false), 1);
            }
            // Nothing in JavaScript begins with it: a template of another
            // language, such as `<%= name %>`.
            b'<' if !self.after_value && dialect == Dialect::Script => return Ok(None),
            _ if first.is_ascii_graphic() => {
                let rest = self.rest();
                let known = SIGNS.iter().find(|sign| rest.starts_with(sign));
                let length = match known {
                    // `a?.5:b`
                    Some(sign)
                        if **sign == *b"?." && rest.get(2).is_some_and(u8::is_ascii_digit) =>
                    {
                        1
                    }
                    Some(sign) => sign.len(),
                    None => 1,
                };
                let sign = &rest[..length];
                // `x!` says in TypeScript that there is a value.
                let stays = matches!(sign, b"++" | b"--")
                    || sign == b"!" && dialect != Dialect::Script && self.after_value;
                self.after_value &= stays;
                self.at += length;
                self.push(Kind::Sign, start);
            }
            _ => return Ok(None),
        }
        Ok(Some(()))
    }

    /// Whether the `<` here begins an element, and not a type.
    fn is_markup(&self, dialect: Dialect) -> bool {
        let rest = &self.rest()[1..];
        let name = rest.iter().take_while(|byte| is_name(**byte)).count();
        if name == 0 {
            return dialect != Dialect::Typed && rest.first() == Some(&b'>');
        }
        match dialect {
            Dialect::Script => true,
            Dialect::Typed => false,
            Dialect::TypedMarkup => {
                let after = rest[name..].trim_ascii_start();
                !after.starts_with(b",") && !after.starts_with(b"extends ")
            }
        }
    }

    /// Whether only spaces are before this on its line.
    fn begins_line(&self) -> bool {
        let mut before = &self.bytes[..self.at];
        while let [rest @ .., b' ' | b'\t'] = before {
            before = rest;
        }
        before.is_empty()
            || (before.len().saturating_sub(3)..before.len())
                .any(|at| LineEnds::JavaScript.width(&before[at..]) == before.len() - at)
    }

    fn regex(&mut self) -> Option<()> {
        let start = self.at;
        let mut at = start + 1;
        let mut in_class = false;
        loop {
            if LineEnds::JavaScript.width(&self.bytes[at..]) != 0 {
                return None;
            }
            match self.bytes.get(at)? {
                b'\\' => {
                    at += 1;
                    self.bytes.get(at)?;
                    if LineEnds::JavaScript.width(&self.bytes[at..]) != 0 {
                        return None;
                    }
                }
                b'[' => in_class = true,
                b']' => in_class = false,
                b'/' if !in_class => break,
                _ => {}
            }
            at += 1;
        }
        at += 1;
        while self.bytes.get(at).is_some_and(u8::is_ascii_alphabetic) {
            at += 1;
        }
        self.at = at;
        self.push(Kind::Regex, start);
        Some(())
    }

    fn number(&mut self) {
        let start = self.at;
        let mut whole = self.bytes[start] != b'0'
            || !self
                .bytes
                .get(start + 1)
                .is_some_and(u8::is_ascii_alphabetic);
        while let Some(byte) = self.bytes.get(self.at) {
            let signed = matches!(byte, b'+' | b'-')
                && !self.bytes[start..].starts_with(b"0x")
                && !self.bytes[start..].starts_with(b"0X")
                && matches!(self.bytes[self.at - 1], b'e' | b'E')
                && self.at > start;
            if *byte == b'.' && whole {
                whole = false;
            } else if !signed && !byte.is_ascii_alphanumeric() && *byte != b'_' {
                break;
            }
            self.at += 1;
        }
    }

    fn template(&mut self) -> Option<()> {
        let start = self.at;
        loop {
            match self.bytes.get(self.at)? {
                b'\\' => self.at += 2,
                b'`' => break,
                b'$' if self.bytes.get(self.at + 1) == Some(&b'{') => break,
                _ => self.at += 1,
            }
        }
        if self.at > start {
            self.push(Kind::Chunk, start);
        }
        if self.bytes[self.at] == b'$' {
            self.open(Frame::Value, 2);
        } else {
            let (_, open) = self.frames.pop()?;
            self.close(open, 1);
            self.after_value = true;
        }
        Some(())
    }

    fn tag(&mut self, closing: bool) -> Option<()> {
        let next = self.bytes.get(self.at + 1).copied();
        match self.bytes[self.at] {
            quote @ (b'"' | b'\'') => {
                let end = self.bytes[self.at + 1..].iter().position(|b| *b == quote)?;
                self.at += end + 2;
            }
            b'{' => self.open(Frame::Brace(false), 1),
            b'/' if next == Some(b'>') => {
                self.at += 1;
                self.element()?;
            }
            b'/' if next == Some(b'*') => {
                self.at += 4 + find(&self.bytes[self.at + 2..], b"*/")?;
            }
            b'/' if next == Some(b'/') => self.line(),
            b'>' if closing => self.element()?,
            b'>' => {
                self.at += 1;
                self.frames.last_mut()?.0 = Frame::Children;
            }
            b'<' => self.open(Frame::Tag(false), 1),
            _ => self.at += 1,
        }
        Some(())
    }

    /// The whole element ends here.
    fn element(&mut self) -> Option<()> {
        let (_, open) = self.frames.pop()?;
        self.close(open, 1);
        self.after_value = true;
        Some(())
    }

    fn children(&mut self) -> Option<()> {
        let rest = self.rest();
        let text = rest.iter().position(|byte| matches!(byte, b'<' | b'{'))?;
        let is_end = rest[text..].starts_with(b"</");
        let is_code = rest[text] == b'{';
        self.at += text;
        if is_code {
            self.open(Frame::Brace(false), 1);
        } else if is_end {
            self.at += 2;
            self.frames.last_mut()?.0 = Frame::Tag(true);
        } else {
            self.open(Frame::Tag(false), 1);
        }
        Some(())
    }
}

fn find(bytes: &[u8], wanted: &[u8; 2]) -> Option<usize> {
    bytes.windows(2).position(|two| two == wanted)
}

/// How long `\u0275` in a name is. `None` for a letter that needs no such way of
/// writing it, since the name could then be any.
fn letter(rest: &[u8]) -> Option<usize> {
    let digits = match rest.get(..3)? {
        b"\\u{" => rest.iter().take(12).position(|byte| *byte == b'}')? + 1,
        [b'\\', b'u', _] => 6,
        _ => return None,
    };
    let text = String::from_utf8(unescaped(rest.get(..digits)?)?).ok()?;
    (!text.is_ascii()).then_some(digits)
}

/// Whether the path of a source file is one of a dependency. `None` for what is
/// no path.
pub(super) fn origin(text: &[u8]) -> Option<bool> {
    const ENDS: &[&[u8]] = &[
        b".js", b".mjs", b".cjs", b".jsx", b".ts", b".mts", b".cts", b".tsx", b".json",
    ];
    let is_path = text.len() < 1024
        && ENDS.iter().any(|end| text.ends_with(end))
        && text.contains(&b'/')
        && !text.iter().any(u8::is_ascii_whitespace);
    is_path.then(|| crate::contains(text, b"node_modules/"))
}

/// What a text in quotes or a chunk of a template says. `None` if it is written
/// in a way that has no meaning.
pub(super) fn unescaped(raw: &[u8]) -> Option<Vec<u8>> {
    if !raw.contains(&b'\\') {
        return Some(raw.to_vec());
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut at = 0;
    while let Some(byte) = raw.get(at) {
        at += 1;
        if *byte != b'\\' {
            out.push(*byte);
            continue;
        }
        let escape = *raw.get(at)?;
        at += 1;
        let digits = match escape {
            b'n' => {
                out.push(b'\n');
                continue;
            }
            b't' => {
                out.push(b'\t');
                continue;
            }
            b'r' => {
                out.push(b'\r');
                continue;
            }
            // The line goes on.
            b'\n' => continue,
            b'\r' => {
                at += usize::from(raw.get(at) == Some(&b'\n'));
                continue;
            }
            b'0' => {
                out.push(0);
                continue;
            }
            b'b' | b'f' | b'v' => {
                out.push(match escape {
                    b'b' => 0x08,
                    b'f' => 0x0c,
                    _ => 0x0b,
                });
                continue;
            }
            b'x' => raw.get(at..at + 2)?,
            b'u' if raw.get(at) == Some(&b'{') => {
                let length = raw[at..].iter().take(10).position(|byte| *byte == b'}')?;
                &raw[at..=at + length]
            }
            b'u' => raw.get(at..at + 4)?,
            other => {
                out.push(other);
                continue;
            }
        };
        at += digits.len();
        let digits = std::str::from_utf8(digits).ok()?;
        let digits = digits.trim_start_matches('{').trim_end_matches('}');
        let code = u32::from_str_radix(digits, 16).ok()?;
        // Half of a pair says nothing by itself.
        let letter = char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER);
        out.extend(letter.encode_utf8(&mut [0; 4]).as_bytes());
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(code: &str, dialect: Dialect) -> Result<Vec<&str>, &'static str> {
        let budget = Budget::new(u64::MAX);
        budget.begin(code.len());
        let tokens = read(code.as_bytes(), dialect, &budget)?;
        let texts = tokens.all.iter();
        Ok(texts
            .map(|token| &code[token.start as usize..token.end as usize])
            .collect())
    }

    #[test]
    fn a_slash_divides_or_begins_a_pattern() {
        for (code, expected) in [
            ("a / b / c", &["a", "/", "b", "/", "c"][..]),
            ("(a) / b", &["(", "a", ")", "/", "b"]),
            (
                "if (a) /b/g.test(c)",
                &["if", "(", "a", ")", "/b/g", ".", "test", "(", "c", ")"],
            ),
            ("return /[/\"]/", &["return", "/[/\"]/"]),
            ("x.return / 2", &["x", ".", "return", "/", "2"]),
            ("a++ / 2", &["a", "++", "/", "2"]),
            ("}", &[]),
            ("{} /'/", &["{", "}", "/'/"]),
            ("a?.5:1", &["a", "?", ".5", ":", "1"]),
            ("1..x", &["1.", ".", "x"]),
            ("1e-5-0xe-1", &["1e-5", "-", "0xe", "-", "1"]),
        ] {
            let words = words(code, Dialect::Script).unwrap_or_default();
            assert_eq!(words, expected, "{code}");
        }
    }

    #[test]
    fn templates_and_elements_have_code_in_them() {
        for (code, expected) in [
            ("`a${b}'`", &["`", "a", "${", "b", "}", "'", "`"][..]),
            (
                "`${`${a}`}`",
                &["`", "${", "`", "${", "a", "}", "`", "}", "`"],
            ),
            (
                "x = <p a='\"' b={c}>don't {d}<br/></p>",
                &["x", "=", "<", "{", "c", "}", "{", "d", "}", "<", ">", ">"],
            ),
            ("return <>it's</>", &["return", "<", ">"]),
            ("a < b", &["a", "<", "b"]),
            ("<!-- it's\na\n --> don't", &["a"]),
            ("a <!--b", &["a", "<", "!", "--", "b"]),
        ] {
            assert_eq!(words(code, Dialect::Script).unwrap(), expected, "{code}");
        }
        let generic = words("f = <T,>(a: T) => a", Dialect::TypedMarkup).unwrap();
        assert_eq!(generic.len(), 13);
    }

    #[test]
    fn what_is_no_javascript_is_not_read() {
        for code in [
            "(",
            ")",
            "(]",
            "'",
            "`",
            "`${",
            "/* ",
            "a = /b",
            "<%= a %>",
            "\\u0061()",
        ] {
            assert!(words(code, Dialect::Script).is_err(), "{code}");
        }
    }

    #[test]
    fn texts_are_read_as_they_are_meant() {
        let text = unescaped(
            br"\x6d\u0064\u{35}\'\
",
        )
        .unwrap();
        assert_eq!(text, b"md5'");
        assert_eq!(unescaped(br"\x6"), None);
    }
}
