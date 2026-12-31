//! Scripts of PowerShell: commands with options in words, and .NET's own types,
//! which a script can use as a program does.

use super::{
    super::{
        algorithms::{bouncy_castle, size, tls, Algorithm},
        dotnet::algorithm,
        Evidence,
    },
    dotnet::protocols,
    embedded, iis,
    meaning::{
        alone, is_crypto, is_open, names_any, switch, CipherList, Reader, Setting, BROKEN, CHOSEN,
        ENCRYPTS, KEYED, OPEN, OPEN_NAMED, RUNS, TOO_MUCH, UNKNOWN,
    },
    names::{self, Algorithms},
    shell,
    tree::cut,
    Format,
};
use crate::Budget;
use std::{
    borrow::Cow,
    collections::{BTreeMap, HashSet},
};

/// Brackets in brackets, and values in texts.
const MAX_DEEP: usize = 50;

#[derive(Clone, PartialEq, Debug)]
enum Kind {
    /// A command, an option or a number.
    Word,
    /// In quotes, with a mark for each value that is put in.
    Text,
    /// `$name`
    Variable,
    /// `[System.Type]`
    Type,
    /// `::Name` and `.Name` behind a value.
    Static,
    Member,
    Open(char),
    Close,
    /// A line or a command ends.
    End,
    Pipe,
    Comma,
    /// `=`, `+=`
    Set,
    /// `@name`, which gives a command its options.
    Splat,
    Other,
}

struct Token {
    kind: Kind,
    text: String,
    line: u32,
    /// Where a bracket is closed.
    ends: usize,
}

impl Token {
    fn is(&self, kind: &Kind) -> bool {
        self.kind == *kind
    }

    /// What it stands for, as far as the script says it.
    fn value(&self) -> String {
        match self.kind {
            Kind::Variable if is_crypto(&self.text) => OPEN_NAMED.to_string(),
            Kind::Variable => OPEN.to_string(),
            _ => self.text.clone(),
        }
    }
}

struct Lexer<'t> {
    text: &'t str,
    at: usize,
    line: u32,
    tokens: Vec<Token>,
    /// The brackets that are open.
    open: Vec<usize>,
    /// Commands within a text: `"a $(Get-FileHash b)"`.
    inner: Vec<(String, u32)>,
}

/// The line where it can't be read any more.
type Read<T> = Result<T, u32>;

fn is_part(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

impl Lexer<'_> {
    fn rest(&self) -> &str {
        &self.text[self.at..]
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn skip(&mut self, length: usize) {
        let passed = &self.text[self.at..self.at + length];
        self.line += passed.bytes().filter(|byte| *byte == b'\n').count() as u32;
        self.at += length;
    }

    fn push(&mut self, kind: Kind, text: &str, line: u32) {
        self.tokens.push(Token {
            kind,
            text: text.to_owned(),
            line,
            ends: usize::MAX,
        });
    }

    /// Whether what follows belongs to the value right before it.
    fn is_joined(&self) -> bool {
        let before = self.text[..self.at].chars().next_back();
        let is_value = self.tokens.last().is_some_and(|token| {
            matches!(
                token.kind,
                Kind::Variable
                    | Kind::Close
                    | Kind::Type
                    | Kind::Static
                    | Kind::Member
                    | Kind::Text
            )
        });
        is_value && before.is_some_and(|c| !c.is_whitespace())
    }

    /// Nothing but a value can be here, so a word is a command.
    fn is_start(&self) -> bool {
        self.tokens.last().is_none_or(|token| {
            matches!(
                token.kind,
                Kind::End | Kind::Pipe | Kind::Set | Kind::Open('{' | '(' | '$')
            )
        })
    }

    fn all(&mut self) -> Read<()> {
        while let Some(letter) = self.peek() {
            let line = self.line;
            let rest = &self.text[self.at..];
            match letter {
                '\n' => {
                    self.skip(1);
                    self.push(Kind::End, "", line);
                }
                _ if letter.is_whitespace() => self.skip(letter.len_utf8()),
                '`' => {
                    // The next line belongs to this one, or a letter is itself.
                    let next = rest[1..].chars().next().map_or(0, char::len_utf8);
                    let length = if rest[1..].starts_with("\r\n") {
                        2
                    } else {
                        next
                    };
                    self.skip(1 + length);
                }
                '#' => {
                    let end = rest.find('\n').unwrap_or(rest.len());
                    self.skip(end);
                }
                '<' if rest.starts_with("<#") => {
                    let end = rest.find("#>").ok_or(line)?;
                    self.skip(end + 2);
                }
                '@' if rest.starts_with("@\"") || rest.starts_with("@'") => {
                    let quote = &rest[1..2];
                    let begin = rest.find('\n').ok_or(line)?;
                    let end = format!("\n{quote}@");
                    let length = rest[begin..].find(&end).ok_or(line)?;
                    let text = rest.get(begin + 1..begin + length).unwrap_or_default();
                    if quote == "\"" {
                        self.within(text, line + 1);
                    }
                    let text = match quote {
                        "\"" => filled(text),
                        _ => text.to_owned(),
                    };
                    self.skip(begin + length + end.len());
                    self.push(Kind::Text, &text, line + 1);
                }
                '@' if rest[1..].starts_with(is_part) => {
                    let end = rest[1..]
                        .find(|c| !is_part(c))
                        .map_or(rest.len(), |at| at + 1);
                    self.skip(end);
                    self.push(Kind::Splat, "", line);
                }
                '\'' => {
                    let mut end = 1;
                    let text = loop {
                        end += rest[end..].find('\'').ok_or(line)? + 1;
                        if !rest[end..].starts_with('\'') {
                            break rest[1..end - 1].replace("''", "'");
                        }
                        end += 1;
                    };
                    self.skip(end);
                    self.push(Kind::Text, &text, line);
                }
                '"' => {
                    let end = quoted(rest, 0).ok_or(line)?;
                    let text = filled(&rest[1..end - 1]);
                    self.within(&rest[1..end - 1], line);
                    self.skip(end);
                    self.push(Kind::Text, &text, line);
                }
                '$' if rest.starts_with("$(") => {
                    self.skip(2);
                    self.opens('$', line)?;
                }
                '$' => {
                    let end = match rest.as_bytes().get(1) {
                        // `${{ github.ref }}` is filled in before it runs.
                        Some(b'{') if rest.starts_with("${{") => rest.find("}}").ok_or(line)? + 2,
                        Some(b'{') => rest.find('}').ok_or(line)? + 1,
                        Some(b'_' | b'?' | b'$' | b'^') if !rest[2..].starts_with(is_part) => 2,
                        // `$env:NAME`, `$script:name`
                        _ => rest[1..]
                            .char_indices()
                            .find(|(at, c)| {
                                let next = rest[at + 1 + c.len_utf8()..].chars().next();
                                !is_part(*c) && !(*c == ':' && next.is_some_and(is_part))
                            })
                            .map_or(rest.len(), |(at, _)| at + 1),
                    };
                    let name = rest[1..end].trim_matches(['{', '}']).to_ascii_lowercase();
                    self.skip(end);
                    self.push(Kind::Variable, &name, line);
                }
                '[' if self.is_joined() => {
                    self.skip(1);
                    self.opens('[', line)?;
                }
                '[' => {
                    let is_name = |c: char| is_part(c) || ".+, `[]".contains(c);
                    let end = rest
                        .find(']')
                        .filter(|end| rest[1..*end].chars().all(is_name));
                    match end {
                        // `[Parameter(Mandatory)]` and others say nothing.
                        None => {
                            self.skip(1);
                            self.opens('@', line)?;
                        }
                        Some(end) => {
                            // `[byte[]]`
                            let more = rest[end + 1..].starts_with(']');
                            let name = rest[1..end].trim_end_matches('[').trim().to_owned();
                            self.skip(end + 1 + usize::from(more));
                            self.push(Kind::Type, &name, line);
                        }
                    }
                }
                ':' if rest.starts_with("::") => {
                    let name = &rest[2..];
                    let end = name.find(|c| !is_part(c)).unwrap_or(name.len());
                    let name = name[..end].to_owned();
                    self.skip(2 + end);
                    self.push(Kind::Static, &name, line);
                }
                '.' if self.is_joined() => {
                    let name = &rest[1..];
                    let end = name.find(|c| !is_part(c)).unwrap_or(name.len());
                    let name = name[..end].to_owned();
                    self.skip(1 + end);
                    self.push(Kind::Member, &name, line);
                }
                '@' if rest.starts_with("@(") || rest.starts_with("@{") => {
                    let open = if rest.starts_with("@(") { '(' } else { '{' };
                    self.skip(2);
                    self.opens(open, line)?;
                }
                '(' | '{' => {
                    self.skip(1);
                    self.opens(letter, line)?;
                }
                ')' | '}' | ']' => {
                    self.skip(1);
                    // One that opened nothing is left out.
                    if let Some(open) = self.open.pop() {
                        self.tokens[open].ends = self.tokens.len();
                        let is_note = self.tokens[open].is(&Kind::Open('@'));
                        let kind = if is_note { Kind::Other } else { Kind::Close };
                        self.push(kind, "", line);
                    }
                }
                ';' => {
                    self.skip(1);
                    self.push(Kind::End, "", line);
                }
                '|' | '&' => {
                    let is_both = rest[1..].starts_with(letter);
                    self.skip(1 + usize::from(is_both));
                    let kind = match (letter, is_both) {
                        (_, true) => Kind::End,
                        ('|', _) => Kind::Pipe,
                        // It runs what follows.
                        _ if self.is_start() => Kind::Other,
                        _ => Kind::End,
                    };
                    self.push(kind, &letter.to_string(), line);
                }
                ',' => {
                    self.skip(1);
                    self.push(Kind::Comma, "", line);
                }
                '=' => {
                    self.skip(1);
                    self.push(Kind::Set, "", line);
                }
                // `/fd`, an option as programs of Windows have them.
                '/' if !self.is_joined() && rest[1..].starts_with(|c: char| c.is_alphabetic()) => {
                    self.word(line)?;
                }
                '+' | '*' | '/' | '%' | '!' | '<' | '>' | '?' | '^' => {
                    self.skip(1);
                    let is_alone = !self.rest().starts_with(is_part);
                    let is_alias = matches!(letter, '%' | '?') && self.is_start() && is_alone;
                    if !self.rest().starts_with('=') {
                        self.push(Kind::Other, if is_alias { "%" } else { "" }, line);
                    }
                }
                _ => self.word(line)?,
            }
        }
        if self.open.is_empty() {
            Ok(())
        } else {
            Err(self.line)
        }
    }

    fn within(&mut self, text: &str, mut line: u32) {
        let mut rest = text;
        while let Some(at) = rest.find("$(") {
            line += lines(&rest[..at]);
            rest = &rest[at + 1..];
            let end = ended(rest);
            let inside = rest[1..end].strip_suffix(')').unwrap_or(&rest[1..end]);
            self.inner.push((inside.to_owned(), line));
            line += lines(&rest[..end]);
            rest = &rest[end..];
        }
    }

    fn opens(&mut self, bracket: char, line: u32) -> Read<()> {
        if self.open.len() >= MAX_DEEP * 4 {
            return Err(line);
        }
        self.open.push(self.tokens.len());
        self.push(Kind::Open(bracket), "", line);
        Ok(())
    }

    /// `Get-FileHash`, `-Algorithm`, `C:\a.txt`, `rsa:2048`, `/fd`
    fn word(&mut self, line: u32) -> Read<()> {
        let mut text = String::new();
        let is_index = self
            .open
            .last()
            .is_some_and(|open| matches!(self.tokens[*open].kind, Kind::Open('[' | '@')));
        while let Some(letter) = self.peek() {
            let rest = &self.text[self.at..];
            match letter {
                ']' if is_index => break,
                _ if letter.is_whitespace() || ";|&(){},'\"".contains(letter) => break,
                '=' if !text.starts_with('-') && !text.contains(['.', ':', '/']) => break,
                // `-Name:value`
                ':' if text.starts_with('-') => {
                    self.skip(1);
                    break;
                }
                ':' if rest.starts_with("::") => break,
                '`' => {
                    self.skip(1);
                    if self.peek().is_none_or(char::is_whitespace) {
                        // Back to where it means the next line.
                        self.at -= 1;
                        break;
                    }
                    let next = self.peek().unwrap_or_default();
                    text.push(next);
                    self.skip(next.len_utf8());
                }
                '$' => {
                    let end = rest[1..]
                        .find(|c| !is_part(c))
                        .map_or(rest.len(), |at| at + 1);
                    let name = &rest[1..end];
                    text.push(if is_crypto(name) { OPEN_NAMED } else { OPEN });
                    self.skip(end);
                }
                _ => {
                    text.push(letter);
                    self.skip(letter.len_utf8());
                }
            }
        }
        if text.is_empty() {
            // Nothing took it.
            let length = self.peek().map_or(0, char::len_utf8);
            self.skip(length);
            return Ok(());
        }
        self.push(Kind::Word, &text, line);
        Ok(())
    }
}

fn lines(text: &str) -> u32 {
    text.bytes().filter(|byte| *byte == b'\n').count() as u32
}

/// How long a text in double quotes is, with what is put into it. The quotes in
/// `"$(a "b")"` don't end it.
fn quoted(text: &str, deep: usize) -> Option<usize> {
    if deep > MAX_DEEP {
        return None;
    }
    let bytes = text.as_bytes();
    let mut at = 1;
    loop {
        match bytes.get(at)? {
            b'`' => at += 2,
            b'"' if bytes.get(at + 1) == Some(&b'"') => at += 2,
            b'"' => return Some(at + 1),
            b'$' if bytes.get(at + 1) == Some(&b'(') => {
                at += 2;
                let mut open = 1;
                while open > 0 {
                    match bytes.get(at)? {
                        b'`' => at += 1,
                        b'(' => open += 1,
                        b')' => open -= 1,
                        b'"' => at += quoted(text.get(at..)?, deep + 1)? - 1,
                        b'\'' => at += 1 + text.get(at + 1..)?.find('\'')?,
                        _ => {}
                    }
                    at += 1;
                }
            }
            _ => at += 1,
        }
        if at > text.len() {
            return None;
        }
    }
}

/// A text with a mark for each value that is put in.
fn filled(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find(['$', '`', '"']) {
        out.push_str(&rest[..at]);
        let sign = rest.as_bytes()[at];
        rest = &rest[at + 1..];
        match sign {
            b'"' => {
                out.push('"');
                rest = rest.strip_prefix('"').unwrap_or(rest);
            }
            b'`' => {
                let mut letters = rest.chars();
                match letters.next() {
                    Some('n') => out.push('\n'),
                    Some('r' | '0') => {}
                    Some('t') => out.push('\t'),
                    Some(letter) => out.push(letter),
                    None => {}
                }
                rest = letters.as_str();
            }
            _ => {
                let end = match rest.as_bytes().first() {
                    Some(b'(') => ended(rest),
                    Some(b'{') => rest.find('}').map_or(rest.len(), |at| at + 1),
                    _ => rest
                        .find(|c| !(is_part(c) || c == ':'))
                        .unwrap_or(rest.len()),
                };
                if end == 0 {
                    out.push('$');
                    continue;
                }
                let is_named = is_crypto(&rest[..end]);
                out.push(if is_named { OPEN_NAMED } else { OPEN });
                rest = &rest[end..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Where the bracket ends that a text begins with.
fn ended(text: &str) -> usize {
    let mut open = 0;
    for (at, byte) in text.bytes().enumerate() {
        match byte {
            b'(' => open += 1,
            b')' => open -= 1,
            _ => {}
        }
        if open == 0 {
            return at + 1;
        }
    }
    text.len()
}

pub(super) fn read(reader: &mut Reader, text: &str) {
    if reader.file.budget.spend(text.len()).is_none() {
        return reader.missed("", 1, TOO_MUCH);
    }
    let whole = crate::crypto::ended(text.as_bytes());
    let text = std::str::from_utf8(&whole).unwrap_or(text);
    // It takes the marks that word processors make for its own.
    let is_mark = |c: char| ('\u{2013}'..='\u{201e}').contains(&c);
    let plain = text.contains(is_mark).then(|| {
        let plain = text.replace(['\u{2013}', '\u{2014}', '\u{2015}'], "-");
        let plain = plain.replace(['\u{201c}', '\u{201d}', '\u{201e}'], "\"");
        plain.replace(['\u{2018}', '\u{2019}', '\u{201a}', '\u{201b}'], "'")
    });
    let text = plain.as_deref().unwrap_or(text);
    let mut lexer = Lexer {
        text: text.trim_start_matches('\u{feff}'),
        at: 0,
        line: 1,
        tokens: Vec::new(),
        open: Vec::new(),
        inner: Vec::new(),
    };
    if let Err(line) = lexer.all() {
        reader.missed("", line, BROKEN);
    }
    let Lexer { tokens, inner, .. } = lexer;
    let is = |token: &Token, text: &str| token.text.eq_ignore_ascii_case(text);
    let uses_names = tokens.windows(3).any(|three| {
        is(&three[0], "using")
            && is(&three[1], "namespace")
            && is(&three[2], "System.Security.Cryptography")
    });
    let functions = tokens.windows(2).filter(|two| is(&two[0], "function"));
    let functions = functions.map(|two| two[1].text.to_ascii_lowercase());
    let script = Script {
        uses_names,
        own: functions.collect(),
        tokens,
    };
    script.all(reader);
    for (text, line) in inner {
        embedded(reader, "$()", &text, line, false, Some(Format::Powershell));
    }
}

/// A cipher that a variable has, which later lines say more of.
struct Made {
    algorithm: Algorithm,
    shown: String,
    line: u32,
}

struct Script {
    tokens: Vec<Token>,
    /// `using namespace System.Security.Cryptography`
    uses_names: bool,
    /// The names of its own functions.
    own: HashSet<String>,
}

/// An option of a command, or a value without one.
struct Given {
    /// In small letters.
    name: String,
    value: String,
    line: u32,
}

/// Words that begin a line and are no command.
const WORDS: &[&str] = &[
    "begin",
    "break",
    "catch",
    "class",
    "continue",
    "do",
    "dynamicparam",
    "else",
    "elseif",
    "end",
    "enum",
    "exit",
    "filter",
    "finally",
    "for",
    "foreach",
    "function",
    "if",
    "in",
    "param",
    "process",
    "return",
    "switch",
    "throw",
    "trap",
    "try",
    "until",
    "using",
    "while",
];

/// They show, keep, load or remove something, whatever it is called.
const PLAIN: &[&str] = &[
    "context",
    "describe",
    "import-localizeddata",
    "import-module",
    "install-module",
    "install-package",
    "it",
    "join-path",
    "new-alias",
    "new-variable",
    "save-module",
    "should",
    "sort-object",
    "split-path",
    "update-module",
];
/// The same by how their names begin.
const VERBS: &[&str] = &[
    "clear-",
    "convertfrom-",
    "convertto-",
    "copy-",
    "disable-",
    "export-",
    "find-",
    "foreach-",
    "format-",
    "get-",
    "group-",
    "measure-",
    "move-",
    "out-",
    "read-",
    "remove-",
    "rename-",
    "resolve-",
    "select-",
    "show-",
    "test-",
    "uninstall-",
    "where-",
    "write-",
];
/// Options that have no value behind them.
const ALONE: &[&str] = &[
    "asbytestream",
    "asplaintext",
    "cmsignature",
    "confirm",
    "disablekeepalive",
    "file",
    "force",
    "nologo",
    "noninteractive",
    "noprofile",
    "passthru",
    "raw",
    "recurse",
    "skipcertificatecheck",
    "usebasicparsing",
    "usedefaultcredentials",
    "usessl",
    "verbose",
    "wait",
    "whatif",
];

impl Script {
    fn get(&self, at: usize, kind: &Kind) -> Option<&Token> {
        self.tokens.get(at).filter(|token| token.is(kind))
    }

    fn all(&self, reader: &mut Reader) {
        let mut made: BTreeMap<String, Made> = BTreeMap::new();
        // The variable that this line gives a value.
        let mut target: Option<&str> = None;
        let mut is_start = true;
        let mut at = 0;
        while let Some(token) = self.tokens.get(at) {
            if reader.file.budget.spend(8).is_none() {
                reader.missed("", token.line, TOO_MUCH);
                break;
            }
            let known = target.map(str::to_owned);
            let mut keep = |algorithm: Algorithm, shown: String, line: u32| {
                let is_cipher = algorithm.primitive == Some("block-cipher");
                let name = known.clone().filter(|_| is_cipher)?;
                let own = Made {
                    algorithm,
                    shown,
                    line,
                };
                made.insert(name, own)
            };
            let word = token.text.to_ascii_lowercase();
            let is_word = token.is(&Kind::Word) && is_start && WORDS.contains(&&*word);
            let is_set = self.get(at + 1, &Kind::Set).is_some();
            let mut next = at + 1;
            match token.kind {
                Kind::Type => self.of_type(reader, at, target.is_some(), &mut keep),
                Kind::Word | Kind::Text if is_start && is_set => {
                    self.set(reader, &token.text, at + 2);
                }
                Kind::Word if is_word => match &*word {
                    // Its own name comes next.
                    "function" | "filter" | "class" | "enum" => next += 1,
                    "using" => {
                        while self
                            .tokens
                            .get(next)
                            .is_some_and(|next| !next.is(&Kind::End))
                        {
                            next += 1;
                        }
                    }
                    _ => {}
                },
                Kind::Word if is_start && word == "." => self.runs(reader, at + 1, &mut keep),
                Kind::Word if is_start => {
                    self.command(reader, at, target.is_some(), &mut keep);
                }
                Kind::Other if token.text == "&" => self.runs(reader, at + 1, &mut keep),
                Kind::Variable if is_set => {
                    self.set(reader, &token.text, at + 2);
                    target = Some(&token.text);
                }
                Kind::Variable => self.property(reader, at, &mut made),
                Kind::Member => self.method(reader, at),
                _ => {}
            }
            if matches!(token.kind, Kind::End | Kind::Open('{')) {
                target = None;
            }
            // What is behind `else` or `return` is a command again.
            is_start = is_word
                || matches!(
                    token.kind,
                    Kind::End | Kind::Pipe | Kind::Set | Kind::Open('{' | '(' | '$')
                );
            at = next;
        }
        for made in made.into_values() {
            let Made {
                algorithm,
                shown,
                line,
            } = made;
            reader.found(algorithm, None, &shown, line, Evidence::OwnCall);
        }
        self.registry(reader);
    }

    /// `name = value`, also in a table: `@{ Algorithm = 'SHA256' }`.
    fn set(&self, reader: &mut Reader, name: &str, at: usize) {
        let is_known = |token: &&Token| matches!(token.kind, Kind::Text | Kind::Word);
        let Some(value) = self.tokens.get(at).filter(is_known) else {
            return;
        };
        // It ends there, so it isn't the name of a command.
        let is_end = |token: &Token| matches!(token.kind, Kind::End | Kind::Close | Kind::Comma);
        if !self.tokens.get(at + 1).is_none_or(is_end) {
            return;
        }
        let name = name.rsplit(':').next().unwrap_or(name);
        if value.text.contains('\n') {
            return embedded(reader, name, &value.text, value.line, false, None);
        }
        setting(reader, name, name, &value.text, value.line);
    }

    /// What is written as one value, and where it ends. Whatever has to be worked
    /// out is open.
    fn value(&self, at: usize) -> (String, usize) {
        let mut out = String::new();
        let mut at = at;
        loop {
            let Some(token) = self.tokens.get(at) else {
                return (out, at);
            };
            match token.kind {
                Kind::Open(_) => {
                    let end = token.ends.min(self.tokens.len());
                    // `('a', 'b')` is a list, unless it is a long one.
                    let inside = self.tokens.get(at + 1..end).unwrap_or_default();
                    let is_plain =
                        |token: &Token| matches!(token.kind, Kind::Text | Kind::Comma | Kind::End);
                    if inside.len() < 64 && inside.iter().all(is_plain) {
                        let texts = inside.iter().filter(|token| token.is(&Kind::Text));
                        let texts: Vec<_> = texts.map(|token| &*token.text).collect();
                        out.push_str(&texts.join(","));
                    } else {
                        out.push(OPEN);
                    }
                    at = end.saturating_add(1);
                }
                Kind::Type => {
                    at += 1;
                    match self.get(at, &Kind::Static) {
                        // `[System.Net.SecurityProtocolType]::Tls12`
                        Some(name) => {
                            out.push_str(&name.text);
                            at += 1;
                        }
                        // `[type]'value'`
                        None if self.get(at, &Kind::Text).is_some() => continue,
                        None => {}
                    }
                }
                Kind::Word | Kind::Text | Kind::Variable => {
                    out.push_str(&token.value());
                    at += 1;
                }
                _ => return (out, at),
            }
            // `$a.b(c)`, `$a[1]`
            while let Some(token) = self.tokens.get(at) {
                match token.kind {
                    Kind::Member | Kind::Static => {
                        out.push(if is_crypto(&token.text) {
                            OPEN_NAMED
                        } else {
                            OPEN
                        });
                        at += 1;
                        if let Some(open) = self.get(at, &Kind::Open('(')) {
                            at = open.ends.saturating_add(1);
                        }
                    }
                    Kind::Open('[') => at = token.ends.saturating_add(1),
                    _ => break,
                }
            }
            if self.get(at, &Kind::Comma).is_none() {
                return (out, at);
            }
            out.push(',');
            at += 1;
            while self.get(at, &Kind::End).is_some() {
                at += 1;
            }
        }
    }

    /// Everything that a command is given, up to its end. `None` when that is more
    /// than is looked at of one file.
    fn call(&self, budget: &Budget, at: usize) -> Option<Call> {
        let line = self.tokens[at].line;
        let mut call = Call {
            name: String::new(),
            shown: String::new(),
            given: Vec::new(),
            words: Vec::new(),
            line,
            has_splat: false,
        };
        let mut at = at + 1;
        while let Some(token) = self.tokens.get(at) {
            budget.spend(32 + token.text.len())?;
            let line = token.line;
            match token.kind {
                Kind::End | Kind::Pipe | Kind::Close => break,
                Kind::Splat => {
                    call.has_splat = true;
                    at += 1;
                }
                Kind::Word if is_option(&token.text) => {
                    call.words.push(token.text.clone());
                    let name = token.text[1..].to_ascii_lowercase();
                    at += 1;
                    let has_value = !ALONE.contains(&&*name)
                        && self.tokens.get(at).is_some_and(|next| match next.kind {
                            Kind::Word => !is_option(&next.text),
                            Kind::Text | Kind::Variable | Kind::Type | Kind::Open(_) => true,
                            _ => false,
                        });
                    let mut value = String::new();
                    if has_value {
                        (value, at) = self.value(at);
                        call.words.push(value.clone());
                    }
                    call.given.push(Given { name, value, line });
                }
                Kind::Word | Kind::Text | Kind::Variable | Kind::Type | Kind::Open(_) => {
                    let (value, end) = self.value(at);
                    // `a(1)` is what New-Object is given.
                    at = end.max(at + 1);
                    call.words.push(value.clone());
                    let name = String::new();
                    call.given.push(Given { name, value, line });
                }
                _ => at += 1,
            }
        }
        Some(call)
    }

    fn command(&self, reader: &mut Reader, at: usize, is_kept: bool, keep: Keep) {
        let written = self.tokens[at].value();
        // Numbers and what is behind an operator.
        if written.starts_with(|c: char| c.is_ascii_digit() || c == '-') {
            return;
        }
        // `Microsoft.PowerShell.Utility\Get-FileHash`, `C:\bin\openssl.exe`
        let last = written.rsplit(['\\', '/']).next().unwrap_or(&written);
        let name = last.to_ascii_lowercase();
        let Some(mut call) = self.call(reader.file.budget, at) else {
            return;
        };
        if name.ends_with(".ps1") || name.ends_with(".psm1") {
            return needs(reader, last, call.line);
        }
        let is_exe = name.ends_with(".exe");
        let ends = [".exe", ".cmd", ".bat", ".com"];
        let base = ends.iter().find_map(|end| name.strip_suffix(end));
        call.name = base.unwrap_or(&name).to_owned();
        call.shown = match self.own.contains(&call.name) || is_command(&call.name) {
            true => cut(last).into_owned(),
            false => "a command".to_owned(),
        };
        if self.own.contains(&call.name) {
            // What it does is read where it is written.
            return call.options(reader);
        }
        if call.name == "new-object" {
            let Some(kind) = call.option(&["typename"]).or_else(|| call.nth(0)) else {
                return;
            };
            let kind = kind.to_owned();
            let numbers = self.numbers(at, call.line);
            let line = call.line;
            return self.of_kind(reader, &kind, "new", &numbers, line, is_kept, keep);
        }
        call.run(reader, is_exe);
    }

    /// The numbers and texts that are given behind a type, in the same command.
    fn numbers(&self, at: usize, _line: u32) -> Vec<String> {
        let rest = self.tokens[at..].iter().take(64);
        let rest = rest.take_while(|token| !matches!(token.kind, Kind::End | Kind::Pipe));
        let known = rest.filter(|token| matches!(token.kind, Kind::Word | Kind::Text));
        known.skip(1).map(|token| token.text.clone()).collect()
    }

    /// What `&` and `.` run.
    fn runs(&self, reader: &mut Reader, at: usize, keep: Keep) {
        let Some(token) = self.tokens.get(at) else {
            return;
        };
        let line = token.line;
        match token.kind {
            Kind::Open('{') => {}
            Kind::Word | Kind::Text => {
                let last = token.text.rsplit(['\\', '/']).next().unwrap_or_default();
                match last.chars().all(|c| matches!(c, OPEN | OPEN_NAMED)) {
                    true => reader.missed("", line, RUNS),
                    false => self.command(reader, at, false, keep),
                }
            }
            // `. $PSScriptRoot\a.ps1`, `. (Join-Path $PSScriptRoot 'a.ps1')`
            Kind::Variable | Kind::Open('(') => {
                let is_joined = |next: &&Token| next.text.starts_with(['\\', '/']);
                let end = token.ends.min(self.tokens.len()).min(at + 64);
                let file = match token.kind {
                    Kind::Variable => self.get(at + 1, &Kind::Word).filter(is_joined),
                    _ => self.tokens.get(at..end).and_then(|inside| {
                        let mut words = inside.iter().rev();
                        words.find(|token| matches!(token.kind, Kind::Word | Kind::Text))
                    }),
                };
                let name = file.map(|file| file.text.rsplit(['\\', '/']).next().unwrap_or(""));
                let is_script = |name: &&str| {
                    let name = name.to_ascii_lowercase();
                    name.ends_with(".ps1") || name.ends_with(".psm1")
                };
                match name.filter(is_script) {
                    Some(name) => needs(reader, name, line),
                    None => reader.missed("", line, RUNS),
                }
            }
            _ => reader.missed("", line, RUNS),
        }
    }

    /// `[System.Security.Cryptography.SHA256]::Create()`
    fn of_type(&self, reader: &mut Reader, at: usize, is_kept: bool, keep: Keep) {
        let token = &self.tokens[at];
        let member = self.get(at + 1, &Kind::Static);
        let Some(member) = member else {
            // `[Security.Cryptography.HashAlgorithmName]'SHA256'`
            if let Some(text) = self.get(at + 1, &Kind::Text) {
                let kind = low_type(&token.text);
                let names = [
                    "net.securityprotocoltype",
                    "security.authentication.sslprotocols",
                ];
                if kind.ends_with("cryptography.hashalgorithmname") {
                    uses(reader, "HashAlgorithmName", &text.text, token.line);
                } else if names.contains(&&*kind) {
                    protocols(reader, "SecurityProtocol", &text.text, token.line);
                }
            }
            return;
        };
        let kind = low_type(&token.text);
        match &*kind {
            "net.securityprotocoltype" | "security.authentication.sslprotocols" => {
                const COMPARES: &[&str] = &[
                    "-band",
                    "-bnot",
                    "-bxor",
                    "-contains",
                    "-eq",
                    "-in",
                    "-like",
                    "-match",
                    "-ne",
                    "-notcontains",
                    "-notin",
                    "-notlike",
                    "-notmatch",
                ];
                let before = at
                    .checked_sub(1)
                    .map(|at| self.tokens[at].text.to_ascii_lowercase());
                let after = self
                    .tokens
                    .get(at + 2)
                    .map(|next| next.text.to_ascii_lowercase());
                let compares =
                    |word: Option<String>| word.is_some_and(|word| COMPARES.contains(&&*word));
                // `.value__` is its number, which is for comparing too.
                let is_number = self.get(at + 2, &Kind::Member).is_some();
                if !is_number && !compares(before) && !compares(after) {
                    protocols(reader, "SecurityProtocol", &member.text, token.line);
                }
            }
            "net.servicepointmanager" if member.text.eq_ignore_ascii_case("securityprotocol") => {
                if self.get(at + 2, &Kind::Set).is_some() {
                    self.protocol(reader, at + 3);
                }
            }
            _ => {
                let given = match self.get(at + 2, &Kind::Open('(')) {
                    Some(open) => {
                        let end = open.ends.min(self.tokens.len()).min(at + 64);
                        let inside = self.tokens.get(at + 3..end).unwrap_or_default();
                        inside
                            .iter()
                            .map(Token::value)
                            .filter(|value| !value.is_empty())
                            .collect()
                    }
                    None => Vec::new(),
                };
                let line = token.line;
                self.of_kind(
                    reader,
                    &token.text,
                    &member.text,
                    &given,
                    line,
                    is_kept,
                    keep,
                );
            }
        }
    }

    /// The value for `ServicePointManager.SecurityProtocol`. The names of versions
    /// in it are told by themselves.
    fn protocol(&self, reader: &mut Reader, at: usize) {
        let mut is_open = false;
        for token in self.tokens[at.min(self.tokens.len())..].iter().take(64) {
            let line = token.line;
            match token.kind {
                Kind::End => break,
                Kind::Text => protocols(reader, "SecurityProtocol", &token.text, line),
                Kind::Word => {
                    let names: &[(u32, &str)] = &[
                        (0x30, "ssl3"),
                        (0xc0, "tls"),
                        (0x300, "tls11"),
                        (0xc00, "tls12"),
                        (0x3000, "tls13"),
                    ];
                    let bits: u32 = token.text.parse().unwrap_or(0);
                    for (_, name) in names.iter().filter(|(bit, _)| bits & bit != 0) {
                        protocols(reader, "SecurityProtocol", name, line);
                    }
                }
                // What it was before is only added to.
                Kind::Variable => is_open = true,
                _ => {}
            }
        }
        if is_open {
            reader.missed("SecurityProtocol", self.tokens[at].line, CHOSEN);
        }
    }

    /// A type of .NET, and what is called of it.
    #[allow(clippy::too_many_arguments)]
    fn of_kind(
        &self,
        reader: &mut Reader,
        kind: &str,
        member: &str,
        given: &[String],
        line: u32,
        is_kept: bool,
        keep: Keep,
    ) {
        let lower = low_type(kind);
        let own = match lower.strip_prefix("security.cryptography.") {
            Some(own) => own,
            None if self.uses_names && !lower.contains('.') => &lower,
            None => {
                let last = kind.rsplit('.').next().unwrap_or(kind);
                if lower.starts_with("org.bouncycastle.") {
                    match bouncy_castle(last) {
                        Some((algorithm, _)) => {
                            reader.found(algorithm, None, &cut(last), line, Evidence::OwnCall);
                        }
                        None if names_any(last) => reader.missed(&shown_type(last), line, UNKNOWN),
                        None => {}
                    }
                } else if lower == "net.security.sslstream" {
                    reader.found(tls(), None, "SslStream", line, Evidence::OwnCall);
                } else if !["net.", "security.", "microsoft."]
                    .iter()
                    .any(|start| lower.starts_with(start))
                    && (names_any(kind) || names_any(member))
                {
                    reader.missed(&shown_type(kind), line, UNKNOWN);
                }
                return;
            }
        };
        if is_open(own) {
            return reader.missed("New-Object", line, CHOSEN);
        }
        let first = given.iter().find(|value| !value.is_empty());
        match own {
            "hashalgorithmname" => return uses(reader, "HashAlgorithmName", member, line),
            "eccurve+namedcurves" => return uses(reader, "NamedCurves", member, line),
            "eccurve" => {
                return match first {
                    Some(name) => uses(reader, "ECCurve", name, line),
                    None => reader.missed("ECCurve", line, UNKNOWN),
                };
            }
            "hashalgorithm"
            | "hmac"
            | "keyedhashalgorithm"
            | "symmetricalgorithm"
            | "asymmetricalgorithm"
            | "cryptoconfig" => {
                if !member.to_ascii_lowercase().starts_with("create") {
                    return;
                }
                // `System.Security.Cryptography.SHA1` is one too.
                let default = match own {
                    "hashalgorithm" => "SHA-1",
                    "symmetricalgorithm" => "AES",
                    "asymmetricalgorithm" => "RSA",
                    _ => "HMAC-SHA-1",
                };
                let name = first.map_or(default, |name| name.rsplit('.').next().unwrap_or(name));
                return uses(reader, "Create", name, line);
            }
            _ => {}
        }
        let Some(proper) = KINDS.iter().find(|kind| {
            let base = SUFFIXES
                .iter()
                .find_map(|end| own.strip_suffix(end))
                .unwrap_or(own);
            kind.eq_ignore_ascii_case(base)
        }) else {
            // Certificates, streams and others choose nothing by themselves.
            if names_any(own) && !own.contains('.') && !own.starts_with("cng") {
                reader.missed(&shown_type(kind), line, UNKNOWN);
            }
            return;
        };
        let member = match &*member.to_ascii_lowercase() {
            "pss" => "Pss",
            "pkcs1" => "Pkcs1",
            member if member.starts_with("oaep") => "Oaep",
            _ => "",
        };
        let Some(algorithm) = algorithm(proper, member) else {
            return;
        };
        let bits = given
            .iter()
            .find_map(|value| value.parse().ok().and_then(size));
        let algorithm = match algorithm.name {
            "RSA" | "DSA" => algorithm.with(bits),
            _ => algorithm,
        };
        if is_kept && algorithm.primitive == Some("block-cipher") {
            keep(algorithm, (*proper).to_owned(), line);
        } else {
            reader.found(algorithm, None, proper, line, Evidence::OwnCall);
        }
    }

    /// `$aes.Mode = 'CBC'`
    fn property(&self, reader: &mut Reader, at: usize, made: &mut BTreeMap<String, Made>) {
        let (Some(member), Some(_)) = (
            self.get(at + 1, &Kind::Member),
            self.get(at + 2, &Kind::Set),
        ) else {
            return;
        };
        let (value, _) = self.value(at + 3);
        let line = member.line;
        let name = member.text.to_ascii_lowercase();
        if let Some(made) = made.get_mut(&self.tokens[at].text) {
            match &*name {
                "mode" if is_open(&value) => reader.missed("Mode", line, CHOSEN),
                "mode" => {
                    made.algorithm = made.algorithm.in_mode(&value.to_ascii_lowercase());
                }
                "keysize" => match value.parse().ok().and_then(size) {
                    Some(size) => made.algorithm = made.algorithm.with(Some(size)),
                    None => reader.missed("KeySize", line, CHOSEN),
                },
                _ => {}
            }
            return;
        }
        match &*name {
            "sslprotocols" | "sslprotocol" | "securityprotocol" | "enabledsslprotocols" => {
                // A type in it is told by itself.
                if self.get(at + 3, &Kind::Type).is_none() {
                    protocols(reader, &cut(&member.text), &value, line);
                }
            }
            _ if value.is_empty() || value.contains('\n') => {}
            _ => setting(reader, &member.text, &member.text, &value, line),
        }
    }

    /// What is called of a value.
    fn method(&self, reader: &mut Reader, at: usize) {
        let member = &self.tokens[at];
        let Some(open) = self.get(at + 1, &Kind::Open('(')) else {
            return;
        };
        let name = member.text.to_ascii_lowercase();
        let end = open.ends.min(self.tokens.len()).min(at + 64);
        let inside = self.tokens.get(at + 2..end).unwrap_or_default();
        let texts = inside.iter().filter(|token| token.is(&Kind::Text));
        let is_web = ["download", "openread", "openwrite", "upload"]
            .iter()
            .any(|start| name.starts_with(start));
        if is_web {
            let shown = cut(&member.text);
            match inside.first() {
                Some(first) if first.is(&Kind::Text) => {
                    address(reader, &first.text, &shown, member.line);
                }
                Some(first) if first.is(&Kind::Variable) => {
                    reader.missed(&shown, member.line, WEB);
                }
                _ => {}
            }
        } else if ["sign", "verify", "encrypt", "decrypt"]
            .iter()
            .any(|start| name.starts_with(start))
        {
            for token in texts {
                if let Some(algorithms) = names::algorithms(&token.text) {
                    for algorithm in algorithms {
                        reader.found(
                            algorithm,
                            None,
                            &cut(&member.text),
                            token.line,
                            Evidence::OwnCall,
                        );
                    }
                }
            }
        } else if name == "addsslcertificate" {
            // It gives a binding of IIS its certificate.
            reader.found(
                tls(),
                None,
                "AddSslCertificate",
                member.line,
                Evidence::OwnCall,
            );
        } else if names_any(&member.text) {
            reader.missed(&shown_type(&member.text), member.line, UNKNOWN);
        }
    }

    /// Windows has the versions and ciphers of TLS in its registry. A script that
    /// puts them together from pieces can't be read to what it sets.
    fn registry(&self, reader: &mut Reader) {
        for token in &self.tokens {
            if !matches!(token.kind, Kind::Text | Kind::Word) || token.text.len() > 4096 {
                continue;
            }
            let text = token.text.to_ascii_lowercase();
            if !text.contains("schannel\\") || self.is_told(token) {
                continue;
            }
            reader.missed("SCHANNEL", token.line, UNKNOWN);
        }
    }

    /// Whether a command in the same line sets one value there.
    fn is_told(&self, token: &Token) -> bool {
        let start = self.tokens.partition_point(|other| other.line < token.line);
        let line = self.tokens[start..]
            .iter()
            .take_while(|other| other.line == token.line);
        line.take(64).any(|other| {
            let name = other.text.to_ascii_lowercase();
            [
                "new-item",
                "new-itemproperty",
                "set-itemproperty",
                "remove-item",
                "test-path",
                "get-itemproperty",
                "remove-itemproperty",
                "get-item",
                "reg",
                "reg.exe",
            ]
            .contains(&&*name)
        })
    }
}

/// Keeps a cipher for the variable that has it.
type Keep<'k> = &'k mut dyn FnMut(Algorithm, String, u32) -> Option<Made>;

/// Types that stand for an algorithm, as .NET writes them.
const KINDS: &[&str] = &[
    "Aes",
    "AesCcm",
    "AesGcm",
    "ChaCha20Poly1305",
    "DES",
    "DSA",
    "DSASignatureDeformatter",
    "DSASignatureFormatter",
    "ECDiffieHellman",
    "ECDsa",
    "HKDF",
    "HMACMD5",
    "HMACRIPEMD160",
    "HMACSHA1",
    "HMACSHA256",
    "HMACSHA384",
    "HMACSHA3_256",
    "HMACSHA3_384",
    "HMACSHA3_512",
    "HMACSHA512",
    "MACTripleDES",
    "MD5",
    "MLDsa",
    "MLKem",
    "PasswordDeriveBytes",
    "ProtectedData",
    "ProtectedMemory",
    "RC2",
    "RIPEMD160",
    "RSA",
    "RSAEncryptionPadding",
    "RSAOAEPKeyExchangeDeformatter",
    "RSAOAEPKeyExchangeFormatter",
    "RSAPKCS1KeyExchangeDeformatter",
    "RSAPKCS1KeyExchangeFormatter",
    "RSAPKCS1SignatureDeformatter",
    "RSAPKCS1SignatureFormatter",
    "RSASignaturePadding",
    "Rfc2898DeriveBytes",
    "Rijndael",
    "SHA1",
    "SHA256",
    "SHA384",
    "SHA3_256",
    "SHA3_384",
    "SHA3_512",
    "SHA512",
    "Shake128",
    "Shake256",
    "SlhDsa",
    "TripleDES",
];
/// Who implements them.
const SUFFIXES: &[&str] = &["cryptoserviceprovider", "openssl", "managed", "cng"];

/// The name of a type without what PowerShell lets one leave out.
fn low_type(name: &str) -> String {
    let name = name
        .split(',')
        .next()
        .unwrap_or(name)
        .trim()
        .to_ascii_lowercase();
    match name.strip_prefix("system.") {
        Some(rest) => rest.to_owned(),
        None => name,
    }
}

/// Anything that can't be a type's name is not repeated.
fn shown_type(name: &str) -> Cow<'_, str> {
    match name
        .chars()
        .all(|c| c.is_alphanumeric() || "_.+".contains(c))
    {
        true => cut(name),
        false => Cow::Borrowed("New-Object"),
    }
}

fn is_option(word: &str) -> bool {
    word.strip_prefix('-')
        .is_some_and(|name| name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '-'))
}

const WEB: &str = "connects to an address that is only known when it runs";

/// What is at this address is asked for.
fn address(reader: &mut Reader, uri: &str, shown: &str, line: u32) {
    let start = uri.split("://").next().unwrap_or_default();
    if is_https(uri) {
        reader.found(tls(), None, shown, line, Evidence::OwnCall);
    } else if is_open(start) {
        reader.missed(shown, line, WEB);
    }
}

pub(super) fn is_https(text: &str) -> bool {
    let start = text.trim_start_matches(['"', '\'']).get(..8);
    start.is_some_and(|start| start.eq_ignore_ascii_case("https://"))
}

fn setting(reader: &mut Reader, name: &str, shown: &str, value: &str, line: u32) {
    reader.setting(&Setting {
        name: &cut(name),
        shown: &cut(shown).replace([OPEN, OPEN_NAMED], "?"),
        value,
        line,
        tls: false,
        named: false,
        kind: "",
        beside: &alone,
    });
}

/// Algorithms by names of Windows, .NET and others, one or several.
fn uses(reader: &mut Reader, shown: &str, value: &str, line: u32) {
    let parts = value.split([',', ' ']).map(str::trim);
    for part in parts.filter(|part| !part.is_empty()) {
        match known(part) {
            Some(algorithms) => {
                for algorithm in algorithms {
                    reader.found(algorithm, None, shown, line, Evidence::OwnCall);
                }
            }
            None if is_open(part) => reader.missed(shown, line, CHOSEN),
            None => reader.missed(shown, line, UNKNOWN),
        }
    }
}

fn known(name: &str) -> Option<Algorithms> {
    let lower = name.to_ascii_lowercase();
    // `ECDSA_nistP256`, `XtsAes256`, `AESGCM256`, `Group14`
    let lower = lower.strip_prefix("ecdsa_").unwrap_or(&lower);
    let tidy = match lower {
        "xtsaes128" | "xts_aes128" => "AES-128-XTS",
        "xtsaes256" | "xts_aes256" => "AES-256-XTS",
        "gcmaes128" => "AES-128-GCM",
        "gcmaes192" => "AES-192-GCM",
        "gcmaes256" => "AES-256-GCM",
        "sha" => "SHA-1",
        "sha196" => "SHA-1",
        // Curves by their numbers.
        "1.2.840.10045.3.1.7" => "nistp256",
        "1.3.132.0.34" => "nistp384",
        "1.3.132.0.35" => "nistp521",
        "1.3.132.0.10" => "secp256k1",
        "dh1" | "group1" => "DH-768",
        "dh2" | "group2" => "DH-1024",
        "dh14" | "group14" => "DH-2048",
        "dh24" | "group24" => "DH-2048",
        "dh19" | "group19" | "ecp256" => "nistp256",
        "dh20" | "group20" | "ecp384" => "nistp384",
        other => other,
    };
    if let Some(bits) = tidy.strip_prefix("DH-") {
        let bits = bits.parse().ok().and_then(size);
        let dh = names::algorithms("DH")?;
        return Some(dh.iter().map(|dh| dh.with(bits)).collect());
    }
    names::algorithms(tidy)
}

struct Call {
    /// In small letters.
    name: String,
    shown: String,
    given: Vec<Given>,
    /// The same as a program outside gets it.
    words: Vec<String>,
    line: u32,
    has_splat: bool,
}

/// Whether this can be what a command is called, by the verb that it begins with.
/// Anything else may be a value that got there by mistake, and is not repeated.
fn is_command(name: &str) -> bool {
    let is_plain = |c: char| c.is_ascii_alphanumeric();
    match name.split_once('-') {
        Some(("manage", "bde")) => true,
        Some((verb, noun)) => {
            COMMON.contains(&verb) && !noun.is_empty() && noun.chars().all(is_plain)
        }
        None => {
            const OWN: &[&str] = &["curl", "iex", "irm", "iwr", "saps", "wget"];
            const PROGRAMS: &[&str] = &[
                "appcmd", "certreq", "certutil", "cipher", "makecert", "netsh", "signtool",
            ];
            OWN.contains(&name) || PROGRAMS.contains(&name) || shell::is_program(name)
        }
    }
}

/// The verbs that commands of PowerShell begin with.
const COMMON: &[&str] = &[
    "add",
    "approve",
    "assert",
    "backup",
    "block",
    "build",
    "checkpoint",
    "clear",
    "close",
    "compare",
    "complete",
    "compress",
    "confirm",
    "connect",
    "convert",
    "convertfrom",
    "convertto",
    "copy",
    "debug",
    "deny",
    "deploy",
    "disable",
    "disconnect",
    "dismount",
    "edit",
    "enable",
    "enter",
    "exit",
    "expand",
    "export",
    "find",
    "format",
    "get",
    "grant",
    "group",
    "hide",
    "import",
    "initialize",
    "install",
    "invoke",
    "join",
    "limit",
    "lock",
    "measure",
    "merge",
    "mount",
    "move",
    "new",
    "open",
    "optimize",
    "out",
    "ping",
    "pop",
    "protect",
    "publish",
    "push",
    "read",
    "receive",
    "redo",
    "register",
    "remove",
    "rename",
    "repair",
    "request",
    "reset",
    "resize",
    "resolve",
    "restart",
    "restore",
    "resume",
    "revoke",
    "save",
    "search",
    "select",
    "send",
    "set",
    "show",
    "skip",
    "split",
    "start",
    "step",
    "stop",
    "submit",
    "suspend",
    "switch",
    "sync",
    "test",
    "trace",
    "unblock",
    "undo",
    "uninstall",
    "unlock",
    "unprotect",
    "unpublish",
    "unregister",
    "update",
    "use",
    "wait",
    "watch",
    "write",
];

/// A script by its name, which is looked for at the end.
pub(super) fn needs(reader: &mut Reader, name: &str, line: u32) {
    if name.is_empty() || is_open(name) {
        return reader.missed("", line, RUNS);
    }
    let place = format!("{}:{}", reader.file.path, reader.at(line));
    reader.into.needs(name, super::super::NO_SCRIPT, place);
}

impl Call {
    /// An option's value. Names can be cut short as long as they are clear.
    fn option(&self, names: &[&str]) -> Option<&str> {
        let is_one = |given: &&Given| {
            names.iter().any(|name| {
                *name == given.name || given.name.len() > 2 && name.starts_with(&given.name)
            })
        };
        Some(&self.given.iter().find(is_one)?.value)
    }

    /// A value without a name.
    fn nth(&self, at: usize) -> Option<&str> {
        let mut values = self.given.iter().filter(|given| given.name.is_empty());
        values.nth(at).map(|given| &*given.value)
    }

    /// What an option names, or what the command takes without it.
    fn or(&self, reader: &mut Reader, names: &[&str], default: Option<&str>) {
        match (self.option(names), default) {
            (Some(value), _) => uses(reader, &self.shown, value, self.line),
            (None, _) if self.has_splat => self.missed(reader, CHOSEN),
            (None, Some(default)) => uses(reader, &self.shown, default, self.line),
            (None, None) => self.missed(reader, KEYED),
        }
    }

    fn missed(&self, reader: &mut Reader, reason: &'static str) {
        reader.missed(&self.shown, self.line, reason);
    }

    fn tls(&self, reader: &mut Reader) {
        reader.found(tls(), None, &self.shown, self.line, Evidence::OwnCall);
    }

    /// Whether a switch is on: `-UseSsl`, `-EncryptData $true`.
    fn is_on(&self, name: &str) -> bool {
        self.option(&[name])
            .is_some_and(|value| switch(value) != Some(false))
    }

    fn run(&self, reader: &mut Reader, is_exe: bool) {
        let line = self.line;
        let uri = self
            .option(&["uri"])
            .or_else(|| self.nth(0))
            .unwrap_or_default();
        match &*self.name {
            "get-filehash" => {
                let own = self.option(&["algorithm"]).or_else(|| self.nth(1));
                match own {
                    Some(name) => uses(reader, &self.shown, name, line),
                    None => self.or(reader, &["algorithm"], Some("SHA256")),
                }
            }
            "new-selfsignedcertificate" => {
                if self.option(&["clonecert"]).is_some() {
                    return self.missed(reader, KEYED);
                }
                self.or(reader, &["hashalgorithm"], Some("SHA256"));
                let kind = self.option(&["keyalgorithm"]).unwrap_or("RSA");
                match kind.eq_ignore_ascii_case("rsa") {
                    true if self.has_splat && self.option(&["keylength"]).is_none() => {}
                    true => {
                        let bits = self.option(&["keylength"]).unwrap_or("2048");
                        if is_open(bits) {
                            uses(reader, &self.shown, "RSA", line);
                            return self.missed(reader, CHOSEN);
                        }
                        uses(reader, &self.shown, &format!("RSA{bits}"), line);
                    }
                    false => uses(reader, &self.shown, kind, line),
                }
            }
            "convertto-securestring" | "convertfrom-securestring" => {
                if ["key", "securekey"]
                    .iter()
                    .any(|name| self.given.iter().any(|given| given.name == *name))
                {
                    uses(reader, &self.shown, "AES", line);
                } else if self.has_splat {
                    self.missed(reader, CHOSEN);
                } else if self.option(&["asplaintext"]).is_none() {
                    // Windows does it with a key of the user, and others not at all.
                    self.missed(reader, KEYED);
                }
            }
            "protect-cmsmessage" | "unprotect-cmsmessage" | "new-tlssessionticketkey" => {
                self.missed(reader, KEYED);
            }
            "set-authenticodesignature" => self.or(reader, &["hashalgorithm"], None),
            "enable-tlsciphersuite" => {
                let suite = self.option(&["name"]).or_else(|| self.nth(0));
                match suite {
                    Some(suite) => {
                        let list = CipherList::of(suite);
                        reader.cipher_list(&list, &self.shown, line, Evidence::Config);
                    }
                    None => self.missed(reader, CHOSEN),
                }
            }
            "enable-tlsecccurve" => {
                let curve = self.option(&["name"]).or_else(|| self.nth(0));
                let curve = curve.unwrap_or_default();
                match names::group(curve) {
                    Some(group) => {
                        reader.named_group(group, &self.shown, line, Evidence::Config);
                    }
                    None => self.missed(reader, if is_open(curve) { CHOSEN } else { UNKNOWN }),
                }
            }
            "enable-bitlocker" => self.or(reader, &["encryptionmethod"], None),
            "set-smbserverconfiguration"
            | "set-smbclientconfiguration"
            | "new-smbshare"
            | "set-smbshare" => {
                if let Some(ciphers) = self.option(&["encryptionciphers"]) {
                    uses(reader, &self.shown, ciphers, line);
                } else if self.is_on("encryptdata") {
                    self.missed(reader, ENCRYPTS);
                }
            }
            "new-netipsecmainmodecryptoproposal"
            | "new-netipsecquickmodecryptoproposal"
            | "set-vpnconnectionipsecconfiguration"
            | "add-vpns2sinterface" => {
                const NAMES: &[&str] = &[
                    "ahhash",
                    "authenticationtransformconstants",
                    "ciphertransformconstants",
                    "dhgroup",
                    "encryption",
                    "encryptionmethod",
                    "esphash",
                    "hash",
                    "integritycheckmethod",
                    "keyexchange",
                    "pfsgroup",
                ];
                let mut is_any = false;
                for given in &self.given {
                    if NAMES.contains(&&*given.name) && !given.value.eq_ignore_ascii_case("none") {
                        is_any = true;
                        uses(reader, &self.shown, &given.value, given.line);
                    }
                }
                if !is_any {
                    self.missed(reader, KEYED);
                }
            }
            "invoke-webrequest" | "invoke-restmethod" | "iwr" | "irm" | "start-bitstransfer"
            | "curl" | "wget"
                if !is_exe && (self.name.contains(['-', 'i']) || self.is_web()) =>
            {
                let uri = match self.name.starts_with("start") {
                    true => self
                        .option(&["source"])
                        .or_else(|| self.nth(0))
                        .unwrap_or_default(),
                    false => uri,
                };
                if let Some(version) = self.option(&["sslprotocol"]) {
                    protocols(reader, &self.shown, version, line);
                } else if uri.is_empty() && self.has_splat {
                    self.missed(reader, WEB);
                } else {
                    address(reader, uri, &self.shown, line);
                }
            }
            "enter-pssession"
            | "new-pssession"
            | "invoke-command"
            | "send-mailmessage"
            | "connect-wsman"
            | "new-wsmansessionoption" => {
                if self.is_on("usessl") {
                    self.tls(reader);
                }
                if self.option(&["hostname", "sshtransport"]).is_some() {
                    let ssh = super::super::algorithms::ssh();
                    reader.found(ssh, None, &self.shown, line, Evidence::OwnCall);
                }
            }
            "invoke-expression" | "iex" => {
                let text = self.option(&["command"]).or_else(|| self.nth(0));
                match text {
                    Some(text) if !text.is_empty() && !is_open(text) => {
                        embedded(
                            reader,
                            &self.shown,
                            text,
                            line,
                            false,
                            Some(Format::Powershell),
                        );
                    }
                    _ => self.missed(reader, RUNS),
                }
            }
            "start-process" | "saps" => {
                let Some(file) = self.option(&["filepath"]).or_else(|| self.nth(0)) else {
                    return;
                };
                let given = self
                    .option(&["argumentlist", "args"])
                    .or_else(|| self.nth(1));
                let given = given.unwrap_or_default().replace(',', " ");
                let text = format!("& '{}' {given}", file.replace('\'', "''"));
                if is_open(file) && file.chars().all(|c| matches!(c, OPEN | OPEN_NAMED)) {
                    return self.missed(reader, RUNS);
                }
                embedded(
                    reader,
                    &self.shown,
                    &text,
                    line,
                    false,
                    Some(Format::Powershell),
                );
            }
            "add-type" => {
                let text = self.option(&["typedefinition", "memberdefinition"]);
                let text = text.or_else(|| self.nth(0)).unwrap_or_default();
                if is_crypto(text) {
                    self.missed(reader, "has source code in it, which is not read yet");
                }
            }
            "new-item" | "new-itemproperty" | "set-itemproperty" => {
                if !self.of_iis(reader) {
                    self.registry(reader);
                }
            }
            "add-webconfigurationproperty" | "set-webconfigurationproperty" => {
                if !self.of_iis(reader) {
                    self.options(reader);
                }
            }
            "reg" => reg(reader, &self.words, line),
            "powershell" | "pwsh" => shell_of_windows(reader, &self.words, line),
            _ if windows(reader, &self.name, &self.shown, &self.words, line) => {}
            _ if shell::is_program(&self.name) => {
                let name = self.name.clone();
                let words = [name]
                    .into_iter()
                    .chain(self.words.iter().cloned())
                    .collect();
                shell::command(reader, words, line);
            }
            _ => self.other(reader),
        }
    }

    /// `curl` and `wget` are other names of Invoke-WebRequest, by their options.
    fn is_web(&self) -> bool {
        [
            "uri",
            "outfile",
            "usebasicparsing",
            "method",
            "body",
            "headers",
        ]
        .iter()
        .any(|name| self.given.iter().any(|given| given.name == *name))
    }

    /// `New-Item IIS:\SslBindings\0.0.0.0!443`, and one setting by its name:
    /// `-Name ftpServer.security.ssl.controlChannelPolicy -Value SslRequire`.
    fn of_iis(&self, reader: &mut Reader) -> bool {
        let is_binding = |given: &Given| {
            let start = given.value.get(..16).unwrap_or_default();
            start.eq_ignore_ascii_case("iis:\\sslbindings")
        };
        if self.name == "new-item" && self.given.iter().any(is_binding) {
            self.tls(reader);
            return true;
        }
        let (Some(name), Some(value)) = (self.option(&["name"]), self.option(&["value"])) else {
            return false;
        };
        if iis::property(reader, name, &self.shown, value, self.line) {
            return true;
        }
        let filter = self.option(&["filter"]).unwrap_or_default();
        let is_web = self.name.ends_with("-webconfigurationproperty");
        if is_web && name.eq_ignore_ascii_case("enabled") {
            let is_digest = filter
                .to_ascii_lowercase()
                .ends_with("digestauthentication");
            if is_digest && switch(value) != Some(false) {
                self.missed(reader, KEYED);
            }
            return true;
        }
        if is_web && !is_open(name) {
            setting(reader, name, &self.shown, value, self.line);
        }
        is_web
    }

    /// `…\SCHANNEL\Protocols\TLS 1.2\Server` with `Enabled` as 1.
    fn registry(&self, reader: &mut Reader) {
        let texts = self.given.iter().map(|given| &*given.value);
        let mut paths = texts.filter(|text| is_schannel(text));
        let Some(path) = paths.next() else {
            return self.options(reader);
        };
        // A place without a value says nothing yet.
        if let Some(name) = self.option(&["name"]) {
            let value = self.option(&["value"]).unwrap_or_default();
            schannel(reader, path, name, value, self.line);
        }
    }

    /// Options say what they are for, whatever the command is.
    fn options(&self, reader: &mut Reader) {
        for given in self.given.iter().filter(|given| !given.name.is_empty()) {
            if given.value.contains('\n') {
                continue;
            }
            let value = match &*given.value {
                "" => "true",
                value => value,
            };
            let is_word = given
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-');
            if !is_word {
                continue;
            }
            let shown = format!("{} -{}", self.shown, given.name);
            setting(reader, &given.name, &shown, value, given.line);
        }
    }

    fn other(&self, reader: &mut Reader) {
        let name = &*self.name;
        let is_plain = PLAIN.contains(&name) || VERBS.iter().any(|verb| name.starts_with(verb));
        if !is_plain {
            if names_any(name) {
                self.missed(reader, UNKNOWN);
            }
            for given in self.given.iter().filter(|given| given.name.is_empty()) {
                if given.value.len() < 80 && known(&given.value).is_some() {
                    self.missed(reader, UNKNOWN);
                }
            }
            self.options(reader);
        }
    }
}

/// The language of a script that nothing else tells: a shell's, unless it is
/// written as only those of Windows are.
pub(super) fn guess(text: &str) -> Format {
    let near = &text[..text.floor_char_boundary(1 << 12)];
    let mut rows = near.lines().map(str::trim_start);
    let first = rows.next().unwrap_or_default().to_ascii_lowercase();
    if first.starts_with("powershell") || first.starts_with("cmd ") || first.starts_with("cmd.exe")
    {
        return Format::Batch;
    }
    if first.starts_with("#!") {
        return Format::Shell;
    }
    let is_own = |row: &str| {
        let word = row.split([' ', ';']).next().unwrap_or_default();
        let is_named = word.starts_with(|c: char| c.is_ascii_uppercase()) && word.contains('-');
        // `$name = value`
        let is_set = word.starts_with('$') && row[word.len()..].trim_start().starts_with('=');
        is_named && is_command(&word.to_ascii_lowercase()) || is_set
    };
    match near.contains("$env:") || rows.chain([&*first]).any(is_own) || is_own(near) {
        true => Format::Powershell,
        false => Format::Shell,
    }
}

/// `powershell -Command "..."`, `pwsh -File a.ps1`
pub(super) fn shell_of_windows(reader: &mut Reader, words: &[String], line: u32) {
    let mut words = words.iter();
    while let Some(word) = words.next() {
        let option = word.trim_start_matches(['-', '/']).to_ascii_lowercase();
        let is_option = word.starts_with(['-', '/']);
        let has = |name: &str| is_option && !option.is_empty() && name.starts_with(&*option);
        if has("command") {
            let text = words.map(String::as_str).collect::<Vec<_>>().join(" ");
            return embedded(
                reader,
                "powershell",
                &text,
                line,
                false,
                Some(Format::Powershell),
            );
        }
        if has("file") {
            if let Some(path) = words.next() {
                let name = path.rsplit(['\\', '/']).next().unwrap_or(path);
                needs(reader, name, line);
            }
            return;
        }
        if has("encodedcommand") || is_option && option == "ec" {
            let text = words.next().and_then(|text| decoded(text));
            return match text {
                Some(text) => {
                    embedded(
                        reader,
                        "powershell",
                        &text,
                        line,
                        true,
                        Some(Format::Powershell),
                    );
                }
                None => reader.missed("powershell", line, RUNS),
            };
        }
        const TAKES: &[&str] = &[
            "configurationname",
            "custompipename",
            "ep",
            "ex",
            "executionpolicy",
            "inputformat",
            "outputformat",
            "settingsfile",
            "version",
            "windowstyle",
            "workingdirectory",
            "w",
        ];
        if is_option {
            if TAKES.iter().any(|name| name.starts_with(&*option))
                && !"noprofile".starts_with(&*option)
            {
                words.next();
            }
            continue;
        }
        // The rest is the command.
        let rest = words.map(String::as_str);
        let text = [&**word]
            .into_iter()
            .chain(rest)
            .collect::<Vec<_>>()
            .join(" ");
        return embedded(
            reader,
            "powershell",
            &text,
            line,
            false,
            Some(Format::Powershell),
        );
    }
}

/// Base64 of UTF-16, which is how a command can be given in one word.
fn decoded(text: &str) -> Option<String> {
    let bytes = super::super::material::base64(text.as_bytes())?;
    let (units, _) = bytes.as_chunks::<2>();
    let units: Vec<_> = units.iter().map(|two| u16::from_le_bytes(*two)).collect();
    String::from_utf16(&units).ok()
}

/// Programs that Windows brings, and those for its developers. `false` if it is
/// none of them.
pub(super) fn windows(
    reader: &mut Reader,
    name: &str,
    shown: &str,
    words: &[String],
    line: u32,
) -> bool {
    let low: Vec<_> = words
        .iter()
        .map(|word| word.trim_start_matches(['-', '/']).to_ascii_lowercase())
        .collect();
    let after = |options: &[&str]| {
        let at = (0..words.len())
            .find(|at| words[*at].starts_with(['-', '/']) && options.contains(&&*low[*at]))?;
        words.get(at + 1).map(String::as_str)
    };
    let mut or = |options: &[&str]| match after(options) {
        Some(value) => uses(reader, shown, value, line),
        None => reader.missed(shown, line, KEYED),
    };
    match name {
        "certutil" => {
            if let Some(at) = low.iter().position(|word| word == "hashfile") {
                // Without a name it is SHA-1.
                let kind = words
                    .get(at + 2)
                    .filter(|word| known(word).is_some() || is_open(word));
                uses(reader, shown, kind.map_or("SHA1", String::as_str), line);
            }
        }
        "signtool" => {
            if low.first().is_some_and(|verb| verb == "sign") {
                or(&["fd"]);
                reader.missed(shown, line, shell::SIGNING_KEY);
                if let Some(value) = after(&["td"]) {
                    uses(reader, shown, value, line);
                }
            } else if low.first().is_some_and(|verb| verb == "timestamp") {
                or(&["td"]);
            }
        }
        "makecert" => {
            or(&["a"]);
            match after(&["len"]) {
                Some(bits) if !is_open(bits) => uses(reader, shown, &format!("RSA{bits}"), line),
                Some(_) => reader.missed(shown, line, CHOSEN),
                None => reader.missed(shown, line, KEYED),
            }
        }
        "certreq" => {
            if low.first().is_some_and(|verb| verb == "new") {
                reader.missed(shown, line, KEYED);
            }
        }
        "manage-bde" => {
            if low.iter().any(|word| word == "on") {
                or(&["encryptionmethod", "em"]);
            }
        }
        "appcmd" => iis::appcmd(reader, words, line),
        "netsh" => iis::netsh(reader, words, line),
        "cipher" => {
            if low.iter().any(|word| word == "e") {
                reader.missed(shown, line, KEYED);
            }
        }
        _ => return false,
    }
    true
}

fn is_schannel(path: &str) -> bool {
    path.len() < 4096 && path.to_ascii_lowercase().contains("schannel\\")
}

/// `reg add HKLM\...\SCHANNEL\Ciphers\RC4 /v Enabled /d 1`
pub(super) fn reg(reader: &mut Reader, words: &[String], line: u32) {
    if !words
        .first()
        .is_some_and(|verb| verb.eq_ignore_ascii_case("add"))
    {
        return;
    }
    let after = |option: &str| {
        let is_one = |word: &String| word.eq_ignore_ascii_case(option);
        let at = words.iter().position(is_one)?;
        words.get(at + 1).map(String::as_str)
    };
    let (Some(path), Some(name)) = (words.get(1), after("/v")) else {
        return;
    };
    let value = after("/d").unwrap_or_default();
    if is_schannel(path) {
        schannel(reader, path, name, value, line);
    } else {
        setting(reader, name, name, value, line);
    }
}

/// A value in the settings of Windows for TLS.
pub(super) fn schannel(reader: &mut Reader, path: &str, name: &str, value: &str, line: u32) {
    if !is_schannel(path) || !name.eq_ignore_ascii_case("enabled") {
        // `DisabledByDefault` leaves it to each program.
        return;
    }
    if matches!(value, "0" | "0x0" | "00000000") {
        return;
    }
    let lower = path.to_ascii_lowercase();
    let (_, inner) = lower.split_once("schannel\\").unwrap_or_default();
    let (group, what) = inner.split_once('\\').unwrap_or((inner, ""));
    let what = match group {
        "protocols" => what.split('\\').next().unwrap_or(what),
        _ => what,
    };
    if is_open(value) || is_open(what) || is_open(group) {
        return reader.missed("SCHANNEL", line, CHOSEN);
    }
    match group {
        "protocols" => match names::version(&what.replace(' ', "v"), false) {
            Some(version) => {
                let found = reader.found(tls(), None, "SCHANNEL", line, Evidence::Config);
                found.versions.insert(version);
            }
            None => reader.missed("SCHANNEL", line, UNKNOWN),
        },
        _ => {
            // `AES 128/128`, `Triple DES 168`, `Diffie-Hellman`
            let name = what.split('/').next().unwrap_or(what);
            let name = match name.trim() {
                "diffie-hellman" => "DH".to_owned(),
                "pkcs" => "RSA".to_owned(),
                "sha" => "SHA-1".to_owned(),
                "null" => return,
                name if name.starts_with("triple des") => "3DES".to_owned(),
                name => name.replace(' ', "-"),
            };
            match names::algorithms(&name) {
                Some(algorithms) => reader.set(&algorithms, "SCHANNEL", line),
                None => reader.missed("SCHANNEL", line, UNKNOWN),
            }
        }
    }
}
