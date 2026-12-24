//! The source of C, C++ and Objective-C programs. Like in a built one, what a
//! program uses shows in the functions it calls, and here constants and texts
//! still have their names.
//!
//! This doesn't compile anything. Which side of an `#ifdef` is built depends on
//! who builds it, so both are read, and macros are followed within one file.

use super::{
    super::{
        algorithms::{curve, named, size, tls},
        marks, Cryptography, Evidence, File, Occurrence,
    },
    names::{function, implementation, sized, spelled, windows, By, Known, Meaning, LATER},
};
use crate::shortened;
use std::{
    collections::{BTreeSet, HashMap},
    rc::Rc,
};

const DAMAGED: &str = "is source code that ends in the middle";
const CRYPTOPP: &str = "uses Crypto++, whose algorithms are not listed yet";
const BOTAN: &str = "uses Botan, whose algorithms are not listed yet";
/// How many values one name is followed to.
const MAX_VALUES: usize = 8;
const MAX_DEPTH: usize = 4;
/// What can follow the parameters of a function.
const BEHIND: &[&str] = &[
    "const", "final", "noexcept", "override", "requires", "throw", "volatile",
];
const MAX_SCOPES: usize = 10_000;
/// More than any real file has, and what fits into memory.
const MAX_TOKENS: usize = 1 << 23;
const SPLIT: &str = "breaks words across lines, which are not put together";
const TRIGRAPHS: &str = "has `??/`, which only some compilers take for a backslash";
const RAW: &str = "has a raw text, which only some compilers of C know";
const PASTED: &str = "puts names of cryptographic functions together with a macro";
const BRACES: &str = "has braces that don't match, so not every call is clear";
/// How the names of cryptographic functions start, for those that are only
/// complete once a macro was used.
const PASTES: &[&str] = &[
    "AES_", "BCrypt", "CC_", "CCHmac", "CRYPTO_", "DES_", "EVP_", "HMAC_", "MD5", "RSA_", "SHA",
    "crypto_", "gcry_", "gnutls_", "mbedtls_", "nettle_", "psa_", "wc_",
];
/// Words in front of a call, where a declaration has its type.
const STATEMENTS: &[&str] = &[
    "and",
    "case",
    "co_await",
    "co_return",
    "co_yield",
    "do",
    "else",
    "goto",
    "not",
    "or",
    "return",
    "sizeof",
    "throw",
];
const MAX_SCOPE_NAME: usize = 1_000;

/// Whether a file is in one of these languages, by the end of its name. `m` is
/// also that of MATLAB and others.
pub(in super::super) fn is_source(bytes: &[u8], extension: &str) -> bool {
    match extension {
        "c" | "h" | "cc" | "hh" | "cpp" | "hpp" | "cxx" | "hxx" | "c++" | "h++" | "inl" | "ipp"
        | "tcc" | "mm" => true,
        "m" => [
            &b"#import"[..],
            b"#include",
            b"@implementation",
            b"@interface",
        ]
        .iter()
        .any(|mark| crate::contains(bytes, mark)),
        _ => false,
    }
}

#[derive(Clone, PartialEq, Debug)]
enum Kind<'a> {
    Word(&'a str),
    Text(String),
    Number(u64),
    Sign(u8),
    /// The start of a line for the preprocessor, and its end.
    Directive(&'a str),
    End,
}
use Kind::*;

struct Token<'a> {
    kind: Kind<'a>,
    line: u32,
}

fn is_letter(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'$' || byte >= 0x80
}

/// The other ways to write a character, and how long they are.
fn digraph(rest: &[u8]) -> Option<(u8, usize)> {
    Some(match rest {
        // `<::` is `<` and `::`, as in `vector<::app::Key>`.
        [b'<', b':', b':', after, ..] if !matches!(after, b':' | b'>') => return None,
        [b'<', b'%', ..] => (b'{', 2),
        [b'%', b'>', ..] => (b'}', 2),
        [b'<', b':', ..] => (b'[', 2),
        [b':', b'>', ..] => (b']', 2),
        [b'%', b':', ..] => (b'#', 2),
        [b'?', b'?', b'<', ..] => (b'{', 3),
        [b'?', b'?', b'>', ..] => (b'}', 3),
        [b'?', b'?', b'(', ..] => (b'[', 3),
        [b'?', b'?', b')', ..] => (b']', 3),
        [b'?', b'?', b'=', ..] => (b'#', 3),
        _ => return None,
    })
}

/// `None` if a comment or text doesn't end. No more than [`MAX_TOKENS`].
fn tokens<'a>(
    source: &'a str,
    is_c: bool,
    reasons: &mut BTreeSet<&'static str>,
) -> Option<Vec<Token<'a>>> {
    let bytes = source.as_bytes();
    let mut out: Vec<Token> = Vec::new();
    let (mut at, mut line) = (0, 1_u32);
    // Whether only space was on this line so far, and whether the preprocessor
    // has it.
    let (mut starts, mut directive) = (true, false);
    while at < bytes.len() && out.len() < MAX_TOKENS {
        let rest = &bytes[at..];
        let begin = line;
        let other = digraph(rest);
        let mut push = |kind| out.push(Token { kind, line: begin });
        match rest {
            [b'\n', ..] => {
                if directive {
                    push(End);
                }
                (starts, directive) = (true, false);
                line += 1;
                at += 1;
                continue;
            }
            // A line that goes on in the next.
            [b'\\', b'\n', ..] | [b'\\', b'\r', b'\n', ..] => {
                line += 1;
                let length = if rest[1] == b'\r' { 3 } else { 2 };
                let is_inside = |byte: Option<&u8>| byte.is_some_and(|byte| is_letter(*byte));
                if is_inside(at.checked_sub(1).map(|at| &bytes[at])) && is_inside(rest.get(length))
                {
                    reasons.insert(SPLIT);
                }
                at += length;
                continue;
            }
            [byte, ..] if byte.is_ascii_whitespace() => {
                at += 1;
                continue;
            }
            [b'/', b'/', ..] => {
                let mut end = 0;
                while end < rest.len() && rest[end] != b'\n' {
                    if rest[end..].starts_with(b"\\\n") {
                        line += 1;
                        end += 1;
                    }
                    end += 1;
                }
                at += end;
                continue;
            }
            [b'/', b'*', ..] => {
                let end = source[at + 2..].find("*/")?;
                let inside = &rest[..end + 4];
                line += inside.iter().filter(|byte| **byte == b'\n').count() as u32;
                at += inside.len();
                continue;
            }
            _ if starts && (rest[0] == b'#' || matches!(other, Some((b'#', _)))) => {
                let mut end = other.map_or(1, |(_, length)| length);
                while matches!(rest.get(end), Some(b' ' | b'\t')) {
                    end += 1;
                }
                let start = end;
                while rest.get(end).is_some_and(|byte| is_letter(*byte)) {
                    end += 1;
                }
                push(Directive(source.get(at + start..at + end)?));
                directive = true;
                at += end;
            }
            [b'"', ..] | [b'\'', ..] => {
                let quote = rest[0];
                let mut text = Vec::new();
                let mut end = 1;
                loop {
                    match rest.get(end) {
                        Some(b'\\') => {
                            match rest.get(end + 1)? {
                                b'\n' => line += 1,
                                b'0' => text.push(0),
                                other => text.push(*other),
                            }
                            end += 2;
                        }
                        Some(byte) if *byte == quote => break,
                        // Such as an apostrophe in what an `#error` says.
                        Some(b'\n') | None if directive || quote == b'\'' => {
                            end -= 1;
                            break;
                        }
                        Some(b'\n') | None => return None,
                        Some(byte) => {
                            text.push(*byte);
                            end += 1;
                        }
                    }
                }
                at += end + 1;
                if quote == b'"' {
                    let text = String::from_utf8_lossy(&text).into_owned();
                    match out.last_mut().map(|last| &mut last.kind) {
                        // Texts behind each other are one.
                        Some(Text(before)) => before.push_str(&text),
                        // `L"text"`.
                        Some(Word("L" | "u" | "U" | "u8")) => {
                            out.last_mut()?.kind = Text(text);
                        }
                        _ => out.push(Token {
                            kind: Text(text),
                            line: begin,
                        }),
                    }
                }
            }
            [byte, ..] if byte.is_ascii_digit() => {
                let mut end = 1;
                while rest
                    .get(end)
                    .is_some_and(|byte| is_letter(*byte) || matches!(byte, b'.' | b'\''))
                {
                    end += 1;
                }
                if let Some(number) = number(&rest[..end]) {
                    push(Number(number));
                }
                at += end;
            }
            [byte, ..] if is_letter(*byte) => {
                let mut end = 1;
                while rest.get(end).is_some_and(|byte| is_letter(*byte)) {
                    end += 1;
                }
                let word = &source[at..at + end];
                at += end;
                if word.ends_with('R') && word.len() < 4 && bytes.get(at) == Some(&b'"') {
                    // R"mark(text)mark"
                    if is_c {
                        reasons.insert(RAW);
                    }
                    let open = source[at..].find('(').filter(|open| *open < 20)?;
                    let end = format!("){}\"", &source[at + 1..at + open]);
                    let inside = &source[at + open + 1..];
                    let inside = &inside[..inside.find(&end)?];
                    line += inside.matches('\n').count() as u32;
                    at += open + 1 + inside.len() + end.len();
                    push(Text(inside.to_owned()));
                } else {
                    push(Word(word));
                }
            }
            [byte, ..] => {
                let (sign, length) = other.unwrap_or((*byte, 1));
                push(Sign(sign));
                at += length;
            }
            [] => break,
        }
        starts = false;
    }
    if directive {
        out.push(Token { kind: End, line });
    }
    Some(out)
}

fn number(text: &[u8]) -> Option<u64> {
    let text: String = text
        .iter()
        .filter(|byte| **byte != b'\'')
        .map(|byte| char::from(byte.to_ascii_lowercase()))
        .collect();
    let text = text.trim_end_matches(['u', 'l']);
    match text.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}

/// What a brace opens.
enum Scope {
    /// A namespace or class, by its name.
    Named(Rc<str>),
    Function(Rc<str>),
    /// Whatever else is in these braces belongs to what is around them.
    Other,
    /// `extern "C"`, which changes nothing.
    Nothing,
}

/// The braces that are open somewhere, from the innermost out.
struct Inside {
    scope: Scope,
    outer: Around,
    depth: usize,
    /// The same without those that change nothing.
    braces: usize,
    function: Option<Rc<str>>,
}
type Around = Option<Rc<Inside>>;

fn braces(around: &Around) -> usize {
    around.as_ref().map_or(0, |inside| inside.braces)
}

/// An `#if` that is open.
struct Sides {
    /// What was around it: its other side starts anew.
    before: Around,
    /// How many braces were open at the end of a side of it.
    ended: Option<usize>,
    /// Whether a side is read now, and not one that is never built.
    is_read: bool,
    has_else: bool,
}

impl Sides {
    /// The end of one side. `false` if it has other braces open than one before.
    fn ends(&mut self, around: &Around) -> bool {
        if !self.is_read {
            return true;
        }
        let open = braces(around);
        *self.ended.get_or_insert(open) == open
    }
}

/// Every value that a name is given in the file.
type Values<'a> = HashMap<&'a str, Vec<&'a [Token<'a>]>>;

pub(in super::super) fn read(into: &mut Cryptography, file: &File) -> crate::Look {
    let source = String::from_utf8_lossy(file.bytes);
    let name = file.name().to_ascii_lowercase();
    let is_c = name.ends_with(".c") || name.ends_with(".m");
    let mut reasons = BTreeSet::new();
    if source.contains("??/") {
        reasons.insert(TRIGRAPHS);
    }
    let all = tokens(&source, is_c, &mut reasons).ok_or(DAMAGED)?;
    let mut reader = Reader {
        into,
        file,
        values: values(&all),
        all: &all,
        nettle: source.contains("<nettle/"),
        reasons,
        chooses: false,
        is_unclear: false,
    };
    let whole = reader.go().filter(|()| all.len() < MAX_TOKENS);
    let (reasons, chooses) = (reader.reasons, reader.chooses);
    tables(into, file, &all);
    if chooses {
        for token in &all {
            let Text(text) = &token.kind else {
                continue;
            };
            for (algorithm, _) in spelled(text) {
                into.found(
                    algorithm,
                    None,
                    place(file, Evidence::LibraryName, token.line, text, None),
                );
            }
        }
    }
    for reason in reasons {
        into.missed(file.path, reason);
    }
    whole.ok_or(crate::SPENT.into())
}

fn place(
    file: &File,
    evidence: Evidence,
    line: u32,
    symbol: &str,
    caller: Option<&str>,
) -> Occurrence {
    Occurrence {
        evidence,
        location: file.path.to_owned(),
        line: Some(line),
        symbol: symbol.to_owned(),
        caller: caller.map(str::to_owned),
        source: None,
    }
}

/// `#define NAME value`, and `name = value` of a variable. An empty one stands for
/// what this file doesn't tell.
fn values<'a>(all: &'a [Token<'a>]) -> Values<'a> {
    let mut found: Values = HashMap::new();
    let ends = |token: &Token| matches!(token.kind, Sign(b';' | b',' | b')' | b'{') | End);
    for (at, token) in all.iter().enumerate() {
        let (name, start) = match (&token.kind, all.get(at + 1).map(|next| &next.kind)) {
            (Directive("define"), Some(Word(name))) => (*name, at + 2),
            (Word(name), Some(Sign(b'='))) => (*name, at + 2),
            // name[] = "text"
            (Word(name), Some(Sign(b'['))) => {
                let mut rest = all[at + 2..].iter().take(3).map(|token| &token.kind);
                let start = match (rest.next(), rest.next(), rest.next()) {
                    (Some(Sign(b']')), Some(Sign(b'=')), _) => at + 4,
                    (_, Some(Sign(b']')), Some(Sign(b'='))) => at + 5,
                    _ => continue,
                };
                (*name, start)
            }
            // `const char *name)`, which each caller gives.
            (Word(name), Some(Sign(b',' | b')'))) if is_declared(all, at) => {
                let known = found.entry(name).or_default();
                if known.last().is_none_or(|last| !last.is_empty()) {
                    known.push(&[]);
                }
                continue;
            }
            _ => continue,
        };
        let length = all[start..].iter().take(16).position(ends);
        let Some(length) = length.filter(|length| *length > 0) else {
            continue;
        };
        let known = found.entry(name).or_default();
        match known.len() {
            0..MAX_VALUES => known.push(&all[start..start + length]),
            MAX_VALUES => known.push(&[]),
            _ => {}
        }
    }
    found
}

/// Whether a type is in front of this name.
fn is_declared(all: &[Token], at: usize) -> bool {
    let mut before = all[..at].iter().rev().map(|token| &token.kind);
    match before.next() {
        Some(Word(word)) => !STATEMENTS.contains(word),
        Some(Sign(b'*' | b'&')) => match before.next() {
            Some(Word(word)) => !STATEMENTS.contains(word),
            next => matches!(next, Some(Sign(b'*'))),
        },
        _ => false,
    }
}

struct Reader<'a, 'b> {
    into: &'b mut Cryptography,
    file: &'b File<'b>,
    all: &'a [Token<'a>],
    values: Values<'a>,
    /// Its headers give short names to its functions.
    nettle: bool,
    reasons: BTreeSet<&'static str>,
    chooses: bool,
    /// Whether a function that is known was taken for a declaration.
    is_unclear: bool,
}

impl<'a> Reader<'a, '_> {
    /// Through the whole file once. `None` if it takes too much work.
    fn go(&mut self) -> Option<()> {
        let mut around: Around = None;
        let mut sides: Vec<Sides> = Vec::new();
        let mut matches = true;
        let mut head = 0;
        // Whether there was a `=` since then.
        let mut is_value = false;
        let mut at = 0;
        while at < self.all.len() {
            let token = &self.all[at];
            match &token.kind {
                Directive(word) => {
                    self.file.budget.spend(32)?;
                    match *word {
                        "if" | "ifdef" | "ifndef" => {
                            let is_never = self.is_never(at);
                            sides.push(Sides {
                                before: around.clone(),
                                ended: None,
                                is_read: !is_never,
                                has_else: false,
                            });
                            if is_never {
                                at = self.other_side(at);
                                continue;
                            }
                        }
                        "else" | "elif" | "elifdef" | "elifndef" => {
                            if let Some(side) = sides.last_mut() {
                                matches &= side.ends(&around);
                                around.clone_from(&side.before);
                                side.is_read = true;
                                side.has_else |= *word == "else";
                            }
                        }
                        "endif" => {
                            if let Some(mut side) = sides.pop() {
                                matches &= side.ends(&around);
                                if !side.has_else {
                                    // None of its sides can be built too.
                                    let before = side.before.clone();
                                    side.is_read = true;
                                    matches &= side.ends(&before);
                                }
                            }
                        }
                        _ => {}
                    }
                    let is_macro = *word == "define";
                    let start = at + 1;
                    let end = self.all[start..]
                        .iter()
                        .position(|token| token.kind == End)
                        .map_or(self.all.len(), |end| start + end);
                    // What a macro does is done where it is used, which can be
                    // in any file.
                    if is_macro {
                        for inside in start + 1..end {
                            self.pasted(inside);
                            self.word(inside, None, true)?;
                        }
                    }
                    if head == at {
                        head = end + 1;
                    }
                    at = end + 1;
                    continue;
                }
                Sign(b'{') => {
                    let depth = around.as_ref().map_or(0, |inside| inside.depth);
                    if depth >= MAX_SCOPES {
                        return None;
                    }
                    let function = around.as_ref().and_then(|inside| inside.function.clone());
                    let scope = match function {
                        Some(_) => Scope::Other,
                        None => self.opens(&self.all[head..at], &around)?,
                    };
                    // Each use inside of it gets a copy.
                    let short = |name: Rc<str>| match name.len() {
                        0..=MAX_SCOPE_NAME => name,
                        _ => shortened(&name, MAX_SCOPE_NAME).into(),
                    };
                    let scope = match scope {
                        Scope::Named(name) => Scope::Named(short(name)),
                        Scope::Function(name) => Scope::Function(short(name)),
                        scope => scope,
                    };
                    around = Some(Rc::new(Inside {
                        depth: depth + 1,
                        braces: braces(&around) + usize::from(!matches!(scope, Scope::Nothing)),
                        function: match &scope {
                            Scope::Function(name) => Some(name.clone()),
                            _ => function,
                        },
                        scope,
                        outer: around,
                    }));
                    (head, is_value) = (at + 1, false);
                }
                Sign(b'}') => {
                    matches &= around.is_some();
                    around = around.and_then(|inside| inside.outer.clone());
                    (head, is_value) = (at + 1, false);
                }
                Sign(b';') => (head, is_value) = (at + 1, false),
                Sign(b'=') => is_value = true,
                Word(word) => {
                    self.file.budget.spend(32)?;
                    let innermost = around.as_deref();
                    let caller = innermost.and_then(|inside| inside.function.clone());
                    // Outside of functions, what has a type in front of it is a
                    // declaration.
                    let in_list =
                        innermost.is_some_and(|inside| matches!(inside.scope, Scope::Other));
                    let runs = caller.is_some()
                        || in_list
                        || is_value
                        || !self.is_declaration(at, innermost);
                    if !runs {
                        self.is_unclear |= function(word).is_some();
                    }
                    self.word(at, caller.as_deref(), runs)?;
                }
                _ => {}
            }
            at += 1;
        }
        matches &= braces(&around) == 0;
        if self.is_unclear && !matches {
            self.reasons.insert(BRACES);
        }
        Some(())
    }

    /// Whether a word outside of functions declares what it names.
    fn is_declaration(&self, at: usize, inside: Option<&Inside>) -> bool {
        let Word(word) = self.all[at].kind else {
            return false;
        };
        let kind = |at: Option<usize>| at.and_then(|at| self.all.get(at)).map(|token| &token.kind);
        // What makes an object is named like its class.
        if let Some(Scope::Named(name)) = inside.map(|inside| &inside.scope) {
            if name.rsplit("::").next() == Some(word) {
                return true;
            }
        }
        // `Type Class::name(`
        let mut start = at;
        while kind(start.checked_sub(1)) == Some(&Sign(b':'))
            && kind(start.checked_sub(2)) == Some(&Sign(b':'))
            && at - start < 32
        {
            start -= 2;
            if let (Some(Word(before)), true) = (kind(start.checked_sub(1)), start > 0) {
                if !STATEMENTS.contains(before) {
                    start -= 1;
                }
            }
        }
        if is_declared(self.all, start) {
            return true;
        }
        match kind(start.checked_sub(1)) {
            // `const EVP_MD *(*EVP_md5)(void);`
            Some(Sign(b'*')) => {
                kind(start.checked_sub(2)) == Some(&Sign(b'('))
                    && kind(Some(at + 1)) == Some(&Sign(b')'))
                    && kind(Some(at + 2)) == Some(&Sign(b'('))
            }
            // `API(int) name(`
            Some(Sign(b')')) => {
                let from = start.saturating_sub(32);
                let open = (from..start - 1)
                    .rev()
                    .find(|at| self.all[*at].kind == Sign(b'('));
                let before = kind(open.and_then(|open| open.checked_sub(1)));
                matches!(before, Some(Word(name)) if is_in_capitals(name))
            }
            _ => false,
        }
    }

    /// `EVP_##name`, of which only the start is known.
    fn pasted(&mut self, at: usize) {
        let is_paste = |at: Option<usize>| {
            let sign = |at: usize| self.all.get(at).map(|token| &token.kind) == Some(&Sign(b'#'));
            at.is_some_and(|at| sign(at) && sign(at + 1))
        };
        let Word(word) = self.all[at].kind else {
            return;
        };
        let is_start = is_paste(Some(at + 1)) && PASTES.iter().any(|start| word.starts_with(start));
        // `name##_sha256`
        let is_end = || {
            is_paste(at.checked_sub(2))
                && !spelled(&word.trim_start_matches('_').replace('_', "-")).is_empty()
        };
        if is_start || is_end() {
            self.reasons.insert(PASTED);
        }
    }

    /// `#if 0`
    fn is_never(&self, at: usize) -> bool {
        let mut rest = self.all[at + 1..].iter().map(|token| &token.kind);
        self.all[at].kind == Directive("if")
            && rest.next() == Some(&Number(0))
            && rest.next() == Some(&End)
    }

    /// Where the side of an `#if` ends that is never built.
    fn other_side(&self, at: usize) -> usize {
        let mut depth = 0;
        for (index, token) in self.all.iter().enumerate().skip(at + 1) {
            match token.kind {
                Directive("if" | "ifdef" | "ifndef") => depth += 1,
                Directive("endif") if depth > 0 => depth -= 1,
                Directive("else" | "elif" | "elifdef" | "elifndef" | "endif") if depth == 0 => {
                    return index
                }
                _ => {}
            }
        }
        self.all.len()
    }

    /// What a brace opens, by what stands before it.
    fn opens(&mut self, head: &[Token], around: &Around) -> Option<Scope> {
        self.file.budget.spend(head.len() + 1)?;
        let words = || {
            head.iter().filter_map(|token| match token.kind {
                Word(word) => Some(word),
                _ => None,
            })
        };
        let mut first = words().skip_while(|word| *word == "inline");
        match first.next() {
            Some("namespace") => {
                let all: Vec<_> = first.collect();
                return Some(match all.is_empty() {
                    // The compiler calls it so.
                    true => Scope::Named("(anonymous namespace)".into()),
                    false => Scope::Named(all.join("::").into()),
                });
            }
            Some("extern") if matches!(head.last().map(|last| &last.kind), Some(Text(_))) => {
                return Some(Scope::Nothing)
            }
            _ => {}
        }
        // The name is before the first list of parameters.
        let mut at = 0;
        while at < head.len() {
            match head[at].kind {
                Word("__attribute__" | "__declspec" | "alignas" | "decltype" | "requires") => {
                    at = behind(head, at + 1);
                }
                Sign(b'=') => return Some(Scope::Other),
                Sign(b'(') => {
                    // A macro that is a part of the declaration: `API(int) name(`.
                    let mut before = head[..at].iter().rev().map(|token| &token.kind);
                    let name = before.next();
                    let is_macro = matches!(name, Some(Word(name)) if is_in_capitals(name))
                        && !matches!(before.next(), Some(Sign(b':' | b'~')));
                    let after = behind(head, at);
                    let mut rest = head[after..].iter().map(|token| &token.kind);
                    let goes_on = match rest.next() {
                        Some(Word(word)) => !BEHIND.contains(word),
                        next => next == Some(&Sign(b'*')),
                    } && rest.any(|kind| *kind == Sign(b'('));
                    self.file.budget.spend(head.len())?;
                    if !(is_macro && goes_on) {
                        break;
                    }
                    at = after;
                }
                _ => at += 1,
            }
        }
        if at < head.len() {
            let mut parts = Vec::new();
            let mut end = at;
            while let Some(Word(word)) = end.checked_sub(1).map(|end| &head[end].kind) {
                end -= 1;
                let is_end = end >= 1 && head[end - 1].kind == Sign(b'~');
                end -= usize::from(is_end);
                parts.push(format!("{}{word}", if is_end { "~" } else { "" }));
                let colons = end >= 2 && head[end - 1].kind == Sign(b':');
                if !(colons && head[end - 2].kind == Sign(b':')) {
                    break;
                }
                end -= 2;
            }
            parts.reverse();
            let Some(own) = parts.last().cloned() else {
                // Such as an operator, or a method of Objective-C.
                return Some(Scope::Function("operator".into()));
            };
            let all = std::iter::successors(around.as_deref(), |inside| inside.outer.as_deref());
            let mut whole: Vec<&str> = Vec::new();
            for inside in all {
                self.file.budget.spend(1)?;
                if let Scope::Named(name) = &inside.scope {
                    whole.push(name);
                }
            }
            whole.reverse();
            whole.extend(parts.iter().map(String::as_str));
            let length = whole.iter().map(|part| part.len()).sum();
            self.file.budget.spend(length)?;
            let whole = whole.join("::");
            self.defines(&own, head[at].line, &whole);
            return Some(Scope::Function(whole.into()));
        }
        // - (void)name
        if matches!(
            head.first().map(|first| &first.kind),
            Some(Sign(b'-' | b'+'))
        ) {
            return Some(Scope::Function(
                words().next_back().unwrap_or_default().into(),
            ));
        }
        let mut after = words().skip_while(|word| !matches!(*word, "class" | "struct" | "union"));
        after.next();
        Some(match after.next() {
            Some(name) => Scope::Named(name.into()),
            None => Scope::Other,
        })
    }

    /// A function of the project itself, by what its name says.
    fn defines(&mut self, own: &str, line: u32, whole: &str) {
        let known = match function(own) {
            Some(Meaning::Uses(all)) => all.into_iter().map(|(one, _)| one).collect(),
            _ => Vec::from_iter(implementation(own)),
        };
        for algorithm in known {
            let place = place(self.file, Evidence::Source, line, own, Some(whole));
            self.into.found(algorithm, None, place);
        }
    }

    /// A word that can be a call, or name a function.
    fn word(&mut self, at: usize, caller: Option<&str>, runs: bool) -> Option<()> {
        let Word(word) = self.all[at].kind else {
            return Some(());
        };
        let next = self.all.get(at + 1).map(|token| &token.kind);
        if next == Some(&Sign(b':')) {
            match word {
                "CryptoPP" => drop(self.reasons.insert(CRYPTOPP)),
                "Botan" => drop(self.reasons.insert(BOTAN)),
                _ => {}
            }
        }
        if !runs {
            return Some(());
        }
        let is_call = next == Some(&Sign(b'('));
        // Without a call it can be a function that is handed on, or a type, a
        // size, or anything.
        if !is_call && !is_handed_on(word, next) {
            return Some(());
        }
        let line = self.all[at].line;
        let place = |symbol: &str| place(self.file, Evidence::Source, line, symbol, caller);
        if word.ends_with("_proto_version") && word.starts_with("SSL_") && word.contains("_set_") {
            for value in self.argument(at + 1, 1)? {
                let version = match value {
                    Value::Name(name) => version(name),
                    Value::Number(number) => super::names::version(number),
                    Value::Text(_) | Value::Or => None,
                };
                if let Some(version) = version {
                    let finding = self.into.found(tls(), None, place(word));
                    finding.versions.insert(version);
                }
            }
            return Some(());
        }
        let meaning = match (function(word), self.nettle) {
            (None, true) => function(&format!("nettle_{word}")),
            // A macro in the headers of OpenSSL.
            (None, _) if word == "EVP_RSA_gen" => Some(Meaning::Chooses(0, By::Bits("RSA"))),
            (known, _) => known,
        };
        match meaning {
            Some(Meaning::Uses(all)) => {
                for (algorithm, function) in all {
                    self.into.found(algorithm, function, place(word));
                }
            }
            Some(Meaning::Tls(version)) => {
                let finding = self.into.found(tls(), None, place(word));
                finding.versions.extend(version);
            }
            Some(Meaning::Unread(what)) => drop(self.reasons.insert(what)),
            Some(Meaning::Later) => drop(self.reasons.insert(LATER)),
            Some(Meaning::Chooses(argument, by)) if is_call => {
                let (argument, by) = match by {
                    By::NameAndMore => {
                        let kind = self.argument(at + 1, usize::from(argument))?;
                        match kind.iter().find(|value| !matches!(value, Value::Or)) {
                            Some(Value::Text("EC")) => (argument + 1, By::Curve),
                            Some(Value::Text("RSA")) => (argument + 1, By::Bits("RSA")),
                            _ => (argument, By::Name),
                        }
                    }
                    _ => (argument, by),
                };
                let values = self.argument(at + 1, usize::from(argument))?;
                let mut all = Vec::new();
                let mut is_unclear = false;
                for values in values.split(|value| matches!(value, Value::Or)) {
                    let known = values.iter().flat_map(|value| chosen(value, by));
                    let before = all.len();
                    all.extend(known);
                    // One that is only made empty is given another value later.
                    let is_empty = |value| {
                        matches!(value, &Value::Name("NULL" | "nullptr") | Value::Number(0))
                    };
                    is_unclear |= all.len() == before && !values.iter().all(is_empty);
                }
                if is_unclear || all.is_empty() {
                    self.reasons.insert(LATER);
                    self.chooses = true;
                }
                if all.is_empty() {
                    if let By::Bits(name) = by {
                        let known = named(name)?;
                        self.into.found(known, Some("keygen"), place(word));
                    }
                }
                for (algorithm, function) in all {
                    self.into.found(algorithm, function, place(word));
                }
            }
            Some(Meaning::Chooses(..)) => drop(self.reasons.insert(LATER)),
            Some(Meaning::Control) | None => {}
        }
        Some(())
    }

    /// The values that an argument of a call can have, as far as this file tells.
    fn argument(&self, open: usize, wanted: usize) -> Option<Vec<Value<'a>>> {
        let (mut depth, mut index) = (0_usize, 0);
        let mut out = Vec::new();
        for token in self.all.get(open..).unwrap_or_default() {
            self.file.budget.spend(8)?;
            match token.kind {
                Sign(b'(' | b'[' | b'{') => depth += 1,
                Sign(b')' | b']' | b'}') => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        break;
                    }
                }
                Sign(b',') if depth == 1 => index += 1,
                Sign(b';') => break,
                _ if index == wanted => self.value(&token.kind, 0, &mut out)?,
                _ => {}
            }
            if index > wanted {
                break;
            }
        }
        Some(out)
    }

    fn value(&self, kind: &'a Kind<'a>, depth: usize, out: &mut Vec<Value<'a>>) -> Option<()> {
        self.file.budget.spend(8)?;
        if out.len() >= MAX_VALUES * MAX_VALUES {
            if out.len() == MAX_VALUES * MAX_VALUES {
                out.extend([Value::Or, Value::Name("")]);
            }
            return Some(());
        }
        match kind {
            Text(text) => out.push(Value::Text(text)),
            Number(number) => out.extend(i64::try_from(*number).map(Value::Number)),
            Word(word) => match self.values.get(word).filter(|_| depth < MAX_DEPTH) {
                Some(given) => {
                    for given in given {
                        out.push(Value::Or);
                        for token in *given {
                            self.value(&token.kind, depth + 1, out)?;
                        }
                        if given.is_empty() {
                            out.push(Value::Name(word));
                        }
                    }
                    out.push(Value::Or);
                }
                None => out.push(Value::Name(word)),
            },
            _ => {}
        }
        Some(())
    }
}

enum Value<'a> {
    Text(&'a str),
    Number(i64),
    Name(&'a str),
    /// What follows is given somewhere else, and takes the place of the others.
    Or,
}

/// Whether a word that isn't called looks like the name of a function: not all
/// in capitals, nor like a type or what declares one.
fn is_handed_on(word: &str, next: Option<&Kind>) -> bool {
    const TYPES: &[&str] = &[
        "_ctx", "_context", "_t", "_st", "_state", "_size", "_length",
    ];
    let lower = word.to_ascii_lowercase();
    word.contains('_')
        && word.bytes().any(|byte| byte.is_ascii_lowercase())
        && !TYPES.iter().any(|end| lower.ends_with(end))
        && !matches!(next, Some(Word(_) | Sign(b'*')))
}

fn is_in_capitals(name: &str) -> bool {
    !name.bytes().any(|byte| byte.is_ascii_lowercase())
}

/// Behind the brackets that open here.
fn behind(all: &[Token], open: usize) -> usize {
    let mut depth = 0_usize;
    for (at, token) in all.iter().enumerate().skip(open) {
        match token.kind {
            Sign(b'(') => depth += 1,
            Sign(b')') => depth = depth.saturating_sub(1),
            _ => {}
        }
        if depth == 0 {
            return at + 1;
        }
    }
    all.len()
}

fn chosen(value: &Value, by: By) -> Vec<Known> {
    let on_curve = |name: &str| Some((named("EC")?.with(Some(curve(name)?)), Some("keygen")));
    match (value, by) {
        (Value::Text(text), By::Name | By::NameAndMore) => spelled(text),
        (Value::Text(text), By::WideName) => windows(text),
        (Value::Text(text), By::Curve) => on_curve(text).into_iter().collect(),
        (Value::Number(bits), By::Bits(name)) => {
            let bits = i32::try_from(*bits).ok().and_then(size);
            let bits = bits.filter(|bits| bits.len() > 2);
            let known = bits.and_then(|bits| Some((named(name)?.with(Some(bits)), Some("keygen"))));
            known.into_iter().collect()
        }
        (Value::Number(number), By::Number(table)) => {
            let row = table.iter().find(|(key, _)| key == number);
            let known = row.and_then(|(_, name)| sized(name));
            known.map(|one| (one, None)).into_iter().collect()
        }
        (Value::Name(name), _) => constant(name),
        _ => Vec::new(),
    }
}

/// A constant of a library, which its headers give a number or a text.
fn constant(name: &str) -> Vec<Known> {
    let rest = |start: &str| name.strip_prefix(start);
    if let Some(rest) = rest("BCRYPT_").and_then(|rest| rest.strip_suffix("_ALGORITHM")) {
        return windows(&rest.replace("SHA3_", "SHA3-"));
    }
    if let Some(hash) = rest("kCCHmacAlg").or(rest("GNUTLS_MAC_")) {
        return spelled(&format!("hmac({hash})"));
    }
    let starts = [
        "EVP_PKEY_",
        "GCRY_CIPHER_",
        "GCRY_MD_",
        "GNUTLS_CIPHER_",
        "GNUTLS_DIG_",
        "kCCAlgorithm",
        "CALG_",
        "NID_X9_62_",
        "NID_",
        "SN_",
        "LN_",
    ];
    let Some(rest) = starts.iter().find_map(|start| rest(start)) else {
        return Vec::new();
    };
    let whole = match (rest, name) {
        // It takes keys of every size.
        ("AES128", "kCCAlgorithmAES128") => named("AES"),
        ("AES", "GCRY_CIPHER_AES") => sized("AES-128"),
        ("EC", _) => named("EC"),
        ("RSA_KEYX" | "RSA_SIGN", _) => named("RSA"),
        ("ARCFOUR_128" | "ARCFOUR_40", _) => named("RC4"),
        _ => curve(rest).and_then(|curve| Some(named("EC")?.with(Some(curve)))),
    };
    match whole {
        Some(whole) => vec![(whole, None)],
        None => spelled(rest),
    }
}

fn version(name: &str) -> Option<&'static str> {
    Some(match name {
        "TLS1_VERSION" => "1.0",
        "TLS1_1_VERSION" => "1.1",
        "TLS1_2_VERSION" => "1.2",
        "TLS1_3_VERSION" => "1.3",
        _ => return None,
    })
}

/// The numbers and tables that an algorithm can't do without, as a compiler
/// would lay them out.
fn tables(into: &mut Cryptography, file: &File, all: &[Token]) {
    let mut bytes: Vec<u8> = Vec::new();
    // Where each line's numbers start.
    let mut lines: Vec<(usize, u32)> = Vec::new();
    let mut at = 0;
    while at < all.len() {
        let line = all[at].line;
        let in_list = |token: &&Token| {
            matches!(
                token.kind,
                Number(_) | Sign(b',' | b'{' | b'}' | b'(' | b')')
            )
        };
        let count = all[at..].iter().take_while(in_list).count();
        let run = &all[at..at + count];
        let numbers = || {
            run.iter().filter_map(|token| match token.kind {
                Number(number) => Some((number, token.line)),
                _ => None,
            })
        };
        let width = match numbers().map(|(number, _)| number).max() {
            Some(0..=0xff) => 1,
            Some(0x100..=0xffff) => 2,
            Some(0x1_0000..=0xffff_ffff) => 4,
            _ => 8,
        };
        if numbers().nth(1).is_some() || width > 2 {
            for (number, line) in numbers() {
                if lines.last().is_none_or(|(_, last)| *last != line) {
                    lines.push((bytes.len(), line));
                }
                bytes.extend(&number.to_le_bytes()[..width]);
            }
        }
        if let Text(text) = &all[at].kind {
            lines.push((bytes.len(), line));
            bytes.extend(text.bytes());
        }
        at += count.max(1);
    }
    for mark in marks::find(&bytes, &[]) {
        let algorithm = match mark.name.strip_prefix("EC-") {
            Some(on) => named("EC").map(|one| one.with(curve(on))),
            None => named(mark.name),
        };
        let line = lines[..lines.partition_point(|(start, _)| *start <= mark.at)].last();
        if let (Some(algorithm), Some((_, line))) = (algorithm, line) {
            let place = place(file, Evidence::Source, *line, "constants", None);
            into.found(algorithm, None, place);
        }
    }
}
