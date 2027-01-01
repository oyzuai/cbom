//! The source of C, C++ and Objective-C programs. Like in a built one, what a
//! program uses shows in the functions it calls, and here constants and texts
//! still have their names.
//!
//! This doesn't compile anything. Which side of an `#ifdef` is built depends on
//! who builds it, so both are read, and macros are followed within one file.

mod clients;
mod evp;
mod headers;
pub(super) use headers::{finish, Later};

use super::{
    super::{
        address::{self, ADDRESS},
        algorithms::{curve, hash, named, size, tls},
        checks::{Checks, MAYBE},
        ended, marks, Cryptography, Evidence, File, Occurrence, TlsVersions, WorkParameters,
        WorkValue,
    },
    apple,
    names::{function, implementation, sized, spelled, windows, By, Known, Meaning, LATER},
    system,
};
use crate::{shortened, Budget};
use std::{
    borrow::Cow,
    collections::{BTreeSet, HashMap, HashSet},
    rc::Rc,
};

mod linux_kernel;

const DAMAGED: &str = "is source code that ends in the middle";
/// How many values one name is followed to.
const MAX_VALUES: usize = 8;
const MAX_DEPTH: usize = 4;
const RSA_GEN: &str = "EVP_RSA_gen";
/// What can follow the parameters of a function.
const BEHIND: &[&str] = &[
    "const", "final", "noexcept", "override", "requires", "throw", "volatile",
];
const MAX_SCOPES: usize = 10_000;
/// More than any real file has, and what fits into memory.
const MAX_TOKENS: usize = 1 << 23;
const TRIGRAPHS: &str = "has `??/`, which only some compilers take for a backslash";
const RAW: &str = "has a raw text, which not every compiler of C and C++ knows";
const RAW_BREAKS: &str = "has a raw text with a backslash at the end of a line";
const QUOTES: &str = "has quotes that not every version of C and C++ reads the same way";
const PASTED: &str = "puts names of cryptographic functions together with a macro";
const BRACES: &str = "has braces that don't match, so not every call is clear";
const BODY: &str = "has a return outside visible braces, so a declaration may be a call";
const NESTING: &str = "has braces nested deeper than is followed";
/// How the names of cryptographic functions start, for those that are only
/// complete once a macro was used.
const PASTES: &[&str] = &[
    "AES_", "BCrypt", "CC_", "CCHmac", "CRYPTO_", "DES_", "EVP_", "HMAC_", "MD5", "RSA_", "SHA",
    "botan_", "crypto_", "gcry_", "gnutls_", "mbedtls_", "nettle_", "PK11_", "psa_", "SECOID_",
    "wc_",
];
/// Words in front of a call, where a declaration has its type.
const STATEMENTS: &[&str] = &[
    "__extension__",
    "and",
    "case",
    "co_await",
    "co_return",
    "co_yield",
    "delete",
    "do",
    "else",
    "for",
    "goto",
    "if",
    "new",
    "not",
    "or",
    "return",
    "sizeof",
    "switch",
    "throw",
    "while",
];
/// What can stand in front of a macro that makes a type.
const STORAGE: &[&str] = &[
    "const",
    "constexpr",
    "explicit",
    "extern",
    "friend",
    "inline",
    "static",
    "typedef",
    "virtual",
];
/// How far back a declaration is followed.
const MAX_HEAD: usize = 256;
const MAX_SCOPE_NAME: usize = 1_000;
/// More than the name of a header has, with what is in front of it.
const MAX_HEADER: usize = 1_000;
/// A larger file is not read again in another way.
const MAX_AGAIN: usize = 8 << 20;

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

/// The source with every line put together that a backslash breaks, which is what
/// compilers do before anything else, and where each one was.
fn joined(source: Cow<str>) -> (Cow<str>, Vec<usize>) {
    let mut breaks = Vec::new();
    let mut out = String::new();
    let mut from = 0;
    for (at, _) in source.match_indices('\\') {
        // Compilers warn of space here, and go on.
        let rest = source[at + 1..].bytes();
        let space = rest
            .take_while(|byte| b" \t\r\x0b\x0c".contains(byte))
            .count();
        let end = at + 1 + space;
        if source.as_bytes().get(end) == Some(&b'\n') {
            out.push_str(&source[from..at]);
            breaks.push(out.len());
            from = end + 1;
        }
    }
    if breaks.is_empty() {
        return (source, breaks);
    }
    out.push_str(&source[from..]);
    (Cow::Owned(out), breaks)
}

/// What some compilers know and others don't, and what was seen of it.
#[derive(Clone, Copy, Default)]
struct Dialect {
    /// Raw texts. To others `R"(` is a name and a text.
    raw: bool,
    /// `1'000` as one number. For others a character starts there.
    separators: bool,
}
const NEWEST: Dialect = Dialect {
    raw: true,
    separators: true,
};

/// Whether the name of a header is next that has `/*` in it: `#include <a/*b>`. Also if
/// it goes on for longer than any name, so asking until the first `true` takes no long time.
fn has_comment_in_name(rest: &[u8]) -> bool {
    let end = rest.len().min(MAX_HEADER);
    let is_cut = end < rest.len();
    let mut rest = &rest[..end];
    loop {
        let is_space = |byte: &u8| b" \t\x0b\x0c(".contains(byte);
        let start = rest.iter().position(|byte| !is_space(byte));
        rest = &rest[start.unwrap_or(rest.len())..];
        if !rest.starts_with(b"/*") {
            break;
        }
        let Some(end) = rest[2..].windows(2).position(|two| two == b"*/") else {
            return is_cut;
        };
        rest = &rest[end + 4..];
    }
    match rest {
        [] | [b'/'] => is_cut,
        [b'<', name @ ..] => match name.iter().position(|byte| b">\n".contains(byte)) {
            Some(end) => name[..end].windows(2).any(|two| two == b"/*"),
            None => is_cut || name.windows(2).any(|two| two == b"/*"),
        },
        _ => false,
    }
}

/// `None` if a comment or text doesn't end. No more than [`MAX_TOKENS`].
fn tokens<'a>(
    source: &'a str,
    breaks: &[usize],
    knows: Dialect,
    seen: &mut Dialect,
    reasons: &mut BTreeSet<&'static str>,
) -> Option<Vec<Token<'a>>> {
    let bytes = source.as_bytes();
    let mut out: Vec<Token> = Vec::new();
    let (mut at, mut line) = (0, 1_u32);
    // Whether only space was on this line so far, and whether the preprocessor
    // has it.
    let (mut starts, mut directive) = (true, false);
    let mut breaks = breaks.iter().peekable();
    // Behind the last text or character.
    let mut quoted = usize::MAX;
    while at < bytes.len() && out.len() < MAX_TOKENS {
        while breaks.next_if(|one| **one <= at).is_some() {
            line += 1;
        }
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
            [byte, ..] if byte.is_ascii_whitespace() => {
                at += 1;
                continue;
            }
            [b'/', b'/', ..] => {
                let end = rest.iter().position(|byte| *byte == b'\n');
                at += end.unwrap_or(rest.len());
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
                let word = source.get(at + start..at + end)?;
                push(Directive(word));
                directive = true;
                at += end;
                let is_header = matches!(word, "include" | "include_next" | "import" | "embed");
                if is_header && !reasons.contains(QUOTES) && has_comment_in_name(&bytes[at..]) {
                    reasons.insert(QUOTES);
                }
            }
            [b'"', ..] | [b'\'', ..] => {
                let quote = rest[0];
                let mut text = Vec::new();
                let mut end = 1;
                loop {
                    match rest.get(end) {
                        Some(b'\\') => {
                            match rest.get(end + 1)? {
                                b'0' => text.push(0),
                                other => text.push(*other),
                            }
                            end += 2;
                        }
                        Some(byte) if *byte == quote => break,
                        // Such as an apostrophe in what an `#error` says.
                        Some(b'\n') | None
                            if directive || quote == b'\'' || !knows.raw || !knows.separators =>
                        {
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
                quoted = at;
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
                let mut has_power = false;
                while let Some(byte) = rest.get(end) {
                    let is_next = |is: fn(u8) -> bool| rest.get(end + 1).is_some_and(|n| is(*n));
                    match byte {
                        // `1e+5`, and with it whatever is right behind.
                        // Not in `1'e+5`.
                        b'+' | b'-' if end > 1 && rest[end - 2] == b'\'' => break,
                        b'+' | b'-' if matches!(rest[end - 1], b'e' | b'E') => {}
                        b'+' | b'-' if matches!(rest[end - 1], b'p' | b'P') => has_power = true,
                        b'\'' if is_next(|n| n.is_ascii_alphanumeric() || n == b'_') => {
                            seen.separators = true;
                            if !knows.separators {
                                break;
                            }
                            // What is behind it doesn't end the number.
                            end += 1;
                        }
                        b'.' => {}
                        byte if is_letter(*byte) => {}
                        _ => break,
                    }
                    end += 1;
                }
                // Before C++17, `0x1p` ends at its sign, and `R"(a)"` can follow.
                if has_power && rest[end - 1] == b'R' && rest.get(end) == Some(&b'"') {
                    reasons.insert(QUOTES);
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
                // C++ takes the `R` in `'a'R"(b)"` for a part of what is before it.
                let is_glued = quoted == at;
                at += end;
                if matches!(word, "__has_include" | "__has_include_next" | "__has_embed")
                    && !reasons.contains(QUOTES)
                    && has_comment_in_name(&bytes[at..])
                {
                    reasons.insert(QUOTES);
                }
                let is_raw = matches!(word, "R" | "LR" | "uR" | "UR" | "u8R");
                let is_raw = is_raw && bytes.get(at) == Some(&b'"');
                seen.raw |= is_raw;
                if is_raw && knows.raw {
                    // R"mark(text)mark"
                    if is_glued {
                        reasons.insert(QUOTES);
                    }
                    let open = source[at..].find('(').filter(|open| *open < 20)?;
                    let end = format!("){}\"", &source[at + 1..at + open]);
                    let inside = &source[at + open + 1..];
                    let inside = &inside[..inside.find(&end)?];
                    line += inside.matches('\n').count() as u32;
                    at += open + 1 + inside.len() + end.len();
                    quoted = at;
                    // Compilers leave these as they are, so it can end elsewhere.
                    if breaks.peek().is_some_and(|one| **one <= at) {
                        reasons.insert(RAW_BREAKS);
                    }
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
        None if text.starts_with('0') => u64::from_str_radix(text, 8).ok(),
        None => text.parse().ok(),
    }
}

/// What a brace opens.
enum Scope {
    /// A namespace or class, by its name.
    Named(Rc<str>),
    Function(Rc<str>),
    /// The names of an `enum`, which are no functions.
    Names,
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

impl Drop for Inside {
    fn drop(&mut self) {
        let mut outer = self.outer.take();
        while let Some(mut inside) = outer.and_then(Rc::into_inner) {
            outer = inside.outer.take();
        }
    }
}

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
    let bytes = ended(file.bytes);
    let (source, breaks) = joined(String::from_utf8_lossy(&bytes));
    let mut seen = Dialect::default();
    let first = read_as(into, file, &source, &breaks, NEWEST, &mut seen);
    let (mut reasons, whole) = first.ok_or(DAMAGED)?;
    if source.contains("??/") {
        reasons.insert(TRIGRAPHS);
    }
    // Other compilers can see code where this one saw text. That only matters if there
    // is more to show in it.
    for (raw, separators) in [(true, false), (false, true), (false, false)] {
        if whole.is_none() || !(raw || seen.raw) || !(separators || seen.separators) {
            continue;
        }
        let knows = Dialect { raw, separators };
        let mut other = into.empty();
        let same = source.len() <= MAX_AGAIN
            && read_as(&mut other, file, &source, &breaks, knows, &mut seen).is_some_and(
                |(others, whole)| {
                    whole.is_some()
                        && others.is_subset(&reasons)
                        && into.has_all_of(&other)
                        && into
                            .native
                            .source
                            .same_file(&other.native.source, file.path)
                },
            );
        if !same {
            reasons.extend((!raw).then_some(RAW));
            reasons.extend((!separators).then_some(QUOTES));
        }
    }
    for reason in reasons {
        into.missed(file.path, reason);
    }
    whole.ok_or(crate::SPENT.into())
}

/// What one kind of compiler sees: why that isn't all, and `None` if it takes too much
/// work. `None` for both if the source ends in the middle.
fn read_as(
    into: &mut Cryptography,
    file: &File,
    source: &str,
    breaks: &[usize],
    knows: Dialect,
    seen: &mut Dialect,
) -> Option<(BTreeSet<&'static str>, Option<()>)> {
    let mut reasons = BTreeSet::new();
    let all = tokens(source, breaks, knows, seen, &mut reasons)?;
    if file.budget.spend(all.len()).is_none() {
        return Some((reasons, None));
    }
    let Some(headers) = headers::collect(into, file, &all) else {
        return Some((reasons, None));
    };
    let values = values(&all);
    let Some((local, changed)) = system_bindings(&all, &values, into, file) else {
        return Some((reasons, None));
    };
    let mut reader = Reader {
        into,
        file,
        source,
        values,
        all: &all,
        // The second is a header of Nettle's own, for those who name its folder elsewhere.
        nettle: source.contains("<nettle/") || source.contains("\"dsa-compat.h\""),
        headers,
        local,
        changed,
        cpp_depth: 0,
        cpp_imports: Vec::new(),
        clients: clients::Headers::default(),
        client_macros: HashMap::new(),
        client_receivers: Vec::new(),
        openssl: false,
        oqs: false,
        wolf: false,
        version_line: None,
        reasons,
        ends: None,
        comparisons: None,
        chooses: false,
        is_unclear: false,
        in_names: false,
    };
    let whole = reader
        .go()
        .and_then(|()| linux_kernel::read(reader.into, file, &all))
        .filter(|()| all.len() < MAX_TOKENS);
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
    Some((reasons, whole))
}

fn openssl_header(tokens: &[Token]) -> bool {
    if matches!(tokens.first().map(|token| &token.kind), Some(Text(path)) if matches!(path.as_str(), "openssl/evp.h" | "openssl/ssl.h"))
    {
        return true;
    }
    ["evp", "ssl"].into_iter().any(|header| {
        tokens.iter().take(8).map(|token| &token.kind).eq([
            &Sign(b'<'),
            &Word("openssl"),
            &Sign(b'/'),
            &Word(header),
            &Sign(b'.'),
            &Word("h"),
            &Sign(b'>'),
            &End,
        ])
    })
}

// With parenthesized names the general caller heuristic can give the
// return type instead. Require an ordinary named C function.
fn simple_c_function(before_body: &[Token], caller: &str) -> bool {
    let head = before_body
        .rsplit(|t| matches!(t.kind, Sign(b';' | b'}') | End))
        .next()
        .unwrap_or_default();
    let Some((close, signature)) = head.split_last() else {
        return false;
    };
    let Some(open) = signature.iter().position(|t| t.kind == Sign(b'(')) else {
        return false;
    };
    open >= 2
        && close.kind == Sign(b')')
        && signature[open - 1].kind == Word(caller)
        && signature[..open - 1]
            .iter()
            .all(|t| matches!(t.kind, Word(_) | Sign(b'*')))
        && signature[open + 1..]
            .iter()
            .all(|t| matches!(t.kind, Word(_) | Sign(b'*' | b',')))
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
        let Some(mut length) = length.filter(|length| *length > 0) else {
            continue;
        };
        if let Some(Token {
            kind: Word(chooser),
            ..
        }) = all.get(start)
        {
            if matches!(
                system::tomcrypt(chooser),
                Some(Meaning::Chooses(_, By::Descriptor(_) | By::RegistryName(_)))
            ) && matches!(
                all.get(start + length).map(|token| &token.kind),
                Some(Sign(b')'))
            ) {
                length = if all.get(start + length + 1).is_none_or(ends) {
                    length + 1
                } else {
                    0
                };
            }
        }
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

fn system_bindings<'a>(
    all: &[Token<'a>],
    values: &Values<'a>,
    into: &mut Cryptography,
    file: &File,
) -> Option<(HashSet<&'a str>, HashSet<&'a str>)> {
    let mut local = HashSet::new();
    let mut changed = HashSet::new();
    let kind = |at: usize| all.get(at).map(|token| &token.kind);
    for (at, token) in all.iter().enumerate() {
        let Word(word) = token.kind else { continue };
        let before = |back| at.checked_sub(back).and_then(kind);
        if word.ends_with("_desc")
            && is_declared(all, at)
            && matches!(kind(at + 1), Some(Sign(b'=' | b';' | b',' | b')' | b'[')))
        {
            local.insert(word);
        }
        if kind(at + 1) == Some(&Sign(b'('))
            && is_declared(all, at)
            && (word.starts_with("OQS_")
                || word.starts_with("wc_")
                || matches!(function(word), Some(Meaning::Chooses(_, By::CryptSetting)))
                || [
                    system::Library::TomCrypt,
                    system::Library::Ssh,
                    system::Library::Gss,
                ]
                .into_iter()
                .any(|library| library.resembles(word)))
        {
            let mut depth = 0;
            for (offset, token) in all.iter().enumerate().skip(at + 1).take(96) {
                file.budget.spend(1)?;
                match token.kind {
                    Sign(b'(') => depth += 1,
                    Sign(b')') => {
                        depth -= 1;
                        if depth == 0 {
                            let is_static = matches!(before(2), Some(Word("static")));
                            let definition = kind(offset + 1) == Some(&Sign(b'{'));
                            let declaration = kind(offset + 1) == Some(&Sign(b';'));
                            if definition || is_static && declaration {
                                local.insert(word);
                            }
                            if !is_static && (definition || declaration) {
                                headers::declare(into, file, word)?;
                            }
                            break;
                        }
                    }
                    Sign(b';' | b'{') => break,
                    _ => {}
                }
            }
        }
        let prefix = before(1) == Some(&Sign(b'&'))
            || matches!(before(1), Some(Sign(b'+' | b'-'))) && before(1) == before(2);
        let suffix = matches!(
            kind(at + 1),
            Some(Sign(b'+' | b'-' | b'*' | b'/' | b'%' | b'|' | b'&' | b'^'))
        ) && (kind(at + 1) == kind(at + 2) || kind(at + 2) == Some(&Sign(b'=')));
        if (prefix || suffix) && values.contains_key(word) {
            changed.insert(word);
        }
    }
    Some((local, changed))
}

struct Reader<'a, 'b> {
    into: &'b mut Cryptography,
    file: &'b File<'b>,
    source: &'a str,
    all: &'a [Token<'a>],
    values: Values<'a>,
    /// Its headers give short names to its functions.
    nettle: bool,
    headers: headers::Direct,
    local: HashSet<&'a str>,
    changed: HashSet<&'a str>,
    clients: clients::Headers,
    client_macros: HashMap<&'a str, clients::Alias<'a>>,
    client_receivers: Vec<(usize, &'a str, &'a str)>,
    cpp_depth: usize,
    cpp_imports: Vec<(usize, &'a str, Option<&'a str>)>,
    openssl: bool,
    oqs: bool,
    wolf: bool,
    version_line: Option<u32>,
    reasons: BTreeSet<&'static str>,
    /// Whether it connects to others and whether others connect to it, once that matters.
    ends: Option<(bool, bool)>,
    /// What this file does with the check of Boost, once that matters.
    comparisons: Option<Comparisons<'a>>,
    chooses: bool,
    /// Whether a function that is known was taken for a declaration.
    is_unclear: bool,
    in_names: bool,
}

impl<'a> Reader<'a, '_> {
    /// Through the whole file once. `None` if it takes too much work.
    fn go(&mut self) -> Option<()> {
        let evp = if self.source.contains("EVP_") && self.source.contains("define") {
            self.file.budget.spend(self.all.len() + 512)?;
            evp::forward(self)
        } else {
            None
        };
        let mut around: Around = None;
        let mut sides: Vec<Sides> = Vec::new();
        let mut matches = true;
        let mut outside_return = false;
        let mut hidden_body = false;
        let mut ambiguous_body = false;
        let mut check_lms = self.file.path.ends_with(".c");
        let cng = self.cng_names()?;
        let mut head = 0;
        // Whether there was a `=` since then.
        let mut is_value = false;
        // The brackets that are open outside of functions, and whether there are
        // statements in them.
        let (mut brackets, mut is_code) = (0_usize, false);
        let mut at = 0;
        while at < self.all.len() {
            let token = &self.all[at];
            match &token.kind {
                Directive(word) => {
                    self.file.budget.spend(32)?;
                    match *word {
                        "include" => {
                            let tokens = &self.all[at + 1..];
                            self.openssl |= openssl_header(tokens);
                            let header = match tokens.first().map(|t| &t.kind) {
                                Some(Text(path)) if path.len() <= 96 => Some(path.clone()),
                                Some(Sign(b'<')) => tokens
                                    .iter()
                                    .take(12)
                                    .position(|t| t.kind == Sign(b'>'))
                                    .and_then(|end| headers::angle_path(&tokens[1..end])),
                                _ => None,
                            };
                            if let [Token {
                                kind: Word(name), ..
                            }, Token { kind: End, .. }, ..] = tokens
                            {
                                if let Some(clients::Alias::Header(path)) =
                                    self.client_macros.get(name)
                                {
                                    self.clients.include(path);
                                }
                            }
                            if let Some(path) = header {
                                self.clients.include(&path);
                                self.oqs |= path.starts_with("oqs/") && path.ends_with(".h");
                                self.wolf |=
                                    path.starts_with("wolfssl/wolfcrypt/") && path.ends_with(".h");
                            }
                        }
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
                    let forwarded = matches!(*word, "define" | "undef")
                        && self
                            .client_macro(&self.all[start..end], is_macro && sides.is_empty())?;
                    if is_macro && !forwarded {
                        // One that has only one side of the braces changes where
                        // everything behind it is.
                        let count = |sign| {
                            let all = self.all[start..end].iter();
                            all.filter(|token| token.kind == Sign(sign)).count()
                        };
                        matches &= count(b'{') == count(b'}');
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
                        self.reasons.insert(NESTING);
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
                    if matches!(scope, Scope::Function(_)) {
                        for index in head..at {
                            self.file.budget.spend(1)?;
                            if matches!(self.all[index].kind,Word(ty) if self.clients.receiver(ty))
                            {
                                self.client_receiver(index, depth + 1);
                            }
                        }
                    }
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
                    self.cpp_depth = depth + 1;
                    (head, is_value) = (at + 1, false);
                }
                Sign(b'}') => {
                    matches &= around.is_some();
                    around = around.and_then(|inside| inside.outer.clone());
                    self.cpp_depth = around.as_ref().map_or(0, |inside| inside.depth);
                    while self
                        .client_receivers
                        .last()
                        .is_some_and(|(depth, ..)| *depth > self.cpp_depth)
                    {
                        self.client_receivers.pop();
                    }
                    while self
                        .cpp_imports
                        .last()
                        .is_some_and(|(depth, ..)| *depth > self.cpp_depth)
                    {
                        self.cpp_imports.pop();
                    }
                    (head, is_value) = (at + 1, false);
                }
                Sign(sign @ (b'(' | b')'))
                    if around
                        .as_ref()
                        .is_none_or(|inside| inside.function.is_none()) =>
                {
                    match sign {
                        b'(' => brackets += 1,
                        _ => brackets = brackets.saturating_sub(1),
                    }
                    // A no-return function can start with an initialized local
                    // after an opening macro: f(int n) BEGIN int x = n;
                    // Require a type and name before the parameter list, so
                    // ALIGN(16) API int global = 0; stays an ordinary declaration.
                    if around.is_none()
                        && brackets == 0
                        && !is_value
                        && at > head
                        && matches!(
                            &self.all[head..at],
                            [Token { kind: Word(_), .. }, Token { kind: Word(_), .. }, ..]
                        )
                    {
                        if let [Token {
                            kind: Word(marker), ..
                        }, Token { kind: Word(ty), .. }, Token { kind: Word(_), .. }, Token {
                            kind: Sign(b'='), ..
                        }, ..] = &self.all[at + 1..]
                        {
                            hidden_body =
                                marker.len() <= 64 && is_in_capitals(marker) && is_type(ty);
                        }
                    }
                    is_code &= brackets > 0;
                }
                Sign(b';') => {
                    // `BODY(first; second)`, where a macro has the braces.
                    is_code |= brackets > 0;
                    (head, is_value) = (at + 1, false);
                }
                Sign(b'=') => is_value = true,
                Word(word) => {
                    self.file.budget.spend(32)?;
                    // Braces supplied by another file need not leave any unmatched
                    // brace here. A return statement still needs a function body.
                    outside_return |= around.is_none()
                        && brackets == 0
                        && at == head
                        && matches!(*word, "return" | "co_return");
                    let innermost = around.as_deref();
                    let caller = innermost.and_then(|inside| inside.function.clone());
                    if let (Some(forward), Some(caller)) = (&evp, caller.as_deref()) {
                        forward.record(self, head, at, caller)?;
                    }
                    // Outside of functions, what has a type in front of it is a
                    // declaration.
                    let in_list = innermost
                        .is_some_and(|inside| matches!(inside.scope, Scope::Other | Scope::Names));
                    self.in_names =
                        innermost.is_some_and(|inside| matches!(inside.scope, Scope::Names));
                    let runs = caller.is_some()
                        || in_list
                        || is_value
                        || is_code
                        || !self.is_declaration(head, at, innermost);
                    if hidden_body
                        && at == head
                        && word.len() <= 64
                        && is_in_capitals(word)
                        && !matches!(
                            self.all.get(at + 1).map(|t| &t.kind),
                            Some(Sign(b'*' | b'('))
                        )
                    {
                        hidden_body = false;
                    }
                    if !runs {
                        let unclear = function(word).is_some() || is_macro_of_openssl(word);
                        ambiguous_body |= hidden_body
                            && unclear
                            && around.is_none()
                            && self.all.get(at + 1).is_some_and(|t| t.kind == Sign(b'('));
                        self.is_unclear |= unclear;
                    }
                    if check_lms && *word == "mbedtls_lms_verify" {
                        // A second spelling disqualifies the entire file. Check once.
                        check_lms = false;
                        if self.cpp_depth == 1 && self.lms_verification(at, caller.as_deref())? {
                            let site = place(
                                self.file,
                                Evidence::Source,
                                token.line,
                                word,
                                caller.as_deref(),
                            );
                            self.into.found(named("LMS")?, Some("verify"), site);
                        }
                    }
                    if cng != (false, false)
                        && *word == "BCryptOpenAlgorithmProvider"
                        && self.cpp_depth == 1
                    {
                        self.file.budget.spend(MAX_HEAD * 4)?;
                        if let Some(family) = self.cng_family(head, at, caller.as_deref(), cng) {
                            let site = place(
                                self.file,
                                Evidence::Source,
                                token.line,
                                word,
                                caller.as_deref(),
                            );
                            self.into.found(named(family)?, None, site);
                        }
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
        } else if self.is_unclear && outside_return {
            self.reasons.insert(BODY);
        } else if ambiguous_body {
            self.reasons.insert("has a possible local initializer outside visible braces, so a declaration may be a call");
        }
        Some(())
    }

    /// Whether a word outside of functions declares what it names: from the start
    /// of the statement on, there is a type and nothing else.
    fn is_declaration(&self, head: usize, at: usize, inside: Option<&Inside>) -> bool {
        let Word(word) = self.all[at].kind else {
            return false;
        };
        let kind = |at: usize| self.all.get(at).map(|token| &token.kind);
        let is_scope =
            |at: usize| kind(at) == Some(&Sign(b':')) && kind(at + 1) == Some(&Sign(b':'));
        // Only the names of functions matter, and most words are none.
        if kind(at + 1) != Some(&Sign(b'(')) && function(word).is_none() {
            return true;
        }
        if at - head > MAX_HEAD || self.file.budget.spend(at - head + 1).is_none() {
            return false;
        }
        // `const EVP_MD *(*EVP_md5)(void);`
        let is_pointer = at >= head + 2
            && kind(at - 1) == Some(&Sign(b'*'))
            && kind(at - 2) == Some(&Sign(b'('))
            && kind(at + 1) == Some(&Sign(b')'))
            && kind(at + 2) == Some(&Sign(b'('));
        let end = if is_pointer { at - 2 } else { at };
        let (mut types, mut only_storage, mut angles) = (0, true, 0_usize);
        // The last name in front of `::`.
        let mut class = None;
        let mut from = head;
        while from < end {
            match &self.all[from].kind {
                Directive(_) => {
                    let rest = self.all[from..end].iter();
                    from += rest.take_while(|token| token.kind != End).count();
                }
                Word("public" | "private" | "protected") if kind(from + 1) == Some(&Sign(b':')) => {
                    from += 1;
                }
                Word("extern") if matches!(kind(from + 1), Some(Text(_))) => from += 1,
                Word(name) if STATEMENTS.contains(name) => return false,
                Word(name) if is_scope(from + 1) => {
                    class = Some(*name);
                    from += 2;
                }
                Word(name) if from + 1 < end && kind(from + 1) == Some(&Sign(b'(')) => {
                    // `API(int) name(`, `__attribute__((cold)) int name(`
                    let is_type = name.starts_with("__")
                        || matches!(*name, "alignas" | "decltype" | "explicit" | "typeof")
                        || is_in_capitals(name) && only_storage;
                    from = behind(&self.all[..end], from + 1);
                    if !is_type || self.all[from - 1].kind != Sign(b')') {
                        return false;
                    }
                    types += 1;
                    continue;
                }
                Word(name) => {
                    types += 1;
                    only_storage &= STORAGE.contains(name) || is_in_capitals(name);
                    class = None;
                }
                // `[[nodiscard]]`
                Sign(b'[') if kind(from + 1) == Some(&Sign(b'[')) => {
                    let rest = self.all[from..end].iter();
                    from += rest.take_while(|token| token.kind != Sign(b']')).count() + 1;
                }
                Sign(b'<') => angles += 1,
                Sign(b'>') => angles = angles.saturating_sub(1),
                Sign(b',') | Number(_) if angles > 0 => {}
                // `ok && name(`
                Sign(b'&') if kind(from + 1) == Some(&Sign(b'&')) => return false,
                Sign(b'*' | b'&') if types > 0 => {}
                Sign(b':') if is_scope(from) => from += 1,
                // What destroys an object.
                Sign(b'~') if from + 1 == end => return true,
                _ => return false,
            }
            from += 1;
        }
        // What makes an object is named like its class.
        let around = match inside.map(|inside| &inside.scope) {
            Some(Scope::Named(name)) => name.rsplit("::").next(),
            _ => None,
        };
        if types == 0 && class.or(around) != Some(word) {
            return false;
        }
        is_pointer || kind(at + 1) != Some(&Sign(b'(')) || self.has_parameters(at + 1)
    }

    /// Whether the brackets that open here have parameters with their types, and
    /// not what a call gives: `(void)`, `(const Key *key, int)`.
    fn has_parameters(&self, open: usize) -> bool {
        let until = self.all.len().min(open + MAX_HEAD);
        let end = behind(&self.all[..until], open);
        if self.file.budget.spend(end - open).is_none() || self.all[end - 1].kind != Sign(b')') {
            return false;
        }
        // A result that is used further.
        let after = self.all.get(end).map(|token| &token.kind);
        if let Some(Sign(b')' | b']' | b'+' | b'*' | b'/' | b'&' | b'|' | b'?' | b'.')) = after {
            return false;
        }
        let inside = &self.all[open + 1..end - 1];
        let (mut depth, mut is_start, mut is_typed) = (0_usize, true, true);
        // Behind a `=`, where any value can be.
        let mut is_default = false;
        let kind = |at: usize| inside.get(at).map(|token| &token.kind);
        for (at, token) in inside.iter().enumerate() {
            let before = at.checked_sub(1).and_then(kind).filter(|_| !is_start);
            match &token.kind {
                Sign(b',') if depth == 0 => {
                    if !is_typed {
                        return false;
                    }
                    (is_start, is_default) = (true, false);
                    continue;
                }
                // `get(key)`, `cast<Key *>(key)`, and not `void (*each)(int)`.
                Sign(b'(') if depth == 0 && !is_default => {
                    let is_call = match before {
                        Some(Word(word)) => {
                            !is_type(word)
                                && !word.starts_with("__")
                                && !matches!(kind(at + 1), Some(Sign(b'*' | b'&' | b'^')))
                        }
                        Some(Sign(sign)) => !b")*&".contains(sign),
                        _ => true,
                    };
                    if is_call {
                        return false;
                    }
                    // `(*each)(int)`
                    is_typed |= before == Some(&Sign(b')'));
                    depth += 1;
                }
                Sign(b'(' | b'[' | b'{') if !is_start => depth += 1,
                Sign(b')' | b']' | b'}') => depth = depth.saturating_sub(1),
                _ if depth > 0 || is_default => {}
                Word(word) if STATEMENTS.contains(word) => return false,
                Word(word) => {
                    is_typed &= !is_start;
                    is_typed |= is_type(word) || matches!(before, Some(Word(_)));
                }
                // `...`, and not `key.data`.
                Sign(b'.') => {
                    let is_dot = |at: Option<usize>| at.and_then(kind) == Some(&Sign(b'.'));
                    if !is_dot(at.checked_sub(1)) && !is_dot(Some(at + 1)) {
                        return false;
                    }
                    is_typed = true;
                }
                _ if is_start => return false,
                // `sizes[1] * 2`
                Sign(b'*' | b'&' | b'<') if matches!(before, Some(Sign(b')' | b']'))) => {
                    return false;
                }
                Sign(b'*' | b'&' | b'<') => is_typed = true,
                Sign(b'=') => is_default = true,
                Sign(b':') => {}
                // `key->data`
                Sign(b'>') if before != Some(&Sign(b'-')) => {}
                _ => return false,
            }
            is_start = false;
        }
        is_typed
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
        // `typedef enum hash : int {`
        let is_plain = |token: &Token| matches!(token.kind, Word(_) | Sign(b':'));
        if words().find(|word| *word != "typedef") == Some("enum") && head.iter().all(is_plain) {
            return Some(Scope::Names);
        }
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
        let previous = |back| at.checked_sub(back).map(|index| &self.all[index].kind);
        // Braced member initializers can leave a constructor body unnamed.
        // An explicit allocation still binds the socket within these braces.
        let allocated_socket = runs
            && self.cpp_depth != 0
            && word == "QSslSocket"
            && previous(1) == Some(&Word("new"));
        if self.clients.receiver(word) && (caller.is_some() || allocated_socket) {
            self.client_receiver(at, self.cpp_depth);
        }
        let qualified = next == Some(&Sign(b':'))
            && self
                .all
                .get(at + 2)
                .is_some_and(|token| token.kind == Sign(b':'));
        let namespace = match word {
            "CryptoPP" | "Botan" => Some(word),
            _ if qualified => match self.values.get(word).map(Vec::as_slice) {
                Some(
                    [[Token {
                        kind: Word(namespace @ ("CryptoPP" | "Botan")),
                        ..
                    }]],
                ) => Some(*namespace),
                _ => None,
            },
            _ => None,
        };
        if let Some(namespace) = namespace {
            let uses_namespace =
                previous(1) == Some(&Word("namespace")) && previous(2) == Some(&Word("using"));
            let aliases_namespace =
                previous(1) == Some(&Sign(b'=')) && previous(3) == Some(&Word("namespace"));
            let uses_name = qualified && previous(1) == Some(&Word("using"));
            if uses_namespace || uses_name {
                let class = match self.all.get(at + 3).map(|token| &token.kind) {
                    Some(Word(class)) if uses_name => Some(*class),
                    _ => None,
                };
                let ends = at + if uses_name { 4 } else { 1 };
                if (!uses_name || class.is_some())
                    && self
                        .all
                        .get(ends)
                        .is_some_and(|token| token.kind == Sign(b';'))
                    && self.cpp_imports.len() < 32
                {
                    self.cpp_imports.push((self.cpp_depth, namespace, class));
                    if uses_namespace {
                        self.reasons.insert(if namespace == "CryptoPP" {
                            system::CRYPTOPP
                        } else {
                            system::BOTAN
                        });
                    }
                    return Some(());
                }
            }
            if uses_namespace
                || uses_name
                || aliases_namespace
                || previous(1) == Some(&Word("namespace"))
                || qualified && previous(1) == Some(&Word("typedef"))
            {
                self.reasons.insert(if namespace == "CryptoPP" {
                    system::CRYPTOPP
                } else {
                    system::BOTAN
                });
                return Some(());
            }
            if qualified && previous(1) != Some(&Word("namespace")) {
                return self.cpp(at, at + 3, namespace, caller);
            }
        } else if !self.cpp_imports.is_empty()
            && matches!(next, Some(Word(_) | Sign(b'{' | b'<' | b':')))
            && !matches!(
                previous(1),
                Some(Sign(b':' | b'.') | Word("using" | "class" | "struct"))
            )
        {
            self.file.budget.spend(self.cpp_imports.len())?;
            let mut candidates =
                self.cpp_imports
                    .iter()
                    .rev()
                    .filter_map(|&(_, namespace, class)| {
                        (class == Some(word)
                            || class.is_none() && system::cpp_class(namespace, word))
                        .then_some(namespace)
                    });
            if let Some(namespace) = candidates.next() {
                if candidates.any(|other| other != namespace) {
                    self.reasons.insert(system::CRYPTOPP);
                } else {
                    return self.cpp(at, at, namespace, caller);
                }
            }
        }
        if !runs {
            return Some(());
        }
        self.client(at, word, caller)?;
        let is_call = next == Some(&Sign(b'('));
        let member = previous(1) == Some(&Sign(b'.'))
            || previous(1) == Some(&Sign(b'>')) && previous(2) == Some(&Sign(b'-'));
        let plain = !member && !matches!(previous(1), Some(Sign(b':')));
        if plain && is_call {
            if let Some(&clients::Alias::Forward(operation)) = self.client_macros.get(word) {
                let first = self.written(at + 1, 0)?;
                if first.is_empty()
                    || self.all.get(at + 2 + first.len()).map(|t| &t.kind) != Some(&Sign(b')'))
                {
                    self.reasons.insert(ADDRESS);
                    return Some(());
                }
                let symbol = if operation.starts_with("mg_") {
                    operation.to_owned()
                } else {
                    format!("cpr::{operation}")
                };
                let occurrence = place(
                    self.file,
                    Evidence::Source,
                    self.all[at].line,
                    &symbol,
                    caller,
                );
                return self.cpp_address(at, 0, occurrence);
            }
        }
        let open = if is_call {
            Some(at + 1)
        } else if member
            && next == Some(&Sign(b')'))
            && self
                .all
                .get(at + 2)
                .is_some_and(|token| token.kind == Sign(b'('))
        {
            Some(at + 2)
        } else {
            None
        };
        use system::Library::{Gss, Nss, Softoken, Ssh, TomCrypt, Xcrypt};
        if open.is_some() && Softoken.resembles(word) && (plain || member) {
            let known = system::softoken(word);
            let without_header = plain && known.is_some();
            let meaning = known.unwrap_or(Meaning::Unread(Softoken.unread()));
            return self.with_header(at, open, caller, meaning, Softoken, without_header);
        }
        if is_call {
            if let Some(library) = [Ssh, Gss]
                .into_iter()
                .find(|library| library.resembles(word))
            {
                if !plain || self.local.contains(word) {
                    return Some(());
                }
                return self.with_header(
                    at,
                    open,
                    caller,
                    Meaning::Unread(library.unread()),
                    library,
                    library.exported(word),
                );
            }
        }
        let desc = word.ends_with("_desc")
            && (previous(1) == Some(&Sign(b'&')) || next == Some(&Sign(b'.')))
            && previous(1) != Some(&Sign(b'.'));
        if (is_call || desc)
            && !self.local.contains(word)
            && !matches!(previous(1), Some(Sign(b'.' | b':' | b'>')))
        {
            let nettle = self.nettle && function(&format!("nettle_{word}")).is_some();
            let tomcrypt = (function(word).is_none() && (!nettle || self.headers.has(TomCrypt)))
                .then(|| {
                    if desc {
                        self.descriptor(word)
                            .and_then(system::tomcrypt)
                            .or_else(|| {
                                system::tomcrypt(word).map(|_| Meaning::Unread(system::TOMCRYPT))
                            })
                    } else {
                        system::tomcrypt(word).or_else(|| {
                            TomCrypt
                                .exported(word)
                                .then_some(Meaning::Unread(TomCrypt.unread()))
                        })
                    }
                })
                .flatten();
            if let Some(meaning) = tomcrypt {
                return self.with_header(
                    at,
                    open,
                    caller,
                    meaning,
                    TomCrypt,
                    TomCrypt.exported(word),
                );
            }
            if self.headers.has(Xcrypt)
                && matches!(word, "setkey" | "setkey_r" | "encrypt" | "encrypt_r")
            {
                let one = named("DES")?;
                return self.with_header(
                    at,
                    open,
                    caller,
                    Meaning::Uses(vec![(one, None)]),
                    Xcrypt,
                    false,
                );
            }
        }
        if let Some((argument, checks)) = unchecked(word) {
            // `VerifySsl{false}`, `&QNetworkReply::ignoreSslErrors`
            if is_call
                || word == "VerifySsl" && next == Some(&Sign(b'{'))
                || word == "ignoreSslErrors" && self.is_inside(at)
            {
                let line = self.all[at].line;
                let place = place(self.file, Evidence::Source, line, word, caller);
                self.checks(at, argument, checks, place)?;
            }
        }
        // Without a call it can be a function that is handed on, or a type, a
        // size, or anything.
        if !is_call && !is_handed_on(word, next) {
            // `run(SHA256)`, and `{ SHA1, SHA256 }`, which are functions of OpenSSL.
            // `SHA256_DIGEST_LENGTH` isn't.
            let kind = |at: usize| self.all.get(at).map(|token| &token.kind);
            let is_twice = |sign| next == Some(&Sign(sign)) && kind(at + 2) == Some(&Sign(sign));
            let ends = match next {
                None | Some(End) => true,
                Some(Sign(b'=')) => is_twice(b'='),
                Some(Sign(b'!')) => kind(at + 2) == Some(&Sign(b'=')),
                Some(Sign(b':')) => !is_twice(b':'),
                Some(Sign(sign)) => b",;)}]?&|".contains(sign),
                _ => false,
            };
            // `case MD5:`, `hash.MD5`, `hash->MD5`, `Hash::MD5`, `int MD5`
            let before = |back: usize| at.checked_sub(back).and_then(kind);
            let is_other = match before(1) {
                Some(Word(word)) => *word == "case" || is_type(word),
                Some(Sign(b'.')) => true,
                Some(Sign(b'>')) => before(2) == Some(&Sign(b'-')),
                Some(Sign(b':')) => {
                    before(2) == Some(&Sign(b':')) && matches!(before(3), Some(Word(_)))
                }
                _ => false,
            };
            let is_name = ends && !is_other && !word.contains('_') && !self.in_names;
            if !is_name || !matches!(function(word), Some(Meaning::Uses(_))) {
                return Some(());
            }
        }
        let line = self.all[at].line;
        let place = |symbol: &str| place(self.file, Evidence::Source, line, symbol, caller);
        if is_call
            && matches!(
                word.strip_suffix("Async").unwrap_or(word),
                "Get" | "Post" | "Put" | "Patch" | "Delete" | "Head" | "Options"
            )
            && self.clients.cpr
            && self.scope(at) == "cpr"
        {
            // Options may be in any order. An explicit Url wins over the
            // first argument, which may itself be a variable holding a URL.
            let (mut argument, mut index, mut depth) = (0, 0, 0_usize);
            for token in &self.all[at + 2..] {
                self.file.budget.spend(8)?;
                match token.kind {
                    Sign(b'(' | b'[' | b'{') => depth += 1,
                    Sign(b')' | b']' | b'}') if depth > 0 => depth -= 1,
                    Sign(b')' | b';') if depth == 0 => break,
                    Sign(b',') if depth == 0 => index += 1,
                    Word("Url") if depth == 0 => {
                        argument = index;
                        break;
                    }
                    _ => {}
                }
            }
            return self.cpp_address(at, argument, place(&format!("cpr::{word}")));
        }
        if is_call
            && self.clients.qt
            && member
            && matches!(
                word,
                "get" | "post" | "put" | "head" | "deleteResource" | "sendCustomRequest"
            )
        {
            let receiver = previous(if previous(1) == Some(&Sign(b'.')) {
                2
            } else {
                3
            });
            let first = self.all.get(at + 2).map(|token| &token.kind);
            if first == Some(&Word("QNetworkRequest"))
                || matches!(receiver, Some(Word(name)) if self.client_receivers.iter().any(|(_, manager,ty)| manager == name && *ty=="QNetworkAccessManager"))
            {
                return self.cpp_address(at, 0, place(&format!("QNetworkAccessManager::{word}")));
            }
        }
        if is_call && matches!(word, "curl_easy_setopt" | "curl_url_set") {
            return self.curl(at, caller);
        }
        if sets_version(word) {
            let bound = match word {
                "SSL_set_min_proto_version" | "SSL_CTX_set_min_proto_version" => Some(true),
                "SSL_set_max_proto_version" | "SSL_CTX_set_max_proto_version" => Some(false),
                _ => None,
            }
            .filter(|_| is_call && self.openssl && plain && !self.local.contains(word));
            let mut occurrence = place(word);
            if bound.is_some() && self.version_line.replace(line) == Some(line) {
                let offset = word.as_ptr().addr() - self.source.as_ptr().addr();
                occurrence.symbol.push_str(&format!(" (byte {offset})"));
            }
            let values = self.argument(at + 1, 1).unwrap_or_default();
            let single = values.len() == 1 && self.is_one(at + 1, 1) == Some(true);
            let versions = values.into_iter().filter_map(|value| match value {
                Value::Name(name) => version(name),
                Value::Number(number) => super::names::version(number),
                Value::Text(_) | Value::Or => None,
            });
            if let Some(minimum) = bound {
                let mut versions = versions.peekable();
                let version = if single {
                    versions.peek().copied()
                } else {
                    None
                };
                let fact = version.map_or(TlsVersions::Open(0), |v| TlsVersions::bound(v, minimum));
                self.into
                    .found_versions(occurrence, fact)
                    .versions
                    .extend(versions);
                if version.is_none() {
                    self.reasons
                        .insert("sets a TLS version that could not be read");
                }
            } else {
                for version in versions {
                    self.into
                        .found_versions(occurrence.clone(), TlsVersions::Unseen)
                        .versions
                        .insert(version);
                }
            }
            return Some(());
        }
        let direct = is_call && plain && !self.local.contains(word);
        let known = if word.starts_with("OQS_") {
            (direct && self.oqs).then(|| function(word)).flatten()
        } else if direct && self.wolf && word.starts_with("wc_") {
            if word == "wc_LmsKey_SetParameters" {
                Some(self.lms_parameters(at + 1)?)
            } else {
                super::names::parameters::wolf_call(word).or_else(|| function(word))
            }
        } else if direct
            && self.openssl
            && matches!(word, "SSL_CTX_set1_groups_list" | "SSL_set1_groups_list")
        {
            Some(Meaning::Chooses(1, By::Parameter("groups")))
        } else {
            function(word)
        };
        if is_call
            && self.openssl
            && plain
            && !self.local.contains(word)
            && matches!(
                word,
                "EVP_DigestSignInit"
                    | "EVP_DigestSignInit_ex"
                    | "EVP_DigestVerifyInit"
                    | "EVP_DigestVerifyInit_ex"
            )
        {
            let written = self.written(at + 1, 2)?;
            let digest = match written {
                [Token {
                    kind: Text(name), ..
                }]
                | [Token {
                    kind: Word("EVP_get_digestbyname"),
                    ..
                }, Token {
                    kind: Sign(b'('), ..
                }, Token {
                    kind: Text(name), ..
                }, Token {
                    kind: Sign(b')'), ..
                }] => {
                    let name = name.to_ascii_uppercase();
                    hash(name.strip_prefix("RSA-").unwrap_or(&name))
                }
                [Token {
                    kind: Word(name), ..
                }, Token {
                    kind: Sign(b'('), ..
                }, Token {
                    kind: Sign(b')'), ..
                }] if !self.local.contains(name) => match function(name) {
                    Some(Meaning::Uses(algorithms)) => algorithms
                        .into_iter()
                        .map(|(algorithm, _)| algorithm)
                        .find(|algorithm| algorithm.primitive == Some("hash")),
                    _ => None,
                },
                _ => None,
            };
            if let Some(digest) = digest {
                let key_index = if word.ends_with("_ex") { 5 } else { 4 };
                let key = self.written(at + 1, key_index)?;
                self.file.budget.spend(key.len())?;
                let asymmetric = match key {
                    [Token {
                        kind: Word(make), ..
                    }, Token {
                        kind: Sign(b'('), ..
                    }, ..]
                        if !self.local.contains(make)
                            && behind(key, 1) == key.len()
                            && key.last().is_some_and(|token| token.kind == Sign(b')')) =>
                    {
                        match *make {
                            "EVP_RSA_gen" | "EVP_EC_gen" => true,
                            "EVP_PKEY_Q_keygen" => matches!(
                                self.written_in(key, 1, 2)?,
                                [Token {
                                    kind: Text(name),
                                    ..
                                }] if matches!(name.as_str(), "RSA" | "EC")
                            ),
                            _ => false,
                        }
                    }
                    _ => false,
                };
                let digest = if asymmetric {
                    digest.for_signature()
                } else {
                    digest
                };
                let operation = asymmetric.then_some(if word.starts_with("EVP_DigestSign") {
                    "sign"
                } else {
                    "verify"
                });
                self.into.found(digest, operation, place(word));
            }
            // The key and the signature scheme can still be elsewhere.
        }
        if is_call && matches!(known, Some(Meaning::Unread(why)) if why == Nss.unread()) {
            return self.with_header(at, open, caller, Meaning::Unread(Nss.unread()), Nss, true);
        }
        if is_call && known.is_none() && plain {
            for library in [Nss, Xcrypt] {
                if library.resembles(word) && !library.harmless(word) {
                    return self.with_header(
                        at,
                        open,
                        caller,
                        Meaning::Unread(library.unread()),
                        library,
                        false,
                    );
                }
            }
        }
        if matches!(known, Some(Meaning::Chooses(_, By::CryptSetting))) && self.local.contains(word)
        {
            return Some(());
        }
        let meaning = match (known, self.nettle) {
            // A macro in the headers of OpenSSL.
            (None, _) if word == RSA_GEN => Some(Meaning::Chooses(0, By::Bits("RSA"))),
            (None, true) => function(&format!("nettle_{word}")),
            (known, _) => known,
        };
        match meaning {
            Some(Meaning::Uses(all)) => {
                let qualified = at > 0 && matches!(self.all[at - 1].kind, Sign(b'.' | b'>'));
                let work =
                    if is_call && self.openssl && !qualified && !self.values.contains_key(word) {
                        self.password_work(word, at + 1)?
                    } else {
                        Box::default()
                    };
                for (algorithm, function) in all {
                    if matches!(algorithm.name, "PBKDF2" | "scrypt") {
                        self.into
                            .found_with_work(algorithm, function, place(word), work.clone());
                    } else {
                        self.into.found(algorithm, function, place(word));
                    }
                }
            }
            Some(Meaning::Tls(version)) => {
                let facts = if is_call
                    && self.openssl
                    && plain
                    && !self.local.contains(word)
                    && !self.values.contains_key(word)
                    && version.is_some()
                    && ["SSLv", "TLSv", "DTLSv"]
                        .iter()
                        .any(|prefix| word.starts_with(prefix))
                {
                    TlsVersions::list(version)
                } else {
                    if version.is_some() && !self.local.contains(word) {
                        self.reasons.insert(super::TLS_VERSION);
                    }
                    TlsVersions::Open(0)
                };
                let finding = self.into.found_versions(place(word), facts);
                finding.versions.extend(version);
            }
            Some(Meaning::Version(argument)) => {
                // Apple's names for them are not read yet.
                let values = self.argument(at + 1, usize::from(argument))?;
                let versions: Vec<_> = values
                    .iter()
                    .filter_map(|value| match value {
                        Value::Number(number) => apple::version(*number),
                        _ => None,
                    })
                    .collect();
                if versions.is_empty() {
                    self.reasons.insert(super::TLS_VERSION);
                }
                let finding = self.into.found(tls(), None, place(word));
                finding.versions.extend(versions);
            }
            Some(Meaning::Unread(what)) => drop(self.reasons.insert(what)),
            Some(Meaning::Later) => drop(self.reasons.insert(LATER)),
            Some(Meaning::Chooses(argument, by)) if is_call && by.is_system() => {
                let (open, at) = (at + 1, usize::from(argument));
                let written = self.written(open, at)?;
                let all = self.system_argument(written, by, 0)?;
                if matches!(by, By::Parameter("groups")) {
                    self.reasons.insert(super::names::GROUPS);
                }
                if all.is_empty() {
                    self.reasons.insert(system::selection_unread(by));
                }
                for (algorithm, operation) in all {
                    self.into.found(algorithm, operation, place(word));
                }
            }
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
            Some(Meaning::Chooses(_, by)) => {
                self.reasons.insert(system::selection_unread(by));
            }
            Some(Meaning::Control) | None => {}
        }
        Some(())
    }

    fn with_header(
        &mut self,
        at: usize,
        open: Option<usize>,
        caller: Option<&str>,
        meaning: Meaning,
        library: system::Library,
        without_header: bool,
    ) -> Option<()> {
        let (all, note) = match meaning {
            Meaning::Uses(all) => (all, None),
            Meaning::Chooses(argument, by) if open.is_some() => {
                let written = self.written(open?, usize::from(argument))?;
                let all = self.system_argument(written, by, 0)?;
                let note = all.is_empty().then_some(system::selection_unread(by));
                (all, note)
            }
            Meaning::Unread(why) => (Vec::new(), Some(why)),
            _ => (Vec::new(), Some(LATER)),
        };
        if all.is_empty() && note.is_none() {
            return Some(());
        }
        let Word(word) = self.all[at].kind else {
            return Some(());
        };
        let place = place(
            self.file,
            Evidence::Source,
            self.all[at].line,
            &super::super::name(word),
            caller,
        );
        let pending = headers::Pending {
            place,
            all,
            note,
            library,
            without_header,
        };
        if self.headers.has(library) && !library.project_names() {
            pending.tell(self.into);
            Some(())
        } else {
            headers::offer(self.into, self.file, pending)
        }
    }

    fn cpp(
        &mut self,
        at: usize,
        mut class_at: usize,
        namespace: &str,
        caller: Option<&str>,
    ) -> Option<()> {
        let unread = if namespace == "CryptoPP" {
            system::CRYPTOPP
        } else {
            system::BOTAN
        };
        let kind = |at: usize| self.all.get(at).map(|token| &token.kind);
        let word = |at: usize| match kind(at) {
            Some(Word(word)) => Some(*word),
            _ => None,
        };
        let qualified =
            |at: usize| kind(at) == Some(&Sign(b':')) && kind(at + 1) == Some(&Sign(b':'));
        if namespace == "CryptoPP"
            && matches!(word(class_at), Some("Weak" | "Weak1"))
            && qualified(class_at + 1)
        {
            class_at += 3;
        }
        let class = word(class_at).unwrap_or("");
        let method = qualified(class_at + 1)
            .then(|| word(class_at + 3))
            .flatten();
        let open = class_at + if method.is_some() { 4 } else { 1 };
        let template = class_at + 2;
        let inner = if kind(class_at + 1) == Some(&Sign(b'<')) {
            match word(template) {
                Some(owner) if owner == namespace && qualified(template + 1) => word(template + 3),
                // A user-defined type could happen to have the same name.
                _ => None,
            }
        } else {
            None
        };
        let meaning = system::cpp(namespace, class, method, inner);
        let place = || {
            place(
                self.file,
                Evidence::Source,
                self.all[at].line,
                &super::super::name(&format!("{namespace}::{class}")),
                caller,
            )
        };
        match meaning {
            Some(Meaning::Uses(all)) => {
                for (algorithm, operation) in all {
                    self.into.found(algorithm, operation, place());
                }
            }
            Some(Meaning::Chooses(argument, by)) if kind(open) == Some(&Sign(b'(')) => {
                let written = self.written(open, usize::from(argument))?;
                let all = self.system_argument(written, by, 0)?;
                if all.is_empty() {
                    self.reasons.insert(LATER);
                }
                for (algorithm, operation) in all {
                    self.into.found(algorithm, operation, place());
                }
            }
            Some(Meaning::Unread(why)) => drop(self.reasons.insert(why)),
            _ => drop(self.reasons.insert(unread)),
        }
        Some(())
    }

    fn system_argument(&self, written: &[Token<'a>], by: By, depth: usize) -> Option<Vec<Known>> {
        use By::{Descriptor, Index, RegistryName};
        self.file.budget.spend(written.len() + 1)?;
        let [first, rest @ ..] = written else {
            return Some(Vec::new());
        };
        match (&first.kind, rest, by) {
            (Word(word), [], Index(..)) if self.changed.contains(word) => Some(Vec::new()),
            (Word(word), [], _) if depth < MAX_DEPTH && self.values.contains_key(word) => {
                let Some([given]) = self.values.get(word).map(Vec::as_slice) else {
                    return Some(Vec::new());
                };
                self.system_argument(given, by, depth + 1)
            }
            (
                Sign(b'&'),
                [Token {
                    kind: Word(name), ..
                }],
                Descriptor(registry),
            ) => Some(
                self.descriptor(name)
                    .map(|name| registry.descriptor(name))
                    .unwrap_or_default(),
            ),
            (
                Word(chooser),
                [Token {
                    kind: Sign(b'('), ..
                }, inside @ .., Token {
                    kind: Sign(b')'), ..
                }],
                Index(registry, mode),
            ) => {
                let selection = if *chooser == registry.register() {
                    Descriptor(registry)
                } else if *chooser == registry.find() {
                    RegistryName(registry)
                } else {
                    return Some(Vec::new());
                };
                let all = self.system_argument(inside, selection, depth + 1)?;
                Some(system::index_mode(all, mode))
            }
            (Text(text), [], _) => Some(chosen(&Value::Text(text), by)),
            (Number(number), [], _) => Some(
                i64::try_from(*number)
                    .map(|number| chosen(&Value::Number(number), by))
                    .unwrap_or_default(),
            ),
            (Word(word), [], _) => Some(chosen(&Value::Name(word), by)),
            _ => Some(Vec::new()),
        }
    }

    fn descriptor(&self, mut name: &'a str) -> Option<&'a str> {
        for _ in 0..MAX_DEPTH {
            if self.local.contains(name) {
                return None;
            }
            let Some(given) = self.values.get(name) else {
                return Some(name);
            };
            let [given] = given.as_slice() else {
                return None;
            };
            let [Token {
                kind: Word(alias), ..
            }] = *given
            else {
                return None;
            };
            name = alias;
        }
        None
    }

    fn password_work(&self, word: &str, open: usize) -> Option<WorkParameters> {
        let wanted: &[(&str, usize)] = match word {
            "PKCS5_PBKDF2_HMAC" | "PKCS5_PBKDF2_HMAC_SHA1" => &[("iterations", 4)],
            "EVP_PBE_scrypt" => &[("n", 4), ("r", 5), ("p", 6)],
            _ => &[],
        };
        wanted
            .iter()
            .map(|&(name, argument)| {
                let tokens = self.written(open, argument)?;
                let work = self.work_expression(tokens, MAX_DEPTH)?;
                Some((name, work.map_or(WorkValue::AtRuntime, WorkValue::Number)))
            })
            .collect()
    }

    fn work_expression(&self, mut tokens: &[Token], depth: usize) -> Option<Option<u64>> {
        self.file.budget.spend(tokens.len() + 1)?;
        while let [Token {
            kind: Sign(b'('), ..
        }, inner @ .., Token {
            kind: Sign(b')'), ..
        }] = tokens
        {
            tokens = inner;
        }
        let value = |index: usize| match tokens.get(index)?.kind {
            Number(value) => Some(value),
            _ => None,
        };
        Some(match tokens {
            [Token {
                kind: Word(word), ..
            }] if depth > 0 => match self.values.get(word).map(Vec::as_slice) {
                Some([given]) => return self.work_expression(given, depth - 1),
                _ => None,
            },
            [_] => value(0),
            [_, Token {
                kind: Sign(b'<'), ..
            }, Token {
                kind: Sign(b'<'), ..
            }, _] => value(0).zip(value(3)).and_then(|(left, right)| {
                let bits = u32::try_from(right).ok().filter(|&bits| bits < 31)?;
                left.checked_mul(1 << bits)
                    .filter(|&shifted| shifted <= i32::MAX as u64)
            }),
            _ => None,
        })
    }

    fn client_receiver(&mut self, at: usize, depth: usize) {
        let mut rest = self.all[at + 1..].iter().map(|token| &token.kind);
        let name = match rest.next() {
            Some(Sign(b'*' | b'&')) => rest.next(),
            Some(Sign(b'(' | b'{')) if self.all[at].kind == Word("QSslSocket") => {
                // A direct allocation can bind a local or an unqualified member.
                // Do not carry a member name from an unrelated receiver.
                let mut before = self.all[..at].iter().rev().map(|token| &token.kind);
                match (before.next(), before.next(), before.next(), before.next()) {
                    (Some(Word("new")), Some(Sign(b'=')), name, qualifier)
                        if !matches!(qualifier, Some(Sign(b'.' | b'>' | b':'))) =>
                    {
                        name
                    }
                    _ => None,
                }
            }
            name => name,
        };
        if let Some(Word(name)) = name {
            if self.client_receivers.len() < 32 {
                if let Word(ty) = self.all[at].kind {
                    self.client_receivers.push((depth, name, ty));
                }
            } else {
                self.reasons.insert(ADDRESS);
            }
        }
    }

    fn cpp_address(&mut self, at: usize, index: usize, place: Occurrence) -> Option<()> {
        let values = self.argument(at + 1, index)?;
        let mut seen = false;
        for mut group in values.split(|value| matches!(value, Value::Or)) {
            while let [Value::Name(
                "U" | "uri" | "Url" | "QNetworkRequest" | "QUrl" | "QString" | "QStringLiteral"
                | "fromUserInput",
            ), rest @ ..] = group
            {
                group = rest;
            }
            if !group.is_empty() {
                seen = true;
                self.address(group, &place);
            }
        }
        if !seen {
            self.reasons.insert(ADDRESS);
        }
        Some(())
    }

    /// What libcurl is told, which brings TLS by itself.
    fn curl(&mut self, at: usize, caller: Option<&str>) -> Option<()> {
        let options = self.argument(at + 1, 1)?;
        let is_one = self.is_one(at + 1, 1)?;
        let is_part = self.all[at].kind == Word("curl_url_set");
        let line = self.all[at].line;
        let groups = options.split(|value| matches!(value, Value::Or));
        for option in groups.filter(|group| !group.is_empty()) {
            let (option, name) = match option {
                [Value::Name(name)] if is_one => (curl_option(name), *name),
                [Value::Number(number)] if is_one && !is_part => curl_number(*number),
                _ => (Curl::Unknown, "curl_easy_setopt"),
            };
            if option == Curl::Other {
                continue;
            }
            let place = place(self.file, Evidence::Source, line, name, caller);
            let values = self.argument(at + 1, 2)?;
            let is_one = self.is_one(at + 1, 2)?;
            let groups = values.split(|value| matches!(value, Value::Or));
            let mut groups = groups.filter(|group| !group.is_empty()).peekable();
            // It has nothing in it whose value is known, such as `1.0`.
            if groups.peek().is_none() && option != Curl::Address {
                self.reasons.insert(MAYBE);
            }
            for value in groups {
                match option {
                    Curl::Address => self.address(value, &place),
                    // Such a function has the last word on every certificate.
                    Curl::Callback if is_zero(value) == Some(true) => {}
                    Curl::Checks(off) if is_one => match is_zero(value) {
                        Some(true) => drop(self.into.found_checked(off, place.clone())),
                        Some(false) => {}
                        None => drop(self.reasons.insert(MAYBE)),
                    },
                    // One that is certain to be no zero turns nothing off.
                    Curl::Unknown if is_one && is_zero(value) == Some(false) => {}
                    Curl::Unknown if matches!(value, [Value::Text(_), ..]) => {
                        self.address(value, &place);
                    }
                    _ => drop(self.reasons.insert(MAYBE)),
                }
            }
        }
        Some(())
    }

    /// The word before the `::` that is before a word, if there is one: `stream` in
    /// `stream<tcp::socket>::server`.
    fn scope(&self, at: usize) -> &str {
        /// More than any real one has between `<` and `>`.
        const LONGEST: usize = 64;
        if !self.is_inside(at) {
            return "";
        }
        let mut depth = 0_usize;
        for token in self.all[..at - 2].iter().rev().take(LONGEST) {
            match token.kind {
                Sign(b'>') => depth += 1,
                Sign(b'<') if depth > 0 => depth -= 1,
                Word(word) if depth == 0 => return word,
                _ if depth == 0 => return "",
                _ => {}
            }
        }
        ""
    }

    /// Whether a word is behind `::`.
    fn is_inside(&self, at: usize) -> bool {
        at >= 2
            && self.all[at - 2..at]
                .iter()
                .all(|token| token.kind == Sign(b':'))
    }

    /// What other libraries are told of the check. One that isn't asked for by a server is
    /// that of the other side's certificate, which few servers want to see.
    fn checks(&mut self, at: usize, argument: usize, off: Checks, place: Occurrence) -> Option<()> {
        let values = self.argument(at + 1, argument)?;
        let is_one = self.is_one(at + 1, argument)?;
        let mut is_off = false;
        let mut is_unclear = false;
        let groups = values.split(|value| matches!(value, Value::Or));
        for group in groups.filter(|group| !group.is_empty()) {
            let says = |ends: &[&str]| {
                let is = |name: &str| ends.iter().any(|end| name.ends_with(end));
                let mut names = group.iter();
                names.any(|value| matches!(value, Value::Name(name) if is(name)))
            };
            let none = says(&["VERIFY_NONE", "verify_none", "VerifyNone", "QueryPeer"])
                || is_one && is_zero(group) == Some(true);
            let some = says(&[
                "VERIFY_PEER",
                "VERIFY_REQUIRED",
                "verify_peer",
                "VerifyPeer",
                "AutoVerifyPeer",
            ]) || is_one && is_zero(group) == Some(false);
            is_off |= none && !some;
            is_unclear |= none == some;
        }
        // Qt takes no errors at all, or a list of those that don't count.
        if place.symbol == "ignoreSslErrors" {
            let is_call = self.all.get(at + 1).map(|token| &token.kind) == Some(&Sign(b'('));
            is_off = !is_call || values.is_empty();
            is_unclear = !is_off;
        }
        // A function that has the last word on every certificate.
        let is_none = |value: &Value| {
            matches!(
                value,
                Value::Number(0) | Value::Or | Value::Name("NULL" | "nullptr")
            )
        };
        if place.symbol.ends_with("_set_verify") {
            let callback = self.argument(at + 1, 2)?;
            is_unclear |= !is_off && !callback.iter().all(is_none);
        }
        if takes_function(&place.symbol) {
            is_off = false;
            is_unclear = !values.iter().all(is_none) && !self.compares_name(at + 1, argument)?;
        }
        let (client, server) = match self.ends {
            Some(ends) => ends,
            None => {
                self.file.budget.spend(self.all.len())?;
                let streams = streams(self.all);
                let has = |is: fn(&str, &str) -> bool| {
                    let mut all = self.all.iter().enumerate();
                    all.any(|(at, token)| match token.kind {
                        Word(word) => match self.scope(at) {
                            scope if streams.contains(scope) => is(word, "stream"),
                            scope => is(word, scope),
                        },
                        _ => false,
                    })
                };
                *self.ends.insert((has(is_client), has(is_server)))
            }
        };
        if server && !client {
            return Some(());
        }
        if is_unclear || is_off && server {
            self.reasons.insert(MAYBE);
        } else if is_off {
            self.into.found_checked(off, place);
        }
        Some(())
    }

    /// Whether an argument is the function of Boost that compares the name of the server,
    /// and nothing around it: `[v = host_name_verification(h)](…) { return true; }` isn't.
    fn compares_name(&mut self, open: usize, wanted: usize) -> Option<bool> {
        let given = self.written(open, wanted)?;
        if self.comparisons.is_none() {
            self.comparisons = Some(comparisons(self.all, self.file.budget)?);
        }
        let known = self.comparisons.as_ref()?;
        Some(match given {
            [Token {
                kind: Word(name), ..
            }] => known.variables.contains(name),
            _ => {
                !known.is_own
                    && comparison(given, &known.defined, self.file.budget)? == Some(given.len())
            }
        })
    }

    /// Of what is written one behind another, the first says how it begins.
    fn address(&mut self, value: &[Value], place: &Occurrence) {
        match value.first() {
            Some(Value::Text(text)) => {
                if address::is_tls(text.as_bytes()) || text.eq_ignore_ascii_case("https") {
                    self.into.found_checked(Checks::Unseen, place.clone());
                }
            }
            Some(Value::Number(0) | Value::Name("NULL" | "nullptr")) => {}
            _ => drop(self.reasons.insert(ADDRESS)),
        }
    }

    /// Whether an argument is one word, number or text and nothing else, and so is
    /// all that this file gives for it. `!1`, `1 - 1` and `(long)x` aren't.
    fn is_one(&self, open: usize, wanted: usize) -> Option<bool> {
        self.is_single(self.written(open, wanted)?, 0)
    }

    // An ambiguous binding of the function affects both algorithms. A
    // conflicting identifier only rules out the corresponding family.
    fn cng_names(&self) -> Option<(bool, bool)> {
        if !self.file.path.ends_with(".c")
            || self.all.len() >= MAX_TOKENS
            || !self.source.contains("BCRYPT_ML")
            || self.source.contains("??/")
        {
            return Some((false, false));
        }
        self.file.budget.spend(self.all.len() * 4)?;
        let kind = |i| self.all.get(i).map(|t: &Token| &t.kind);
        // A bare f(name) could declare a local. Require an expression
        // context before treating the argument as an unrelated read.
        let read = |i: usize| {
            let before = |n| i.checked_sub(n).and_then(kind);
            let expression = |n| matches!(before(n), Some(Word("return") | Sign(b'=')));
            let comparison =
                matches!(kind(i + 1), Some(Sign(b'=' | b'!'))) && kind(i + 2) == Some(&Sign(b'='));
            comparison
                || matches!(kind(i + 1), Some(Sign(b';' | b')' | b',')))
                    && (expression(1)
                        || expression(3)
                            && matches!(before(2), Some(Word(_)))
                            && before(1) == Some(&Sign(b'(')))
        };
        let (mut dsa, mut kem) = (true, true);
        for (i, token) in self.all.iter().enumerate() {
            match token.kind {
                Directive(name) if name != "include" => return Some((false, false)),
                Word("BCryptOpenAlgorithmProvider")
                    if !read(i)
                        && (kind(i + 1) != Some(&Sign(b'('))
                            || kind(i + 2) != Some(&Sign(b'&'))) =>
                {
                    return Some((false, false));
                }
                Word(id @ ("BCRYPT_MLDSA_ALGORITHM" | "BCRYPT_MLKEM_ALGORITHM")) => {
                    if read(i)
                        || i >= 5 && kind(i - 5) == Some(&Word("BCryptOpenAlgorithmProvider"))
                    {
                        continue;
                    }
                    if id == "BCRYPT_MLDSA_ALGORITHM" {
                        dsa = false;
                    } else {
                        kem = false;
                    }
                }
                _ => {}
            }
        }
        Some((dsa, kem))
    }

    // The CNG identifiers omit the hyphen in the provider's string name.
    // An explicit provider selects a family, never a key parameter set.
    fn cng_family(
        &self,
        head: usize,
        at: usize,
        caller: Option<&str>,
        (dsa, kem): (bool, bool),
    ) -> Option<&'static str> {
        let caller = caller?;
        let args = self.all.get(at + 1..at + 11)?;
        let Word(handle) = args[2].kind else {
            return None;
        };
        let family = match args[4].kind {
            Word("BCRYPT_MLDSA_ALGORITHM") if dsa => "ML-DSA",
            Word("BCRYPT_MLKEM_ALGORITHM") if kem => "ML-KEM",
            _ => return None,
        };
        if !args.iter().map(|t| &t.kind).eq([
            &Sign(b'('),
            &Sign(b'&'),
            &Word(handle),
            &Sign(b','),
            &args[4].kind,
            &Sign(b','),
            &Word("NULL"),
            &Sign(b','),
            &Number(0),
            &Sign(b')'),
        ]) || at - head > 5
        {
            return None;
        }
        let before: Vec<_> = self.all[head..at].iter().map(|t| &t.kind).collect();
        let mut after = self.all[at + 11..].iter().map(|t| &t.kind);
        match before.as_slice() {
            [] | [Word("return")] if after.next() == Some(&Sign(b';')) => {}
            [Word("if"), Sign(b'(')] | [Word("if"), Sign(b'('), Sign(b'!')]
                if after.next() == Some(&Sign(b')')) => {}
            [Word("if"), Sign(b'('), Word(test), Sign(b'(')]
            | [Word("if"), Sign(b'('), Sign(b'!'), Word(test), Sign(b'(')]
                if !test.starts_with('_')
                    && !matches!(*test, "sizeof" | "alignof" | "typeof" | "typeof_unqual")
                    && after.next() == Some(&Sign(b')'))
                    && after.next() == Some(&Sign(b')')) => {}
            _ => return None,
        }
        let prefix = &self.all[at.saturating_sub(MAX_HEAD)..head];
        // Walk back over completed calls and blocks. Only an outer local
        // declaration can supply the handle. A semicolon in a for clause
        // does not start a new statement.
        let mut expected = Vec::new();
        let mut declared = false;
        for (i, token) in prefix.iter().enumerate().rev() {
            match token.kind {
                Sign(b')') => expected.push(b'('),
                Sign(b']') => expected.push(b'['),
                Sign(b'}') => expected.push(b'{'),
                Sign(b'{') if expected.is_empty() => {
                    return (declared && simple_c_function(&prefix[..i], caller)).then_some(family);
                }
                Sign(open @ (b'(' | b'[' | b'{')) if expected.pop() != Some(open) => return None,
                Word(name) if name == handle => {
                    if declared
                        || !expected.is_empty()
                        || i < 2
                        || !matches!(prefix[i - 2].kind, Sign(b'{' | b'}' | b';'))
                        || prefix[i - 1].kind != Word("BCRYPT_ALG_HANDLE")
                    {
                        return None;
                    }
                    let mut rest = prefix[i + 1..].iter().map(|t| &t.kind);
                    match rest.next() {
                        Some(Sign(b';')) => {}
                        Some(Sign(b'=')) if rest.take(2).eq([&Word("NULL"), &Sign(b';')]) => {}
                        _ => return None,
                    }
                    declared = true;
                }
                _ => {}
            }
        }
        None
    }

    /// One public receiver and one unambiguous sequence, all in the
    /// same C function body. Reject every other use of the API names,
    /// including prototypes, local functions and macro definitions.
    fn lms_verification(&self, verify: usize, caller: Option<&str>) -> Option<bool> {
        let Some(caller) = caller else {
            return Some(false);
        };
        self.file.budget.spend(self.all.len() * 6)?;
        let kind = |i: usize| self.all.get(i).map(|token| &token.kind);
        let starts = |i: usize| i > 0 && matches!(kind(i - 1), Some(Sign(b';' | b'{')));
        let mut sites = [None; 4];
        for (i, token) in self.all.iter().enumerate() {
            let slot = match token.kind {
                Directive("include") => {
                    let Some(&Word(name @ "mbedtls")) = kind(i + 2) else {
                        continue;
                    };
                    let start = name.as_ptr().addr() - self.source.as_ptr().addr();
                    if kind(i + 1) != Some(&Sign(b'<'))
                        || kind(i + 8) != Some(&End)
                        || start == 0
                        || !self.source[start - 1..].starts_with("<mbedtls/lms.h>")
                    {
                        continue;
                    }
                    0
                }
                Directive(_) => return Some(false),
                Word("mbedtls_lms_public_t") => 1,
                Word("mbedtls_lms_public_init") => 2,
                Word("mbedtls_lms_import_public_key") => 3,
                Word("mbedtls_lms_verify") if i != verify => return Some(false),
                _ => continue,
            };
            if sites[slot].replace(i).is_some() {
                return Some(false);
            }
        }
        let [Some(header), Some(declare), Some(init), Some(import)] = sites else {
            return Some(false);
        };
        if !(header < declare && declare < init && init < import && import < verify)
            || !starts(declare)
            || kind(declare + 2) != Some(&Sign(b';'))
            || self.all[declare..verify]
                .iter()
                .any(|t| matches!(t.kind, Sign(b'{' | b'}')))
        {
            return Some(false);
        }
        let Some(&Word(receiver)) = kind(declare + 1) else {
            return Some(false);
        };
        let Some(body) = self.all[..declare]
            .iter()
            .rposition(|t| t.kind == Sign(b'{'))
        else {
            return Some(false);
        };
        if !simple_c_function(&self.all[..body], caller) {
            return Some(false);
        }
        for (call, count) in [(init, 1), (import, 3), (verify, 5)] {
            if kind(call + 1) != Some(&Sign(b'('))
                || kind(call + 2) != Some(&Sign(b'&'))
                || kind(call + 3) != Some(&Word(receiver))
            {
                return Some(false);
            }
            let mut end = call + 4;
            for index in 1..count {
                if kind(end) != Some(&Sign(b',')) {
                    return Some(false);
                }
                let argument = self.written(call + 1, index)?;
                if argument.is_empty() {
                    return Some(false);
                }
                end += 1 + argument.len();
            }
            if kind(end) != Some(&Sign(b')')) {
                return Some(false);
            }
            // The declaration and three address arguments account for
            // every use, including within the remaining verify arguments.
            if call == verify
                && self.all[..end]
                    .iter()
                    .filter(|t| t.kind == Word(receiver))
                    .count()
                    != 4
            {
                return Some(false);
            }
            // Only a complete statement, a returned result or a direct
            // test of the result can establish use. Exclude sizeof etc.
            let statement = starts(call)
                || call == verify && starts(call - 1) && kind(call - 1) == Some(&Word("return"));
            if statement && kind(end + 1) == Some(&Sign(b';')) {
                continue;
            }
            if call == init
                || !starts(call - 2)
                || kind(call - 2) != Some(&Word("if"))
                || kind(call - 1) != Some(&Sign(b'('))
            {
                return Some(false);
            }
            if kind(end + 1) != Some(&Sign(b')'))
                && !(matches!(kind(end + 1), Some(Sign(b'!' | b'=')))
                    && kind(end + 2) == Some(&Sign(b'='))
                    && kind(end + 3) == Some(&Number(0))
                    && kind(end + 4) == Some(&Sign(b')')))
            {
                return Some(false);
            }
        }
        Some(true)
    }

    /// The LMS header names the same sets through an enum and a
    /// three-integer selector. Only literal triples from the existing catalog
    /// are identified. Dynamic choices keep the ordinary runtime notice.
    fn lms_parameters(&self, open: usize) -> Option<Meaning> {
        let key = self.written(open, 0)?;
        self.file.budget.spend(128)?;
        let start = open + 1 + key.len();
        if key.is_empty() || self.all.get(start + 6).map(|t| &t.kind) != Some(&Sign(b')')) {
            return Some(Meaning::Later);
        }
        let mut values = [0; 3];
        for (value, pair) in values
            .iter_mut()
            .zip(self.all[start..start + 6].as_chunks::<2>().0)
        {
            let (Sign(b','), Number(n)) = (&pair[0].kind, &pair[1].kind) else {
                return Some(Meaning::Later);
            };
            *value = *n;
        }
        let [levels, height, width] = values;
        let name = format!("WC_LMS_PARM_L{levels}_H{height}_W{width}");
        let all = super::names::parameters::chosen("LMS", &name, None);
        Some(if all.is_empty() {
            Meaning::Later
        } else {
            Meaning::Uses(all)
        })
    }

    /// An argument as it is written, or nothing if a statement ends in it.
    fn written(&self, open: usize, wanted: usize) -> Option<&'a [Token<'a>]> {
        self.written_in(self.all, open, wanted)
    }

    fn written_in(
        &self,
        all: &'a [Token<'a>],
        open: usize,
        wanted: usize,
    ) -> Option<&'a [Token<'a>]> {
        let (mut depth, mut index, mut start) = (0_usize, 0, open + 1);
        let mut end = all.len();
        for (at, token) in all.iter().enumerate().skip(open) {
            self.file.budget.spend(8)?;
            match token.kind {
                Sign(b'(' | b'[' | b'{') => depth += 1,
                Sign(b')' | b']' | b'}') => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        end = at;
                        break;
                    }
                }
                Sign(b',') if depth == 1 && index == wanted => {
                    end = at;
                    break;
                }
                Sign(b',') if depth == 1 => (index, start) = (index + 1, at + 1),
                Sign(b';') => return Some(&[]),
                _ => {}
            }
        }
        Some(all.get(start..end).unwrap_or_default())
    }

    fn is_single(&self, mut tokens: &[Token], depth: usize) -> Option<bool> {
        self.file.budget.spend(8)?;
        while let [Token {
            kind: Sign(b'('), ..
        }, inside @ .., Token {
            kind: Sign(b')'), ..
        }] = tokens
        {
            self.file.budget.spend(1)?;
            tokens = inside;
        }
        let [Token { kind, .. }] = tokens else {
            return Some(false);
        };
        let Word(word) = kind else {
            return Some(!matches!(kind, Sign(_)));
        };
        for given in self.values.get(word).into_iter().flatten() {
            // One without a value is given by each caller.
            if !given.is_empty() && (depth >= MAX_DEPTH || !self.is_single(given, depth + 1)?) {
                return Some(false);
            }
        }
        Some(true)
    }

    /// The values that an argument of a call can have, as far as this file tells.
    fn argument(&self, open: usize, wanted: usize) -> Option<Vec<Value<'a>>> {
        let (mut depth, mut index) = (0_usize, 0);
        let mut out = Vec::new();
        for (at, token) in self.all.iter().enumerate().skip(open) {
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
                _ if index == wanted && !is_around(&self.all[at..]) => {
                    self.value(&token.kind, 0, &mut out)?;
                }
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
                        for (at, token) in given.iter().enumerate() {
                            if !is_around(&given[at..]) {
                                self.value(&token.kind, depth + 1, out)?;
                            }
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

/// Whether this only says where the name behind it is from: `ssl` in `ssl::verify_none`.
fn is_around(tokens: &[Token]) -> bool {
    let is_sign = |at: usize| tokens.get(at).is_some_and(|token| token.kind == Sign(b':'));
    is_sign(1) && is_sign(2) && matches!(tokens[0].kind, Word(_))
}

/// The setter of Boost that takes a function which decides on certificates.
const SETS: &str = "set_verify_callback";

/// What a file does with the function of Boost that compares the name of the server.
struct Comparisons<'a> {
    /// Whether it has a function of its own with that name.
    is_own: bool,
    /// The names that are macros, which can stand for anything.
    defined: HashSet<&'a str>,
    /// The variables that are given this function and that nothing else happens to.
    variables: HashSet<&'a str>,
}

fn is_comparison(word: &str) -> bool {
    matches!(word, "host_name_verification" | "rfc2818_verification")
}

/// Behind the call of that function which these begin with, if they do.
fn comparison(tokens: &[Token], defined: &HashSet<&str>, budget: &Budget) -> Option<Option<usize>> {
    let mut at = 0;
    let mut scope = "ssl";
    while is_around(&tokens[at..]) {
        budget.spend(1)?;
        if let Word(word) = tokens[at].kind {
            if defined.contains(word) {
                return Some(None);
            }
            scope = word;
        }
        at += 3;
    }
    let is_open = tokens.get(at + 1).map(|next| &next.kind) == Some(&Sign(b'('));
    let is_named =
        matches!(tokens.get(at), Some(Token { kind: Word(word), .. }) if is_comparison(word));
    if scope != "ssl" || !is_open || !is_named {
        return Some(None);
    }
    let end = behind(tokens, at + 1);
    budget.spend(end)?;
    Some(Some(end))
}

/// All in a few passes, however many callbacks a file sets. What isn't sure isn't one.
fn comparisons<'a>(all: &'a [Token<'a>], budget: &Budget) -> Option<Comparisons<'a>> {
    let kind = |at: usize| all.get(at).map(|token| &token.kind);
    let before = |at: usize| at.checked_sub(1).and_then(kind);
    // Whether it is the `>` of `->`.
    let is_arrow = |at: usize| kind(at) == Some(&Sign(b'>')) && before(at) == Some(&Sign(b'-'));
    let is_set = |at: usize| {
        at >= 2
            && kind(at - 2) == Some(&Word(SETS))
            && kind(at - 1) == Some(&Sign(b'('))
            && matches!(kind(at + 1), Some(Sign(b')' | b',')))
    };
    budget.spend(3 * all.len())?;
    let mut defined = HashSet::new();
    for (at, token) in all.iter().enumerate() {
        if let (Directive("define"), Some(Word(name))) = (&token.kind, kind(at + 1)) {
            defined.insert(*name);
        }
    }
    // Whether a word can be the type in front of a name.
    let is_type = |word: &str| {
        let is_sign = matches!(
            word,
            "and_eq" | "bitand" | "bitor" | "compl" | "not_eq" | "or_eq" | "xor" | "xor_eq"
        );
        !is_sign && !STATEMENTS.contains(&word) && !defined.contains(word)
    };
    let mut is_own = false;
    // `other > name;` can be a function that changes it.
    let mut is_hidden = false;
    // Where the names with `::` between them start that this word is the last of.
    let mut start = 0;
    // Whether each is declared here, and whether it is given the function.
    let mut variables: HashMap<&str, (bool, bool)> = HashMap::new();
    for (at, token) in all.iter().enumerate() {
        let Word(word) = token.kind else {
            // `c##b` and `c\u00e9` are names that aren't seen.
            is_hidden |= match token.kind {
                Sign(b'#') => kind(at + 1) == Some(&Sign(b'#')),
                Sign(b'\\') => {
                    matches!(kind(at + 1), Some(Word(word)) if word.starts_with(['u', 'U']))
                }
                _ => false,
            };
            continue;
        };
        if at < 3 || !is_around(&all[at - 3..]) {
            start = at;
        }
        if is_comparison(word) {
            is_own |= match (before(start), kind(at + 1)) {
                (_, Some(Sign(b'='))) => true,
                // `auto (name)(int)` is a function too.
                (Some(Sign(b'(')), Some(Sign(b')'))) => true,
                // `decltype(auto) name(int)`
                (Some(Sign(b')' | b']')), Some(Sign(b'('))) => true,
                (Some(Word("using")), _) => false,
                (Some(Word(word)), _) => !STATEMENTS.contains(word) && !STORAGE.contains(word),
                (before, _) => {
                    matches!(before, Some(Directive(_) | Sign(b'>' | b'*' | b'&')))
                }
            };
        } else if word == SETS {
            // One of its own can change what it is given.
            is_hidden |= before(at) != Some(&Sign(b'.')) && !(at > 0 && is_arrow(at - 1));
        } else if word == "operator" {
            is_hidden |= kind(at + 1) == Some(&Sign(b'>'));
        } else if is_set(at) {
            variables.entry(word).or_default();
        }
    }
    if is_own || is_hidden {
        variables.clear();
    }
    let mut is_directive = false;
    for (at, token) in all.iter().enumerate() {
        let word = match token.kind {
            Directive(_) | End => {
                is_directive = token.kind != End;
                continue;
            }
            Word(word) => word,
            _ => continue,
        };
        let Some((is_declared, is_given)) = variables.get_mut(word) else {
            continue;
        };
        if is_set(at) && !is_directive {
            continue;
        }
        let is_template = before(at) == Some(&Sign(b'>')) && !is_arrow(at - 1);
        let is_declaration = is_template || matches!(before(at), Some(Word(word)) if is_type(word));
        *is_declared |= is_declaration;
        let is_fine = match kind(at + 1) {
            // Not `F &other = cb = …;`, by which it can be changed.
            Some(Sign(b'=')) => {
                let is_start = matches!(
                    before(at),
                    Some(Sign(b';' | b'{' | b'}' | b')') | Word("else" | "do")) | None
                );
                let end = comparison(&all[at + 2..], &defined, budget)?;
                *is_given = true;
                (is_start || is_declaration)
                    && end.is_some_and(|end| kind(at + 2 + end) == Some(&Sign(b';')))
            }
            // Not `p = &cb;`, nor `p = AND cb;`.
            Some(Sign(b';')) => is_template,
            _ => false,
        };
        if is_directive || !is_fine {
            variables.remove(word);
        }
    }
    variables.retain(|_, (is_declared, is_given)| *is_declared && *is_given);
    Some(Comparisons {
        is_own,
        variables: variables.into_keys().collect(),
        defined,
    })
}

/// The names that a file gives to a stream of Boost: `using tls = ssl::stream<socket>;`.
fn streams<'a>(all: &[Token<'a>]) -> HashSet<&'a str> {
    /// Longer than any that is written by hand.
    const LONGEST: usize = 64;
    let mut names = HashSet::new();
    for (at, token) in all.iter().enumerate() {
        let is_using = token.kind == Word("using");
        if !is_using && token.kind != Word("typedef") {
            continue;
        }
        let whole = all[at + 1..].iter().take(LONGEST);
        let whole: Vec<_> = whole.map(|token| &token.kind).collect();
        let Some(end) = whole.iter().position(|kind| **kind == Sign(b';')) else {
            continue;
        };
        let whole = &whole[..end];
        let open = whole.iter().position(|kind| **kind == Sign(b'<'));
        let of = open.and_then(|open| whole.get(open.checked_sub(1)?));
        let name = match whole {
            [Word(name), Sign(b'='), ..] if is_using => name,
            [.., Word(name)] if !is_using => name,
            _ => continue,
        };
        if matches!(of, Some(Word("stream" | "ssl_stream"))) {
            names.insert(*name);
        }
    }
    names
}

enum Value<'a> {
    Text(&'a str),
    Number(i64),
    Name(&'a str),
    /// What follows is given somewhere else, and takes the place of the others.
    Or,
}

/// The argument that says whether certificates are checked, and what is off without it.
fn unchecked(word: &str) -> Option<(usize, Checks)> {
    Some(match word {
        "SSL_CTX_set_verify"
        | "SSL_set_verify"
        | "wolfSSL_CTX_set_verify"
        | "wolfSSL_set_verify"
        | "mbedtls_ssl_conf_authmode" => (1, Checks::Off),
        SETS => (0, Checks::Off),
        word if takes_function(word) => (1, Checks::Off),
        // Boost and Asio, Qt, cpr, cpp-httplib.
        "set_verify_mode"
        | "setPeerVerifyMode"
        | "ignoreSslErrors"
        | "VerifySsl"
        | "enable_server_certificate_verification" => (0, Checks::Off),
        "enable_server_hostname_verification" => (0, Checks::HostnameOff),
        _ => return None,
    })
}

/// Whether it is given a function that takes the place of the whole check, or can overrule it.
fn takes_function(word: &str) -> bool {
    matches!(
        word,
        "SSL_CTX_set_cert_verify_callback"
            | "wolfSSL_CTX_set_cert_verify_callback"
            | "mbedtls_ssl_conf_verify"
            | "mbedtls_ssl_set_verify"
            | "set_verify_callback"
    )
}

fn is_client(word: &str, scope: &str) -> bool {
    const ENDS: &[&str] = &["_client_method", "_client", "SSL_connect", "_IS_CLIENT"];
    const WORDS: &[&str] = &[
        "BIO_new_ssl_connect",
        "SSL_set_connect_state",
        "SSLClient",
        "connectToHostEncrypted",
        "startClientEncryption",
    ];
    ENDS.iter().any(|end| word.ends_with(end))
        || WORDS.contains(&word)
        || word == "client" && is_side(scope)
}

/// Whether `client` and `server` in it are those of Boost.
fn is_side(scope: &str) -> bool {
    matches!(
        scope,
        "stream" | "ssl_stream" | "stream_base" | "handshake_type"
    )
}

/// Only by the words of the libraries: `upstream_server` can be whom a client talks to.
/// Those of Boost are `context::tls_server`, `stream_base::server` and `handshake_type::server`.
fn is_server(word: &str, scope: &str) -> bool {
    const ENDS: &[&str] = &["SSL_accept", "_SSL_IS_SERVER"];
    const WORDS: &[&str] = &[
        "SSL_set_accept_state",
        "SSLServer",
        "QSslServer",
        "startServerEncryption",
    ];
    ENDS.iter().any(|end| word.ends_with(end))
        || WORDS.contains(&word)
        || word.ends_with("_server_method") && (word.contains("TLS") || word.contains("SSL"))
        || word == "server" && is_side(scope)
        || !scope.is_empty()
            && word.ends_with("_server")
            && (word.starts_with("tls") || word.starts_with("ssl"))
}

/// What an option of libcurl is about.
#[derive(Clone, Copy, PartialEq)]
enum Curl {
    Address,
    /// What is off with a zero.
    Checks(Checks),
    Callback,
    Other,
    /// It isn't written as one of the names of libcurl.
    Unknown,
}

fn curl_option(name: &str) -> Curl {
    match name {
        "CURLOPT_URL" | "CURLUPART_URL" | "CURLUPART_SCHEME" => Curl::Address,
        "CURLOPT_SSL_VERIFYPEER"
        | "CURLOPT_PROXY_SSL_VERIFYPEER"
        | "CURLOPT_DOH_SSL_VERIFYPEER" => Curl::Checks(Checks::Off),
        "CURLOPT_SSL_VERIFYHOST"
        | "CURLOPT_PROXY_SSL_VERIFYHOST"
        | "CURLOPT_DOH_SSL_VERIFYHOST" => Curl::Checks(Checks::HostnameOff),
        "CURLOPT_SSL_CTX_FUNCTION" => Curl::Callback,
        // `CURLOPT_##name`
        "CURLOPT_" | "CURLUPART_" => Curl::Unknown,
        _ if name.starts_with("CURLOPT_") || name.starts_with("CURLUPART_") => Curl::Other,
        _ => Curl::Unknown,
    }
}

/// The same by the numbers in its header.
fn curl_number(number: i64) -> (Curl, &'static str) {
    let name = match number {
        64 => "CURLOPT_SSL_VERIFYPEER",
        81 => "CURLOPT_SSL_VERIFYHOST",
        248 => "CURLOPT_PROXY_SSL_VERIFYPEER",
        249 => "CURLOPT_PROXY_SSL_VERIFYHOST",
        306 => "CURLOPT_DOH_SSL_VERIFYPEER",
        307 => "CURLOPT_DOH_SSL_VERIFYHOST",
        10_002 => "CURLOPT_URL",
        20_108 => "CURLOPT_SSL_CTX_FUNCTION",
        _ => return (Curl::Other, ""),
    };
    (curl_option(name), name)
}

/// Whether a value is zero, if this can be told.
fn is_zero(value: &[Value]) -> Option<bool> {
    match value {
        [Value::Number(number)] => Some(*number == 0),
        [Value::Name("false" | "FALSE" | "NULL" | "nullptr")] => Some(true),
        [Value::Name("true" | "TRUE")] => Some(false),
        _ => None,
    }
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

/// `SSL_CTX_set_min_proto_version` and the like.
fn sets_version(word: &str) -> bool {
    word.starts_with("SSL_") && word.contains("_set_") && word.ends_with("_proto_version")
}

/// What only its headers have, and no program calls.
fn is_macro_of_openssl(word: &str) -> bool {
    word == RSA_GEN || sets_version(word)
}

/// The types that have the same name everywhere.
fn is_type(word: &str) -> bool {
    const TYPES: &[&str] = &[
        "auto", "bool", "char", "const", "double", "enum", "float", "int", "long", "short",
        "signed", "struct", "union", "unsigned", "void", "volatile",
    ];
    TYPES.contains(&word) || word.ends_with("_t")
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

/// What an argument of a function in C means, by its number or text.
pub(in crate::crypto) fn by_argument(value: Result<i64, &str>, by: By) -> Vec<Known> {
    match value {
        Ok(number) => chosen(&Value::Number(number), by),
        Err(text) => chosen(&Value::Text(text), by),
    }
}

fn chosen(value: &Value, by: By) -> Vec<Known> {
    let on_curve = |name: &str| Some((named("EC")?.with(Some(curve(name)?)), Some("keygen")));
    match (value, by) {
        (Value::Text(text) | Value::Name(text), By::Parameter(family)) => {
            super::names::parameters::chosen(family, text, None)
        }
        (Value::Number(number), By::Parameter(family)) => {
            super::names::parameters::chosen(family, "", Some(*number))
        }
        (Value::Text(text), By::Name | By::NameAndMore) => spelled(text),
        (Value::Text(text), By::WideName) => windows(text),
        (Value::Text(text), By::BotanName | By::BotanCppName) => system::botan_name(text),
        (Value::Text(text), By::CryptSetting) => system::crypt_setting(text),
        (Value::Text(text), By::RegistryName(registry)) => registry.algorithm(text),
        (Value::Name(name), By::Nss(table)) => system::nss_name(table, name),
        (Value::Number(number), By::Nss(table)) => system::nss_number(table, *number),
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
        (Value::Name(name), by) if !by.is_system() => constant(name),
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
