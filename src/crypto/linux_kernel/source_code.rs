//! Source evidence for Linux socket addresses.

use super::{checksum, class, CHOSEN, FAMILY};
use crate::crypto::{
    dotnet::{basic, pages, starts_xml, xml_literal, DotnetSource},
    name, Cryptography, File, MORE_PLACES,
};
use crate::{Budget, SPENT};
use aho_corasick::AhoCorasick;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::LazyLock,
};

/// As many as any of the readers of source takes.
const MAX_TOKENS: usize = 12_000_000;
const MAX_ARGUMENT: usize = 64;
const MAX_ALIASES: usize = 8;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::crypto) enum Token<'a> {
    Word(&'a str),
    Number(u64),
    Text(&'a str),
    Sign(&'a str),
    End,
    Other,
}
use Token::*;

pub(in crate::crypto) fn interested(bytes: &[u8]) -> bool {
    static WORDS: LazyLock<AhoCorasick> = LazyLock::new(|| {
        crate::finder(&[
            "AF_ALG",
            "PF_ALG",
            "sockaddr_alg",
            "socket",
            "Socket",
            "SOCKET",
            "open_alg",
            "AlgAddr",
            "SockaddrALG",
            "AddressFamily",
        ])
    });
    WORDS.is_match(bytes)
}

pub(in crate::crypto) fn number(raw: &str) -> Token<'_> {
    let raw = [
        "u64", "u32", "u16", "u8", "i64", "i32", "i16", "i8", "UL", "U", "L", "ul", "u", "l",
    ]
    .iter()
    .find_map(|&suffix| raw.strip_suffix(suffix))
    .unwrap_or(raw);
    let (digits, radix) = match raw.as_bytes() {
        [b'0', b'x' | b'X', ..] => (&raw[2..], 16),
        [b'0', b'o' | b'O', ..] => (&raw[2..], 8),
        [b'0', b'b' | b'B', ..] => (&raw[2..], 2),
        [b'0', b'0'..=b'7', ..] => (raw, 8),
        _ => (raw, 10),
    };
    if digits.len() > 24 {
        return Other;
    }
    let value = digits
        .chars()
        .filter(|ch| !matches!(ch, '_' | '\''))
        .try_fold(0_u64, |value, ch| {
            value
                .checked_mul(u64::from(radix))?
                .checked_add(u64::from(ch.to_digit(radix)?))
        });
    value.map_or(Other, Number)
}

pub(in crate::crypto) fn look<'a>(
    into: &mut Cryptography,
    file: &File,
    tokens: impl Iterator<Item = Token<'a>>,
    family_index: usize,
) -> Result<(), &'static str> {
    let tokens: Vec<_> = tokens.take(MAX_TOKENS + 1).collect();
    file.budget.spend(tokens.len() * 8).ok_or(SPENT)?;
    if tokens.len() > MAX_TOKENS {
        // The rest is still read for everything else.
        into.missed(file.path, SPENT);
        return Ok(());
    }
    if uses(&tokens, family_index, file.budget).ok_or(SPENT)? {
        let path = name(file.path);
        if !into.kernel_sources.contains(&path) {
            if !into.keep(path.len()) {
                return Err(MORE_PLACES);
            }
            into.kernel_sources.insert(path);
        }
    }
    Ok(())
}

pub(in crate::crypto) fn raw(into: &mut Cryptography, file: &File) -> Result<(), &'static str> {
    let file_name = file.name().to_ascii_lowercase();
    let file_name = file_name.trim_end_matches(".gz").trim_end_matches(".zst");
    let extension = file_name
        .rsplit_once('.')
        .map_or("", |(_, extension)| extension);
    let conditional_text = extension == "cs"
        && file.bytes.contains(&b'#')
        && (crate::contains(file.bytes, b"\"\"\"") || crate::contains(file.bytes, b"@\""));
    if !conditional_text && !interested(file.bytes) {
        return Ok(());
    }
    let text = String::from_utf8_lossy(file.bytes);
    file.budget.spend(text.len()).ok_or(SPENT)?;
    let text = text.trim_start_matches('\u{feff}');
    let complete = match DotnetSource::of(file_name) {
        Some(page @ (DotnetSource::Web | DotnetSource::Handler | DotnetSource::Razor)) => {
            pages::kernel(into, file, text, page)?
        }
        Some(DotnetSource::Csharp) => pages::kernel_csharp(into, file, [text])?,
        Some(DotnetSource::OtherPage) => false,
        _ => scan_raw(
            into,
            file,
            text,
            Some(extension),
            &mut TextReadings::default(),
        )?,
    };
    if complete {
        return Ok(());
    }
    into.missed(
        file.path,
        "has .NET source whose code boundaries could not be read",
    );
    // Recover from an uncertain page boundary by reading possible C# arms
    // and looking once without treating comments or quotes as delimiters.
    file.budget.spend(text.len()).ok_or(SPENT)?;
    scan_raw(into, file, text, None, &mut TextReadings::default())?;
    file.budget.spend(text.len()).ok_or(SPENT)?;
    let mut readings = TextReadings::default();
    let result = (|| {
        loop {
            scan_raw(into, file, text, Some("cs"), &mut readings)?;
            if readings.pending.is_empty() || into.kernel_sources.contains(&name(file.path)) {
                break;
            }
            readings.path = readings.pending.pop_front().unwrap_or_default();
            readings.at = 0;
            file.budget.spend(text.len()).ok_or(SPENT)?;
        }
        Ok(())
    })();
    if readings.uncertain {
        into.missed(
            file.path,
            "has conditional C# text that could not be read completely",
        );
    }
    result
}

pub(in crate::crypto) fn basic_pieces<'a>(
    into: &mut Cryptography,
    file: &File,
    pieces: impl IntoIterator<Item = &'a str>,
) -> Result<bool, &'static str> {
    let mut text = String::new();
    for piece in pieces {
        file.budget.spend(piece.len() + 1).ok_or(SPENT)?;
        text.push_str(piece);
        text.push('\n');
    }
    scan_raw(into, file, &text, Some("vb"), &mut TextReadings::default())
}

fn scan_raw(
    into: &mut Cryptography,
    file: &File,
    text: &str,
    extension: Option<&str>,
    readings: &mut TextReadings,
) -> Result<bool, &'static str> {
    let unmasked = extension.is_none();
    let extension = extension.unwrap_or_default();
    let mut complete = true;
    let rust = extension == "rs";
    let csharp = extension == "cs";
    let lines = match extension {
        "cs" => LineEnds::Csharp,
        "js" | "mjs" | "cjs" | "jsx" | "ts" | "mts" | "cts" | "tsx" => LineEnds::JavaScript,
        _ => LineEnds::Ascii,
    };
    let basic = matches!(extension, "vb" | "vbs" | "bas");
    let shell =
        matches!(
            extension,
            "sh" | "bash" | "zsh" | "fish" | "ps1" | "cmd" | "bat"
        ) || !unmasked && !basic && matches!(lines, LineEnds::Ascii) && text.starts_with("#!");
    let sql = extension == "sql";
    // In these a quote closes on its own line. In the others a text can go on.
    let one_line = matches!(
        extension,
        "c" | "h"
            | "cc"
            | "cpp"
            | "cxx"
            | "hh"
            | "hpp"
            | "hxx"
            | "m"
            | "mm"
            | "java"
            | "kt"
            | "kts"
            | "scala"
            | "groovy"
            | "gradle"
            | "cs"
            | "go"
            | "js"
            | "mjs"
            | "cjs"
            | "jsx"
            | "ts"
            | "mts"
            | "cts"
            | "tsx"
            | "py"
            | "lua"
    );
    let mut spent = false;
    let mut rest = text.strip_prefix('\u{feff}').unwrap_or(text);
    if matches!(lines, LineEnds::JavaScript) && rest.starts_with("#!") {
        rest = &rest[lines.offset(rest.as_bytes())..];
    }
    let mut line_start = true;
    let mut starts_value = false;
    let mut conditional: Vec<Conditional> = Vec::new();
    let mut symbols = HashMap::new();
    let tokens = std::iter::from_fn(|| loop {
        let bytes = rest.as_bytes();
        let byte = *bytes.first()?;
        let line = lines.width(bytes);
        if line != 0 {
            rest = &rest[line..];
            line_start = true;
            return Some(End);
        }
        if byte.is_ascii_whitespace() {
            rest = &rest[1..];
            continue;
        }
        if csharp {
            let space = csharp_space(bytes);
            if space != 0 {
                rest = &rest[space..];
                continue;
            }
        }
        if let Some(after) = rest
            .strip_prefix("\\\r\n")
            .or_else(|| rest.strip_prefix("\\\n"))
            .filter(|_| !basic && !unmasked)
        {
            rest = after;
            line_start = true;
            continue;
        }
        if csharp && line_start {
            if let Some((directive, tail)) = csharp_directive(rest) {
                let after = lines.offset(tail.as_bytes());
                match directive {
                    "if" => {
                        let parent = conditional.last().map_or(Some(true), |arm| arm.active);
                        let mut arm = Conditional {
                            active: None,
                            remaining: parent,
                        };
                        arm.choose(csharp_condition(&tail[..after], &symbols));
                        conditional.push(arm);
                    }
                    "else" | "elif" => {
                        if let Some(arm) = conditional.last_mut() {
                            arm.choose(if directive == "else" {
                                Some(true)
                            } else {
                                csharp_condition(&tail[..after], &symbols)
                            });
                        }
                    }
                    "endif" => {
                        conditional.pop();
                    }
                    "define" | "undef" => {
                        let symbol = csharp_argument(&tail[..after]);
                        if symbol.starts_with(|c: char| c.is_alphabetic() || c == '_')
                            && symbol.chars().all(|c| c.is_alphanumeric() || c == '_')
                        {
                            match conditional.last().map_or(Some(true), |arm| arm.active) {
                                Some(true) => {
                                    symbols.insert(symbol, directive == "define");
                                }
                                Some(false) => {}
                                None => {
                                    symbols.remove(symbol);
                                }
                            }
                        }
                    }
                    _ => {}
                }
                rest = &tail[after..];
                continue;
            }
            if conditional
                .last()
                .is_some_and(|arm| arm.active == Some(false))
            {
                rest = &rest[lines.offset(bytes)..];
                continue;
            }
        }
        line_start = false;
        if rest.starts_with("//") && !shell && !basic && !unmasked
            || rest.starts_with("--") && sql
            || byte == b'#' && shell
            || basic && rest.starts_with(basic::APOSTROPHES)
        {
            rest = &rest[lines.offset(bytes)..];
            continue;
        }
        if rest.starts_with("/*") && !shell && !basic && !unmasked {
            rest = after_comment(&rest[2..], rust);
            continue;
        }
        if starts_value
            && byte == b'_'
            && extension == "vb"
            && text[..text.len() - rest.len()].ends_with(char::is_whitespace)
        {
            let after = rest[1..].trim_start_matches([' ', '\t']);
            if lines.width(after.as_bytes()) != 0 || after.starts_with('\'') {
                rest = &after[lines.offset(after.as_bytes())..];
                continue;
            }
        }
        if std::mem::take(&mut starts_value) && extension == "vb" && starts_xml(rest) {
            let head = &rest[..rest.floor_char_boundary(64 << 10)];
            match xml_literal(head, file.budget) {
                Ok(Some(length)) => {
                    rest = &rest[length..];
                    return Some(Other);
                }
                Ok(None) => spent = file.budget.spend(head.len()).is_none(),
                Err(_) => spent = true,
            }
            if spent {
                return None;
            }
        }
        if basic && rest.starts_with(basic::QUOTES) {
            let Some((body, after)) = basic::quoted(rest) else {
                complete = false;
                return None;
            };
            rest = after;
            return Some(Text(body));
        }
        if let Some(after) = raw_text(rest, rust).filter(|_| !basic && !unmasked) {
            rest = after;
            return Some(Other);
        }
        if csharp {
            let may_vary = conditional.last().is_some_and(|arm| arm.active.is_none());
            match csharp_text(rest, may_vary.then_some(&mut *readings)) {
                Ok(Some((body, after))) => {
                    rest = after;
                    return Some(Text(body));
                }
                Err((opening, looked)) => {
                    spent = file.budget.spend(looked).is_none();
                    rest = if spent { "" } else { &rest[opening..] };
                    return Some(Other);
                }
                Ok(None) => {}
            }
        }
        if byte == b'\'' && rust && rust_lifetime(bytes) {
            rest = &rest[1..];
            continue;
        }
        if !basic && !unmasked && matches!(byte, b'\'' | b'"' | 96) {
            let start = if bytes.starts_with(&[byte; 3]) { 3 } else { 1 };
            let ends = one_line && start == 1 && byte != 96;
            let end = match closing_quote(&bytes[start..], byte, start, ends, csharp) {
                Ok(end) => end,
                Err(looked) => {
                    // It opens nothing, as in `#error can't` or an unfinished file.
                    spent = file.budget.spend(looked).is_none();
                    rest = if spent { "" } else { &rest[start..] };
                    return Some(Other);
                }
            };
            let token = Text(&rest[start..start + end]);
            rest = &rest[start + end + start..];
            return Some(token);
        }
        let word_len = |bytes: &[u8]| {
            (0..bytes.len())
                .find(|&at| {
                    let byte = bytes[at];
                    !(byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$') || byte >= 128)
                        || byte >= 128
                            && (lines.width(&bytes[at..]) != 0
                                || csharp && csharp_space(&bytes[at..]) != 0)
                })
                .unwrap_or(bytes.len())
        };
        let mut end = if basic || unmasked {
            rest.find(|c: char| !c.is_alphanumeric() && !matches!(c, '_' | '$'))
                .unwrap_or(rest.len())
        } else {
            word_len(bytes)
        };
        if end != 0 {
            // `10'000` in C++
            while one_line
                && byte.is_ascii_digit()
                && bytes.get(end) == Some(&b'\'')
                && bytes.get(end + 1).is_some_and(u8::is_ascii_alphanumeric)
            {
                end += 1;
                end += word_len(&bytes[end..]);
            }
            let (known, after) = rest.split_at(end);
            if basic
                && known.eq_ignore_ascii_case("rem")
                && (after.is_empty() || after.starts_with(char::is_whitespace))
                && !text[..text.len() - rest.len()]
                    .trim_ascii_end()
                    .ends_with('.')
            {
                rest = &after[lines.offset(after.as_bytes())..];
                continue;
            }
            rest = after;
            starts_value = extension == "vb" && known.eq_ignore_ascii_case("return");
            return Some(if byte.is_ascii_digit() {
                number(known)
            } else {
                Word(known)
            });
        }
        let end = match bytes {
            [b':' | b'=' | b'!' | b'<' | b'>', b'=', ..] | [b'=', b'>', ..] | [b':', b':', ..] => 2,
            _ => rest.chars().next()?.len_utf8(),
        };
        let (known, after) = rest.split_at(end);
        rest = after;
        starts_value = extension == "vb" && matches!(known, "=" | "(" | ",");
        return Some(Sign(known));
    });
    look(into, file, tokens, 0)?;
    if spent {
        return Err(SPENT);
    }
    Ok(complete)
}

#[derive(Clone, Copy)]
pub(in crate::crypto) enum LineEnds {
    Ascii,
    JavaScript,
    Csharp,
}

impl LineEnds {
    pub(in crate::crypto) fn width(self, rest: &[u8]) -> usize {
        match rest {
            [b'\r', b'\n', ..] => 2,
            [b'\n' | b'\r', ..] => 1,
            [0xc2, 0x85, ..] if matches!(self, Self::Csharp) => 2,
            [0xe2, 0x80, 0xa8 | 0xa9, ..] if !matches!(self, Self::Ascii) => 3,
            _ => 0,
        }
    }

    pub(in crate::crypto) fn offset(self, bytes: &[u8]) -> usize {
        (0..bytes.len())
            .find(|&at| self.width(&bytes[at..]) != 0)
            .unwrap_or(bytes.len())
    }
}

pub(in crate::crypto) fn csharp_space(rest: &[u8]) -> usize {
    match rest {
        [b' ' | b'\t' | 0x0b | 0x0c, ..] => 1,
        [0xc2, 0xa0, ..] => 2,
        [0xe1, 0x9a, 0x80, ..]
        | [0xe2, 0x80, 0x80..=0x8a | 0xaf, ..]
        | [0xe2, 0x81, 0x9f, ..]
        | [0xe3, 0x80, 0x80, ..] => 3,
        _ => 0,
    }
}

pub(in crate::crypto) fn csharp_trim(mut text: &str) -> &str {
    loop {
        let space = csharp_space(text.as_bytes());
        if space == 0 {
            return text;
        }
        text = &text[space..];
    }
}

fn csharp_directive(line: &str) -> Option<(&str, &str)> {
    let text = csharp_trim(csharp_trim(line).strip_prefix('#')?);
    let end = text.find(|c: char| !c.is_alphanumeric() && c != '_');
    Some(text.split_at(end.unwrap_or(text.len())))
}

struct Conditional {
    active: Option<bool>,
    remaining: Option<bool>,
}

impl Conditional {
    fn choose(&mut self, condition: Option<bool>) {
        fn both(left: Option<bool>, right: Option<bool>) -> Option<bool> {
            match (left, right) {
                (Some(false), _) | (_, Some(false)) => Some(false),
                (Some(true), other) | (other, Some(true)) => other,
                _ => None,
            }
        }
        self.active = both(self.remaining, condition);
        self.remaining = both(self.remaining, condition.map(|value| !value));
    }
}

fn csharp_argument(tail: &str) -> &str {
    tail.split_once("//").map_or(tail, |(code, _)| code).trim()
}

fn csharp_condition(tail: &str, symbols: &HashMap<&str, bool>) -> Option<bool> {
    let mut condition = csharp_argument(tail);
    let mut negated = false;
    loop {
        if let Some(inner) = condition.strip_prefix('!') {
            negated = !negated;
            condition = inner.trim_start();
        } else if let Some(inner) = condition
            .strip_prefix('(')
            .and_then(|rest| rest.strip_suffix(')'))
        {
            condition = inner.trim();
        } else {
            break;
        }
    }
    let value = match condition {
        "true" => true,
        "false" => false,
        _ => *symbols.get(condition)?,
    };
    Some(value != negated)
}

#[derive(Default)]
struct TextReadings {
    path: Vec<bool>,
    pending: VecDeque<Vec<bool>>,
    at: usize,
    alternatives: usize,
    uncertain: bool,
}

impl TextReadings {
    fn as_text(&mut self) -> bool {
        self.uncertain = true;
        let at = self.at;
        self.at += 1;
        if let Some(&choice) = self.path.get(at) {
            return choice;
        }
        if self.alternatives < 3 {
            let mut other = self.path.clone();
            other.resize(at, true);
            other.push(false);
            self.pending.push_back(other);
            self.alternatives += 1;
        }
        true
    }
}

fn csharp_text<'a>(
    rest: &'a str,
    mut readings: Option<&mut TextReadings>,
) -> Result<Option<(&'a str, &'a str)>, (usize, usize)> {
    let verbatim = rest.starts_with("@\"");
    let opening = if verbatim {
        2
    } else {
        let quotes = rest.bytes().take_while(|&byte| byte == b'"').count();
        if quotes < 3 {
            return Ok(None);
        }
        quotes
    };
    let text = &rest[opening..];
    let mut at = 0;
    while let Some(&byte) = text.as_bytes().get(at) {
        let line = LineEnds::Csharp.width(&text.as_bytes()[at..]);
        if line != 0 {
            at += line;
            if readings.is_some()
                && matches!(
                    csharp_directive(&text[at..]),
                    Some(("else" | "elif" | "endif", _))
                )
                && readings.take().is_some_and(|choices| !choices.as_text())
            {
                return Err((opening, at));
            }
        } else if byte != b'"' {
            at += 1;
        } else if verbatim {
            if text.as_bytes().get(at + 1) != Some(&b'"') {
                return Ok(Some((&text[..at], &text[at + 1..])));
            }
            at += 2;
        } else {
            let quotes = text[at..].bytes().take_while(|&byte| byte == b'"').count();
            if quotes >= opening {
                return Ok(Some((text[..at].trim(), &text[at + quotes..])));
            }
            at += quotes;
        }
    }
    Err((opening, text.len()))
}

/// Where the text ends, or how far it was looked for.
fn closing_quote(
    bytes: &[u8],
    quote: u8,
    width: usize,
    one_line: bool,
    csharp: bool,
) -> Result<usize, usize> {
    let lines = if csharp {
        LineEnds::Csharp
    } else {
        LineEnds::Ascii
    };
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        if byte == quote && bytes[at..].starts_with(&[quote; 3][..width]) {
            return Ok(at);
        }
        if one_line && lines.width(&bytes[at..]) != 0 {
            return Err(at);
        }
        at += match &bytes[at..] {
            [b'\\', b'\r', b'\n', ..] => 3,
            [b'\\', ..] => 2,
            _ => 1,
        };
    }
    Err(bytes.len())
}

fn after_comment(mut rest: &str, nested: bool) -> &str {
    if !nested {
        return rest.split_once("*/").map_or("", |(_, after)| after);
    }
    let mut level = 1_usize;
    while let Some(at) = rest.find(['/', '*']) {
        match rest.as_bytes().get(at..at + 2) {
            Some(b"/*") => {
                level += 1;
                rest = &rest[at + 2..];
            }
            Some(b"*/") => {
                rest = &rest[at + 2..];
                level -= 1;
                if level == 0 {
                    return rest;
                }
            }
            _ => rest = &rest[at + 1..],
        }
    }
    ""
}

fn raw_text(rest: &str, rust: bool) -> Option<&str> {
    if rust {
        let after = rest
            .strip_prefix('r')
            .or_else(|| rest.strip_prefix("br"))
            .or_else(|| rest.strip_prefix("cr"))?;
        let hashes = after.bytes().take_while(|byte| *byte == b'#').count();
        let body = after.get(hashes..)?.strip_prefix('"')?;
        let close = after.get(..=hashes)?;
        for (at, _) in body.match_indices('"') {
            if body[at + 1..].starts_with(&close[..hashes]) {
                return Some(&body[at + 1 + hashes..]);
            }
        }
        return Some("");
    }
    let after = ["R\"", "u8R\"", "uR\"", "UR\"", "LR\""]
        .iter()
        .find_map(|&prefix| rest.strip_prefix(prefix))?;
    let open = after
        .as_bytes()
        .iter()
        .take(17)
        .position(|byte| *byte == b'(')?;
    let (delimiter, body) = (&after[..open], &after[open + 1..]);
    for (at, _) in body.match_indices(')') {
        if let Some(after) = body[at + 1..]
            .strip_prefix(delimiter)
            .and_then(|rest| rest.strip_prefix('"'))
        {
            return Some(after);
        }
    }
    Some("")
}

fn rust_lifetime(bytes: &[u8]) -> bool {
    let end = bytes[1..]
        .iter()
        .take_while(|byte| byte.is_ascii_alphanumeric() || **byte == b'_')
        .count()
        + 1;
    end > 1 && bytes.get(end) != Some(&b'\'')
}

pub(in crate::crypto) fn handled(into: &mut Cryptography, path: &str) {
    if path.len() > crate::crypto::MAX_NAME {
        into.kernel_sources.remove(&name(path));
    } else {
        into.kernel_sources.remove(path);
    }
}

pub(in crate::crypto) fn finish(into: &mut Cryptography) {
    for path in std::mem::take(&mut into.kernel_sources) {
        into.missed(&path, CHOSEN);
    }
}

fn uses(tokens: &[Token], family_index: usize, budget: &Budget) -> Option<bool> {
    let mut start = 0;
    let (mut enumeration, mut enum_body) = (false, false);
    let mut calls = Vec::new();
    let mut previous = Other;
    for (at, token) in tokens.iter().enumerate() {
        let before = &tokens[start..at];
        let next = tokens.get(at + 1);
        let prev = previous;
        if *token != End {
            previous = *token;
        }
        match token {
            End | Sign(";") => start = at + 1,
            Word("enum") => enumeration = true,
            Sign("{") => (enum_body, enumeration) = (enumeration, false),
            Sign("}") => enum_body = false,
            Word(
                "AF_ALG" | "PF_ALG" | "$AF_ALG" | "$PF_ALG" | "sockaddr_alg" | "sockaddr_alg_new",
            ) => {
                let declaration = matches!(next, Some(Sign("=" | ":" | "{" | "=>")))
                    || matches!(token, Word("sockaddr_alg" | "sockaddr_alg_new"))
                        && prev == Word("struct")
                        && next == Some(&Sign(";"))
                    || enum_body
                        && matches!(prev, Sign("{" | ","))
                        && matches!(next, Some(Sign("," | "}")));
                let declaration = declaration || declaration_line(before, budget)?;
                if !declaration {
                    return Some(true);
                }
            }
            // The types of nix and of Go for the address.
            Word("AlgAddr" | "SockaddrALG") => {
                let declaration = matches!(prev, Word("struct" | "type" | "impl" | "for"))
                    || declaration_line(before, budget)?;
                if !declaration {
                    return Some(true);
                }
            }
            Word("AddressFamily")
                if matches!(
                    tokens.get(at + 1..at + 3),
                    Some([Sign("::" | "."), Word("ALG" | "Alg")])
                ) && !declaration_line(before, budget)? =>
            {
                return Some(true);
            }
            Word("socket" | "Socket" | "SOCKET" | "socket_create") if next == Some(&Sign("(")) => {
                calls.push(at + 1);
            }
            // Perl and Ruby can leave the brackets out.
            Word("socket") if family_index == 1 => calls.push(at),
            Word("Socket")
                if matches!(
                    tokens.get(at + 1..at + 3),
                    Some([Sign("."), Word("new" | "open" | "pair" | "socketpair")])
                ) =>
            {
                let bracket = tokens.get(at + 3) == Some(&Sign("("));
                calls.push(at + 2 + usize::from(bracket));
            }
            Word("open_alg") if tokens.get(at + 1) == Some(&Sign("(")) => {
                if let [Sign("("), Text(kind), Sign(","), Text(algorithm), Sign(")" | ","), ..] =
                    &tokens[at + 1..]
                {
                    if class(kind.as_bytes()).is_some() && !checksum(algorithm) {
                        return Some(true);
                    }
                }
            }
            _ => {}
        }
    }
    if calls.is_empty() {
        return Some(false);
    }
    let mut values = Vec::new();
    for (at, token) in tokens.iter().enumerate() {
        if let Word(word) = token {
            // The type in `const FAMILY: i32 = 38`.
            if at > 0 && tokens[at - 1] == Sign(":") {
                continue;
            }
            if let Some(value @ (Number(_) | Word(_))) = assignment(tokens, at) {
                values.push((*word, value));
            }
        }
    }
    let mut families = HashSet::new();
    for _ in 0..MAX_ALIASES {
        budget.spend(values.len() * 16)?;
        let before = families.len();
        for (word, value) in &values {
            if is_family(*value, &families) {
                families.insert(*word);
            }
        }
        if families.len() == before {
            break;
        }
    }
    for at in calls {
        budget.spend(MAX_ARGUMENT)?;
        // In a cast or a choice, too.
        if argument(tokens, at, family_index)
            .is_some_and(|tokens| tokens.iter().any(|token| is_family(*token, &families)))
        {
            return Some(true);
        }
    }
    Some(false)
}

fn declaration_line(before: &[Token], budget: &Budget) -> Option<bool> {
    let short = &before[before.len().saturating_sub(MAX_ARGUMENT)..];
    budget.spend(short.len())?;
    let start = short
        .iter()
        .position(|token| !matches!(token, Word("pub" | "export" | "static")))
        .unwrap_or(short.len());
    if matches!(
        short.get(start),
        Some(Word("use" | "import" | "from" | "using")) | Some(Sign("#"))
    ) {
        return Some(true);
    }
    if short
        .iter()
        .any(|token| matches!(token, Word("ADD_INT_MACRO" | "PyModule_AddIntMacro")))
    {
        return Some(true);
    }
    Some(short.windows(2).any(|pair| {
        matches!(pair, [Word(name), Sign("=" | ":=")] if name.starts_with("AF_") || name.starts_with("PF_"))
    }) || short.iter().any(|token| matches!(token, Word(name) if name.starts_with("AF_") || name.starts_with("PF_")))
        && short.contains(&Sign("=")))
}

fn assignment<'a>(tokens: &[Token<'a>], at: usize) -> Option<Token<'a>> {
    let tail = &tokens[at + 1..tokens.len().min(at + 12)];
    let start = match tail {
        [Sign("=" | ":=" | "=>"), ..] => 1,
        [Sign(":"), ..] => {
            tail.iter()
                .take_while(|token| !matches!(token, End | Sign(";" | "," | "{" | "}")))
                .position(|token| *token == Sign("="))?
                + 1
        }
        _ if at >= 2 && tokens[at - 2..at] == [Sign("#"), Word("define")] => 0,
        _ => return None,
    };
    let rest = &tail[start..];
    // Lua needs nothing between two statements, and Rust can write `38 as i32`.
    if let [value @ (Number(_) | Word(_)), Word(_), ..] = rest {
        return Some(*value);
    }
    let end = rest
        .iter()
        .position(|token| matches!(token, End | Sign(";" | "," | "}")))?;
    scalar(&rest[..end])
}

fn is_family(token: Token, families: &HashSet<&str>) -> bool {
    match token {
        Number(number) => number == u64::from(FAMILY),
        Word(word) => {
            matches!(word, "AF_ALG" | "PF_ALG" | "$AF_ALG" | "$PF_ALG") || families.contains(word)
        }
        // Ruby takes the family as a text or a symbol.
        Text(text) => matches!(
            text.trim_matches([':', '\'', '"']),
            "ALG" | "AF_ALG" | "PF_ALG"
        ),
        _ => false,
    }
}

fn argument<'a, 'b>(tokens: &'b [Token<'a>], open: usize, index: usize) -> Option<&'b [Token<'a>]> {
    let (mut depth, mut number, mut start) = (0_usize, 0_usize, open + 1);
    // Without brackets the statement ends them.
    let bare = tokens.get(open) != Some(&Sign("("));
    for (at, token) in tokens
        .iter()
        .enumerate()
        .take(open + MAX_ARGUMENT)
        .skip(open + 1)
    {
        match token {
            Sign("(" | "[" | "{") => depth += 1,
            Sign(")" | "]" | "}") if depth > 0 => depth -= 1,
            End if !bare => {}
            Sign("," | ")" | ";") | End if depth == 0 => {
                if number == index {
                    return Some(&tokens[start..at]);
                }
                if *token != Sign(",") {
                    return None;
                }
                number += 1;
                start = at + 1;
            }
            _ => {}
        }
    }
    None
}

fn scalar<'a>(mut tokens: &[Token<'a>]) -> Option<Token<'a>> {
    loop {
        tokens = match tokens {
            [End, rest @ ..] | [rest @ .., End] | [Sign("("), rest @ .., Sign(")")] => rest,
            [Word(_), Sign("." | "::"), rest @ ..] => rest,
            [value @ (Word(_) | Number(_))] => return Some(*value),
            _ => return None,
        };
    }
}
