//! Source evidence for Linux socket addresses.

use super::{checksum, class, CHOSEN, FAMILY};
use crate::crypto::dotnet::{basic, pages, DotnetSource};
use crate::crypto::{name, Cryptography, File, MORE_PLACES};
use crate::{Budget, SPENT};
use aho_corasick::AhoCorasick;
use std::{cell::Cell, collections::HashSet, sync::LazyLock};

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
    if !interested(file.bytes) {
        return Ok(());
    }
    let text = String::from_utf8_lossy(file.bytes);
    file.budget.spend(text.len()).ok_or(SPENT)?;
    let name = file.name().to_ascii_lowercase();
    let name = name.trim_end_matches(".gz").trim_end_matches(".zst");
    let extension = name.rsplit_once('.').map_or("", |(_, extension)| extension);
    let read = match DotnetSource::of(name) {
        Some(page @ (DotnetSource::Web | DotnetSource::Handler | DotnetSource::Razor)) => {
            pages::kernel(into, file, &text, page)?
        }
        Some(DotnetSource::OtherPage) => false,
        _ => look_text(into, file, [text.as_ref()], Some(extension))?,
    };
    if !read {
        file.budget.spend(text.len()).ok_or(SPENT)?;
        look_text(into, file, [text.as_ref()], None)?;
    }
    Ok(())
}

pub(in crate::crypto) fn look_text<'a>(
    into: &mut Cryptography,
    file: &File,
    pieces: impl IntoIterator<Item = &'a str>,
    extension: Option<&str>,
) -> Result<bool, &'static str> {
    let status = Cell::new(Ok(true));
    let tokens = pieces.into_iter().enumerate().flat_map(|(index, piece)| {
        (index != 0).then_some(End).into_iter().chain(text_tokens(
            piece,
            extension,
            file.budget,
            &status,
        ))
    });
    look(into, file, tokens, 0)?;
    status.into_inner()
}

fn text_tokens<'a, 'b>(
    text: &'a str,
    extension: Option<&str>,
    budget: &'b Budget,
    status: &'b Cell<Result<bool, &'static str>>,
) -> impl Iterator<Item = Token<'a>> + 'b
where
    'a: 'b,
{
    let unmasked = extension.is_none();
    let extension = extension.unwrap_or_default();
    let rust = extension == "rs";
    let csharp = extension == "cs";
    let visual_basic = matches!(extension, "vb" | "vbs" | "bas");
    let shell = matches!(
        extension,
        "sh" | "bash" | "zsh" | "fish" | "ps1" | "cmd" | "bat"
    ) || !unmasked && !visual_basic && !csharp && text.starts_with("#!");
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
    let mut rest = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let mut line_start = true;
    let mut conditional = 0_usize;
    std::iter::from_fn(move || loop {
        if status.get() != Ok(true) {
            return None;
        }
        let bytes = rest.as_bytes();
        let Some(&byte) = bytes.first() else {
            if conditional != 0 {
                status.set(Ok(false));
            }
            return None;
        };
        if matches!(byte, b'\n' | b'\r') {
            rest = &rest[1..];
            line_start = true;
            return Some(End);
        }
        if byte.is_ascii_whitespace() {
            rest = &rest[1..];
            continue;
        }
        if !unmasked && !visual_basic && !csharp {
            if let Some(after) = rest
                .strip_prefix("\\\r\n")
                .or_else(|| rest.strip_prefix("\\\n"))
            {
                rest = after;
                line_start = true;
                continue;
            }
        }
        if csharp && line_start {
            if let Some(directive) = csharp_directive(rest) {
                match directive {
                    "if" => conditional += 1,
                    "else" | "elif" | "endif" if conditional == 0 => {
                        status.set(Ok(false));
                        return None;
                    }
                    "endif" => conditional -= 1,
                    _ => {}
                }
                rest = end_of_line(rest);
                continue;
            }
        }
        line_start = false;
        if !unmasked
            && (rest.starts_with("//") && !shell && !visual_basic
                || rest.starts_with("--") && sql
                || byte == b'#' && shell
                || visual_basic && rest.starts_with(basic::APOSTROPHES))
        {
            rest = end_of_line(rest);
            continue;
        }
        if let Some(body) = rest
            .strip_prefix("/*")
            .filter(|_| !unmasked && !shell && !visual_basic)
        {
            if csharp {
                let Some(after) = csharp_comment(body, conditional > 0) else {
                    status.set(Ok(false));
                    return None;
                };
                rest = after;
            } else {
                rest = after_comment(body, rust);
            }
            continue;
        }
        if !unmasked && !visual_basic && !csharp {
            if let Some(after) = raw_text(rest, rust) {
                rest = after;
                return Some(Other);
            }
        }
        if visual_basic && rest.starts_with(basic::QUOTES) {
            let Some((body, after)) = basic::quoted(rest) else {
                status.set(Ok(false));
                return None;
            };
            rest = after;
            return Some(Text(body));
        }
        if csharp {
            match csharp_text(rest, conditional > 0) {
                Ok(Some((body, after))) => {
                    rest = after;
                    return Some(Text(body));
                }
                Err(()) => {
                    status.set(Ok(false));
                    return None;
                }
                Ok(None) => {}
            }
        }
        if byte == b'\'' && rust && rust_lifetime(bytes) {
            rest = &rest[1..];
            continue;
        }
        if !unmasked && !visual_basic && matches!(byte, b'\'' | b'"' | 96) {
            let start = if bytes.starts_with(&[byte; 3]) { 3 } else { 1 };
            let ends = one_line && start == 1 && byte != 96;
            let end = match closing_quote(&bytes[start..], byte, start, ends) {
                Ok(end) => end,
                Err(looked) => {
                    if csharp {
                        status.set(Ok(false));
                        return None;
                    }
                    if budget.spend(looked).is_none() {
                        status.set(Err(SPENT));
                    }
                    rest = &rest[start..];
                    return Some(Other);
                }
            };
            let token = Text(&rest[start..start + end]);
            rest = &rest[start + end + start..];
            return Some(token);
        }
        let word = |byte: &u8| {
            byte.is_ascii_alphanumeric() || matches!(*byte, b'_' | b'$') || *byte >= 128
        };
        let char_word = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
        let end = if visual_basic || unmasked {
            rest.find(|c| !char_word(c)).unwrap_or(rest.len())
        } else {
            bytes.iter().take_while(|b| word(b)).count()
        };
        if end != 0 {
            let mut end = end;
            // `10'000` in C++
            while one_line
                && byte.is_ascii_digit()
                && bytes.get(end) == Some(&b'\'')
                && bytes.get(end + 1).is_some_and(u8::is_ascii_alphanumeric)
            {
                end += 1;
                end += bytes[end..].iter().take_while(|b| word(b)).count();
            }
            let (known, after) = rest.split_at(end);
            if visual_basic
                && known.eq_ignore_ascii_case("rem")
                && (after.is_empty() || after.starts_with(char::is_whitespace))
                && !text[..text.len() - rest.len()]
                    .trim_ascii_end()
                    .ends_with('.')
            {
                rest = end_of_line(after);
                continue;
            }
            rest = after;
            return Some(if byte.is_ascii_digit() {
                number(known)
            } else {
                Word(known)
            });
        }
        let end = match bytes {
            [b':' | b'=' | b'!' | b'<' | b'>', b'=', ..] | [b'=', b'>', ..] | [b':', b':', ..] => 2,
            _ if visual_basic || unmasked => rest.chars().next()?.len_utf8(),
            _ => 1,
        };
        let (known, after) = rest.split_at(end);
        rest = after;
        return Some(Sign(known));
    })
}

fn end_of_line(text: &str) -> &str {
    text.find(['\n', '\r']).map_or("", |end| &text[end..])
}

fn csharp_directive(line: &str) -> Option<&str> {
    let gap = [' ', '\t', '\x0b', '\x0c'];
    let text = line
        .trim_start_matches(gap)
        .strip_prefix('#')?
        .trim_start_matches(gap);
    text.split(|c: char| !c.is_alphanumeric() && c != '_')
        .next()
}

fn csharp_boundary(text: &str) -> bool {
    matches!(csharp_directive(text), Some("else" | "elif" | "endif"))
}

fn csharp_comment(mut text: &str, in_conditional: bool) -> Option<&str> {
    if !in_conditional {
        return text.split_once("*/").map(|(_, after)| after);
    }
    while let Some(next) = text.find(['*', '\n', '\r']) {
        let (mark, after) = text[next..].split_at(1);
        if mark == "*" {
            if let Some(after) = after.strip_prefix('/') {
                return Some(after);
            }
        } else if csharp_boundary(after) {
            return None;
        }
        text = after;
    }
    None
}

fn csharp_text(rest: &str, in_conditional: bool) -> Result<Option<(&str, &str)>, ()> {
    let verbatim = ["@\"", "@$\""]
        .iter()
        .find(|prefix| rest.starts_with(**prefix));
    let opening = if let Some(prefix) = verbatim {
        prefix.len()
    } else {
        let quotes = rest.bytes().take_while(|&byte| byte == b'"').count();
        if quotes < 3 {
            return Ok(None);
        }
        quotes
    };
    let text = &rest[opening..];
    let mut at = 0;
    while let Some(next) = text[at..].find(['"', '\n', '\r']) {
        at += next;
        if text.as_bytes()[at] != b'"' {
            at += 1;
            if in_conditional && csharp_boundary(&text[at..]) {
                return Err(());
            }
        } else if verbatim.is_some() {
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
    Err(())
}

/// Where the text ends, or how far it was looked for.
fn closing_quote(bytes: &[u8], quote: u8, width: usize, one_line: bool) -> Result<usize, usize> {
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        if byte == quote && bytes[at..].starts_with(&[quote; 3][..width]) {
            return Ok(at);
        }
        if one_line && matches!(byte, b'\n' | b'\r') {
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
