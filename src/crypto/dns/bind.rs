//! The key and view.key blocks from the BIND 9 configuration reference.

use super::{found, missed, Cryptography, File, Lexer, Syntax, Token, SPENT};
use crate::crypto::algorithms::{named, Algorithm};

const BROKEN: &str = "has a malformed BIND statement";
const OTHER: &str = "has other BIND statements that are not read";

pub(super) fn read(into: &mut Cryptography, file: &File, text: &str) -> bool {
    let mut lexer = Lexer::new(text, Syntax::Bind);
    let known_name = word!(file.name(), b"named.conf", b"rndc.conf", b"rndc.key");
    if !known_name && !starts_with_block(&mut lexer) {
        return false;
    }
    if file.budget.spend(text.len()).is_none() {
        into.missed(file.path, SPENT);
        return true;
    }
    lexer = Lexer::new(text, Syntax::Bind);
    if let Err(line) = statements(into, file, &mut lexer) {
        missed(into, file, line, BROKEN);
    }
    true
}

fn starts_with_block(lexer: &mut Lexer<'_>) -> bool {
    let Ok(Some(start)) = lexer.next() else {
        return false;
    };
    if word!(
        start.text,
        b"trust-anchors",
        b"managed-keys",
        b"trusted-keys"
    ) {
        return expect(lexer, "{", start.line).is_ok();
    }
    if !word!(start.text, b"key", b"view") || value(lexer, start.line).is_err() {
        return false;
    }
    let Ok(Some(next)) = lexer.next() else {
        return false;
    };
    next.text == "{"
        || word!(start.text, b"view")
            && word!(next.text, b"IN", b"CH", b"HS")
            && expect(lexer, "{", start.line).is_ok()
}

fn statements(into: &mut Cryptography, file: &File, lexer: &mut Lexer<'_>) -> Result<(), u32> {
    let mut view = None;
    while let Some(start) = lexer.next()? {
        let line = start.line;
        if file.budget.spend(32 + file.path.len().min(1024)).is_none() {
            into.missed(file.path, SPENT);
            return Ok(());
        }
        if start.text == "}" && view.is_some() {
            expect(lexer, ";", line)?;
            view = None;
        } else if word!(start.text, b"key") {
            value(lexer, line)?;
            expect(lexer, "{", line)?;
            key(into, file, lexer, line)?;
        } else if word!(start.text, b"view") && view.is_none() {
            value(lexer, line)?;
            let rest = lexer.next()?.ok_or(line)?;
            if rest.text != "{" {
                if !word!(rest.text, b"IN", b"CH", b"HS") {
                    return Err(rest.line);
                }
                expect(lexer, "{", rest.line)?;
            }
            view = Some(line);
        } else if word!(start.text, b"include") {
            value(lexer, line)?;
            expect(lexer, ";", line)?;
            missed(
                into,
                file,
                line,
                "has an included BIND configuration that is not read here",
            );
        } else {
            if punctuation(start.text) {
                return Err(line);
            }
            skip(lexer, line)?;
            missed(into, file, line, OTHER);
        }
    }
    view.map_or(Ok(()), Err)
}

fn key(into: &mut Cryptography, file: &File, lexer: &mut Lexer<'_>, line: u32) -> Result<(), u32> {
    let mut algorithm = None;
    let mut secret = false;
    loop {
        let clause = lexer.next()?.ok_or(line)?;
        if file.budget.spend(32 + file.path.len().min(1024)).is_none() {
            into.missed(file.path, SPENT);
            return Ok(());
        }
        if clause.text == "}" {
            break;
        }
        let value = value(lexer, clause.line)?;
        expect(lexer, ";", clause.line)?;
        if word!(clause.text, b"algorithm") && algorithm.is_none() {
            algorithm = Some(value);
        } else if word!(clause.text, b"secret") && !secret {
            secret = true;
        } else {
            missed(
                into,
                file,
                clause.line,
                "has an unrecognized or repeated BIND key clause",
            );
        }
    }
    expect(lexer, ";", line)?;
    match algorithm {
        Some(token) => match hmac(token.text) {
            Some(algorithm) => found(into, file, token.line, "BIND TSIG", algorithm),
            None => missed(into, file, token.line, "has an unknown BIND TSIG algorithm"),
        },
        None => missed(into, file, line, "has a BIND key without an algorithm"),
    }
    if !secret {
        missed(into, file, line, "has a BIND key without a secret clause");
    }
    Ok(())
}

fn hmac(mut text: &str) -> Option<Algorithm> {
    if let Some(quoted) = text.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        text = quoted;
    }
    if let Some((base, _)) = text.rsplit_once('-').filter(|(_, digits)| {
        digits.bytes().all(|byte| byte.is_ascii_digit())
            && digits.parse::<u16>().is_ok_and(|value| value > 0)
    }) {
        text = base;
    }
    named(if word!(text, b"hmac-md5") {
        "HMAC-MD5"
    } else if word!(text, b"hmac-sha1") {
        "HMAC-SHA-1"
    } else if word!(text, b"hmac-sha224") {
        "HMAC-SHA-224"
    } else if word!(text, b"hmac-sha256") {
        "HMAC-SHA-256"
    } else if word!(text, b"hmac-sha384") {
        "HMAC-SHA-384"
    } else if word!(text, b"hmac-sha512") {
        "HMAC-SHA-512"
    } else {
        return None;
    })
}

fn punctuation(text: &str) -> bool {
    matches!(text, "{" | "}" | ";")
}

fn value<'a>(lexer: &mut Lexer<'a>, line: u32) -> Result<Token<'a>, u32> {
    lexer
        .next()?
        .filter(|token| !punctuation(token.text))
        .ok_or(line)
}

fn expect(lexer: &mut Lexer<'_>, text: &str, line: u32) -> Result<(), u32> {
    lexer
        .next()?
        .filter(|token| token.text == text)
        .map(|_| ())
        .ok_or(line)
}

fn skip(lexer: &mut Lexer<'_>, line: u32) -> Result<(), u32> {
    let mut depth = 0_usize;
    while let Some(token) = lexer.next()? {
        match token.text {
            ";" if depth == 0 => return Ok(()),
            "{" => depth += 1,
            "}" if depth == 0 => return Err(token.line),
            "}" => depth -= 1,
            _ => {}
        }
    }
    Err(line)
}
