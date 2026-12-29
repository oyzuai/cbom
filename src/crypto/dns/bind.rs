//! The key and view.key blocks from the BIND 9 configuration reference.

use super::{found, missed, place, zone, Cryptography, File, Lexer, Syntax, Token};
use crate::crypto::{
    algorithms::{named, Algorithm},
    material,
};

const OTHER: &str = "has other BIND statements that are not read";

pub(super) fn read(into: &mut Cryptography, file: &File, text: &str) -> Option<bool> {
    let mut lexer = Lexer::new(text, Syntax::Bind);
    let known_name = word!(file.name(), b"named.conf", b"rndc.conf", b"rndc.key");
    if !known_name && !starts_with_block(&mut lexer) {
        return None;
    }
    let work = 2 * (32 + file.path.len().min(1024));
    if file.budget.spend(2 * text.len()).is_none()
        || statements(file, work, &mut Lexer::new(text, Syntax::Bind), |_, _| {}).is_err()
    {
        return None;
    }
    // The syntax has been checked and the second pass emits the records.
    let mut whole = true;
    let result = statements(
        file,
        0,
        &mut Lexer::new(text, Syntax::Bind),
        |line, event| match event {
            Ok(Setting::Tsig(setting, secret)) => {
                let label = "BIND TSIG";
                match setting {
                    Ok(algorithm) => found(into, file, line, label, algorithm),
                    Err(reason) => missed(into, file, line, reason),
                }
                if let Some(secret) = secret {
                    if file.budget.spend(secret.text.len()).is_none() {
                        into.missed(file.path, crate::SPENT);
                    } else if !valid_secret(secret.text) {
                        missed(
                            into,
                            file,
                            secret.line,
                            "has a BIND TSIG secret that is not read",
                        );
                    } else {
                        let key =
                            setting.map_or_else(|_| "unknown".to_owned(), Algorithm::full_name);
                        material::key_at(
                            into,
                            &key,
                            "secret-key",
                            false,
                            place(file, secret.line, label),
                        );
                    }
                }
            }
            Ok(Setting::Anchor(digest, fields)) => {
                zone::trust_anchor(into, file, line, digest, fields)
            }
            Err(reason) => {
                whole &= reason != OTHER;
                missed(into, file, line, reason);
            }
        },
    );
    if result.is_err() {
        into.missed(file.path, crate::SPENT);
    }
    Some(whole)
}

fn starts_with_block(lexer: &mut Lexer<'_>) -> bool {
    let Ok(Some(start)) = lexer.next() else {
        return false;
    };
    if anchors(start.text) {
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

fn anchors(text: &str) -> bool {
    word!(text, b"trust-anchors", b"managed-keys", b"trusted-keys")
}

enum Setting<'a> {
    Tsig(Result<Algorithm, &'static str>, Option<Token<'a>>),
    Anchor(bool, [&'a str; 4]),
}

type Event<'a> = Result<Setting<'a>, &'static str>;

fn statements(
    file: &File,
    work: usize,
    lexer: &mut Lexer<'_>,
    mut emit: impl FnMut(u32, Event<'_>),
) -> Result<(), u32> {
    let mut view = None;
    while let Some(start) = lexer.next()? {
        let line = start.line;
        if work != 0 {
            file.budget.spend(work).ok_or(line)?;
        }
        if start.text == "}" && view.is_some() {
            expect(lexer, ";", line)?;
            view = None;
        } else if word!(start.text, b"key") {
            value(lexer, line)?;
            expect(lexer, "{", line)?;
            key(file, work, lexer, line, &mut emit)?;
        } else if anchors(start.text) {
            expect(lexer, "{", line)?;
            trust(file, work, lexer, start, &mut emit)?;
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
            emit(
                line,
                Err("has an included BIND configuration that is not read here"),
            );
        } else {
            if punctuation(start.text) {
                return Err(line);
            }
            skip(lexer, line)?;
            emit(line, Err(OTHER));
        }
    }
    view.map_or(Ok(()), Err)
}

fn trust(
    file: &File,
    work: usize,
    lexer: &mut Lexer<'_>,
    block: Token<'_>,
    emit: &mut impl FnMut(u32, Event<'_>),
) -> Result<(), u32> {
    let legacy = word!(block.text, b"trusted-keys");
    loop {
        let owner = lexer.next()?.ok_or(block.line)?;
        let line = owner.line;
        if work != 0 {
            file.budget.spend(work).ok_or(line)?;
        }
        if owner.text == "}" {
            return expect(lexer, ";", line);
        }
        if punctuation(owner.text) {
            return Err(line);
        }
        let mut digest = false;
        if !legacy {
            let mode = value(lexer, line)?.text;
            digest = word!(mode, b"static-ds", b"initial-ds");
            if !digest && !word!(mode, b"static-key", b"initial-key") {
                skip(lexer, line)?;
                emit(line, Err("has an unknown BIND trust anchor type"));
                continue;
            }
        }
        let mut fields = [""; 4];
        for field in &mut fields {
            *field = value(lexer, line)?.text;
        }
        expect(lexer, ";", line)?;
        emit(line, Ok(Setting::Anchor(digest, fields)));
    }
}

fn key(
    file: &File,
    work: usize,
    lexer: &mut Lexer<'_>,
    line: u32,
    emit: &mut impl FnMut(u32, Event<'_>),
) -> Result<(), u32> {
    let mut algorithm = None;
    let mut secret = None;
    loop {
        let clause = lexer.next()?.ok_or(line)?;
        if work != 0 {
            file.budget.spend(work).ok_or(clause.line)?;
        }
        if clause.text == "}" {
            break;
        }
        let value = value(lexer, clause.line)?;
        expect(lexer, ";", clause.line)?;
        if word!(clause.text, b"algorithm") && algorithm.is_none() {
            algorithm = Some(value);
        } else if word!(clause.text, b"secret") && secret.is_none() {
            secret = Some(value);
        } else {
            emit(
                clause.line,
                Err("has an unrecognized or repeated BIND key clause"),
            );
        }
    }
    expect(lexer, ";", line)?;
    if secret.is_none() {
        emit(line, Err("has a BIND key without a secret clause"));
    }
    let setting = match algorithm {
        Some(token) => hmac(token.text),
        None => Err("has a BIND key without an algorithm"),
    };
    emit(
        algorithm.map_or(line, |token| token.line),
        Ok(Setting::Tsig(setting, secret)),
    );
    Ok(())
}

fn valid_secret(text: &str) -> bool {
    let text = text
        .strip_prefix('"')
        .and_then(|text| text.strip_suffix('"'))
        .unwrap_or(text);
    base64_len(text.as_bytes()).is_some()
}

pub(super) fn base64_len(value: &[u8]) -> Option<usize> {
    let (mut count, mut padding, mut last) = (0usize, 0usize, 0);
    let digits = value
        .iter()
        .copied()
        .filter(|&byte| !matches!(byte, b' ' | b'\t' | b'\r' | b'\n'));
    let length = zone::base64_len(digits.inspect(|&byte| {
        count += 1;
        if byte == b'=' {
            padding += 1;
        } else {
            last = byte;
        }
    }))?;
    (count.is_multiple_of(4)
        && match padding {
            0 => true,
            1 => b"AEIMQUYcgkosw048".contains(&last),
            2 => b"AQgw".contains(&last),
            _ => false,
        })
    .then_some(length)
}

fn hmac(text: &str) -> Result<Algorithm, &'static str> {
    const UNKNOWN: &str = "has an unknown BIND TSIG algorithm";
    let text = text
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(text);
    let (text, suffix) = text
        .rsplit_once('-')
        .filter(|(base, _)| base.contains('-'))
        .map_or((text, None), |(base, bits)| (base, Some(bits)));
    let (name, width) = if word!(text, b"hmac-md5") {
        ("HMAC-MD5", 128)
    } else if word!(text, b"hmac-sha1") {
        ("HMAC-SHA-1", 160)
    } else if word!(text, b"hmac-sha224") {
        ("HMAC-SHA-224", 224)
    } else if word!(text, b"hmac-sha256") {
        ("HMAC-SHA-256", 256)
    } else if word!(text, b"hmac-sha384") {
        ("HMAC-SHA-384", 384)
    } else if word!(text, b"hmac-sha512") {
        ("HMAC-SHA-512", 512)
    } else {
        return Err(UNKNOWN);
    };
    if suffix.is_some_and(|bits| {
        zone::number::<u16>(bits).is_none_or(|bits| bits > width || !bits.is_multiple_of(8))
    }) {
        return Err("has an invalid BIND TSIG digest length");
    }
    named(name).ok_or(UNKNOWN)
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
