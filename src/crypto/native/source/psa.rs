//! One explicit PSA key derivation choice, with its library and local operation.
use super::{Kind::*, Reader, Token, MAX_HEAD, MAX_TOKENS};

pub(super) const SETUP: &str = "psa_key_derivation_setup";
pub(super) const UNREAD: &str = "uses a PSA key derivation algorithm that could not be read";
const OPERATION: &str = "psa_key_derivation_operation_t";
const INIT: &str = "PSA_KEY_DERIVATION_OPERATION_INIT";
const HKDF: &str = "PSA_ALG_HKDF";
const SHA256: &str = "PSA_ALG_SHA_256";

pub(super) fn selection(
    reader: &Reader<'_, '_>,
    head: usize,
    at: usize,
    caller: &str,
) -> Option<Option<(usize, bool)>> {
    let all = reader.all;
    let Some(operation) = setup_operation(all, at) else {
        return Some(None);
    };
    if all.len() >= MAX_TOKENS {
        return Some(None);
    }
    let bounded = &all[..all.len().min(at + MAX_HEAD)];
    let algorithm = reader.written_in(bounded, at + 1, 1)?;
    let end = at + 5 + algorithm.len();
    if algorithm.is_empty()
        || bounded.get(end).is_none_or(|t| t.kind != Sign(b')'))
        || !call_statement(&all[head..at], &all[end + 1..])
    {
        return Some(None);
    }
    reader.file.budget.spend(MAX_HEAD * 4)?;
    Some(
        local_operation(all, head, at, caller, operation).map(|declaration| {
            let hkdf = algorithm.iter().map(|t| &t.kind).eq([
                &Word(HKDF),
                &Sign(b'('),
                &Word(SHA256),
                &Sign(b')'),
            ]);
            (declaration, hkdf)
        }),
    )
}

pub(super) fn header(reader: &Reader<'_, '_>) -> Option<Option<usize>> {
    let all = reader.all;
    let source = reader.source.as_bytes();
    reader.file.budget.spend(all.len() + source.len())?;
    // The lexer cannot determine whether the compiler enables trigraphs.
    if source.windows(3).any(|bytes| {
        matches!(
            bytes,
            [
                b'?',
                b'?',
                b'=' | b'/' | b'\'' | b'(' | b')' | b'!' | b'<' | b'>' | b'-'
            ]
        )
    }) {
        return Some(None);
    }
    let kind = |at: usize| all.get(at).map(|t| &t.kind);
    let mut header = None;
    let mut in_include = false;
    let mut braces = 0_usize;
    let mut aggregate = false;
    for (i, token) in all.iter().enumerate() {
        let before = |n| i.checked_sub(n).and_then(kind);
        match token.kind {
            Directive("include") => {
                in_include = true;
                if header.is_none() && psa_header(source, &all[i + 1..]) {
                    header = Some(i);
                }
            }
            Directive(_) => return Some(None),
            End => in_include = false,
            _ if in_include => {}
            Sign(b'#') => return Some(None),
            Sign(b'{') => {
                if braces == 0 {
                    aggregate = matches!(before(1), Some(Word("struct" | "union")))
                        || matches!(before(1), Some(Word(_)))
                            && matches!(before(2), Some(Word("struct" | "union")));
                }
                braces += 1;
            }
            Sign(b'}') if braces == 0 => return Some(None),
            Sign(b'}') => braces -= 1,
            // Fields have their own namespace. A nested enum may still bind
            // an ordinary identifier, so only exempt the immediate body.
            Word(SETUP) if aggregate && braces == 1 => {}
            Word(SETUP) => {
                // These uses cannot declare the unqualified function name.
                let member = before(1) == Some(&Sign(b'.'))
                    || before(1) == Some(&Sign(b'>')) && before(2) == Some(&Sign(b'-'));
                let compared = (before(1) == Some(&Sign(b'='))
                    && matches!(before(2), Some(Sign(b'=' | b'!'))))
                    || (matches!(kind(i + 1), Some(Sign(b'=' | b'!')))
                        && kind(i + 2) == Some(&Sign(b'=')));
                let forwarded = braces > 0
                    && matches!(before(1), Some(Word("return") | Sign(b'{' | b';')))
                    && kind(i + 1) == Some(&Sign(b'('))
                    && matches!(kind(i + 2), Some(Word(_)))
                    && kind(i + 3) == Some(&Sign(b','))
                    && matches!(kind(i + 4), Some(Word(_)))
                    && kind(i + 5) == Some(&Sign(b')'))
                    && kind(i + 6) == Some(&Sign(b';'));
                if !member && !compared && !forwarded && setup_operation(all, i).is_none() {
                    return Some(None);
                }
            }
            Word(OPERATION) => {
                let parameter = matches!(before(1), Some(Sign(b'(' | b',')))
                    && kind(i + 1) == Some(&Sign(b'*'))
                    && matches!(kind(i + 2), Some(Word(_)))
                    && matches!(kind(i + 3), Some(Sign(b')' | b',')));
                if !parameter && operation_declaration(all, i).is_none() {
                    return Some(None);
                }
            }
            _ => {}
        }
    }
    Some(header.filter(|_| braces == 0))
}

fn setup_operation<'a>(all: &[Token<'a>], at: usize) -> Option<&'a str> {
    let [setup, open, address, operation, comma] = all.get(at..at + 5)? else {
        return None;
    };
    let Word(name) = operation.kind else {
        return None;
    };
    (setup.kind == Word(SETUP)
        && open.kind == Sign(b'(')
        && address.kind == Sign(b'&')
        && comma.kind == Sign(b','))
    .then_some(name)
}

fn call_statement(before: &[Token], after: &[Token]) -> bool {
    let mut after = after.iter().map(|t| &t.kind);
    match before {
        []
        | [Token {
            kind: Word("return"),
            ..
        }] => after.next() == Some(&Sign(b';')),
        [Token {
            kind: Word("if"), ..
        }, Token {
            kind: Sign(b'('), ..
        }] => match after.next() {
            Some(Sign(b')')) => true,
            Some(Sign(b'!' | b'=')) => {
                after.next() == Some(&Sign(b'='))
                    && matches!(after.next(), Some(Word("PSA_SUCCESS") | Number(0)))
                    && after.next() == Some(&Sign(b')'))
            }
            _ => false,
        },
        _ => false,
    }
}

fn local_operation(
    all: &[Token],
    head: usize,
    at: usize,
    caller: &str,
    operation: &str,
) -> Option<usize> {
    let start = at.saturating_sub(MAX_HEAD);
    let prefix = all.get(start..head)?;
    let mut closed = 0;
    let body = prefix.iter().rposition(|token| match token.kind {
        Sign(b'}') => {
            closed += 1;
            false
        }
        Sign(b'{') if closed > 0 => {
            closed -= 1;
            false
        }
        Sign(b'{') => true,
        _ => false,
    })?;
    let head_tokens = prefix[..body]
        .rsplit(|t| matches!(t.kind, Sign(b';' | b'}') | End))
        .next()?;
    let (close, signature) = head_tokens.split_last()?;
    let open = signature.iter().position(|t| t.kind == Sign(b'('))?;
    if (start != 0 && head_tokens.len() == body)
        || open < 2
        || close.kind != Sign(b')')
        || signature[open - 1].kind != Word(caller)
        || !signature[..open - 1]
            .iter()
            .all(|t| matches!(t.kind, Word(_) | Sign(b'*')))
        || !signature[open + 1..]
            .iter()
            .all(|t| matches!(t.kind, Word(_) | Sign(b'*' | b',')))
    {
        return None;
    }
    let locals = &prefix[body + 1..];
    if locals.iter().filter(|t| t.kind == Word(operation)).count() != 1 {
        return None;
    }
    let mut ends = Vec::new();
    let mut declaration = None;
    for (offset, token) in locals.iter().enumerate() {
        match token.kind {
            Sign(b'(') => ends.push(b')'),
            Sign(b'[') => ends.push(b']'),
            Sign(b'{') => ends.push(b'}'),
            Sign(end @ (b')' | b']' | b'}')) if ends.pop() != Some(end) => return None,
            Directive(_) => return None,
            Word(OPERATION) if ends.is_empty() => {
                let i = start + body + 1 + offset;
                if operation_declaration(&all[..head], i) == Some(operation) {
                    declaration = Some(i);
                }
            }
            _ => {}
        }
    }
    declaration.filter(|_| ends.is_empty())
}

fn operation_declaration<'a>(all: &[Token<'a>], at: usize) -> Option<&'a str> {
    let [before, ty, name, equals, init, semicolon] = all.get(at.checked_sub(1)?..at + 5)? else {
        return None;
    };
    let Word(name) = name.kind else {
        return None;
    };
    (matches!(before.kind, Sign(b'{' | b'}' | b';'))
        && ty.kind == Word(OPERATION)
        && equals.kind == Sign(b'=')
        && init.kind == Word(INIT)
        && semicolon.kind == Sign(b';'))
    .then_some(name)
}

fn psa_header(source: &[u8], tokens: &[Token]) -> bool {
    let [Token {
        kind: Sign(b'<'), ..
    }, Token {
        kind: Word(name @ ("psa" | "mbedtls")),
        ..
    }, ..] = tokens
    else {
        return false;
    };
    let start = name.as_ptr().addr() - source.as_ptr().addr();
    let text = &source[start.saturating_sub(1)..];
    tokens.get(7).is_some_and(|t| t.kind == End)
        && (text.starts_with(b"<psa/crypto.h>") || text.starts_with(b"<mbedtls/psa_util.h>"))
}
