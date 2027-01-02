//! Add a call site for a literal passed through a simple EVP macro.
//! The ordinary reading of definitions and library names still runs.
use super::{openssl_header, spelled, Kind::*, Reader, SourceCall, Token, LATER};

pub(super) struct Forward<'a> {
    name: &'a str,
    selector: &'a str,
    defined: usize,
    until: usize,
}

fn selector(word: &str) -> bool {
    matches!(
        word,
        "EVP_get_digestbyname" | "EVP_get_cipherbyname" | "EVP_MD_fetch" | "EVP_CIPHER_fetch"
    )
}

// Word tokens borrow the original spelling. A raw check is necessary
// because the lexer combines adjacent strings and removes wide prefixes.
fn after<'a>(source: &'a str, word: &str) -> &'a [u8] {
    let offset = word.as_ptr().addr() - source.as_ptr().addr();
    &source.as_bytes()[offset + word.len()..]
}

fn compact(bytes: &[u8], end: u8, expected: &str) -> bool {
    let Some(stop) = bytes.iter().take(512).position(|b| *b == end) else {
        return false;
    };
    bytes[..stop]
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .eq(expected.bytes())
}

pub(super) fn forward<'a>(reader: &Reader<'a, '_>) -> Option<Forward<'a>> {
    // A truncated file cannot establish uniqueness.
    if reader.all.len() >= super::MAX_TOKENS {
        return None;
    }
    let mut header = false;
    let mut wrapper = None;

    let word = |i: usize| match reader.all.get(i)?.kind {
        Word(name) if name.len() <= 96 => Some(name),
        _ => None,
    };
    for (i, token) in reader.all.iter().enumerate() {
        if reader.names.inactive(i) {
            continue;
        }
        match token.kind {
            Directive("if")
                if matches!(reader.all.get(i + 1)?.kind, Number(0 | 1))
                    && reader.all.get(i + 2)?.kind == End => {}
            Directive("else" | "endif") => {}
            Directive("elif" | "elifdef" | "elifndef") if reader.names.inactive(i + 1) => {}
            Directive("include") => {
                if openssl_header(&reader.all[i + 1..]) {
                    if let Some(name @ "openssl") = word(i + 2) {
                        let start = name.as_ptr().addr() - reader.source.as_ptr().addr();
                        let text = &reader.source.as_bytes()[start.saturating_sub(1)..];
                        header |= text.starts_with(b"<openssl/evp.h>")
                            || text.starts_with(b"<openssl/ssl.h>");
                    }
                }
            }
            Directive("define") if header && wrapper.is_none() => {
                let name = word(i + 1)?;
                let arg = word(i + 3)?;
                let target = word(i + 5)?;
                if !selector(target) || arg == "NULL" || arg == target || name == target {
                    return None;
                }
                // Check token count too. Removing spaces alone could
                // incorrectly turn two identifiers into one argument.
                let (body, end) = if target.ends_with("_fetch") {
                    (format!("({arg}){target}(NULL,{arg},NULL)"), i + 13)
                } else {
                    (format!("({arg}){target}({arg})"), i + 9)
                };
                let text = after(reader.source, name);
                if reader.all.get(end)?.kind != End
                    || !text.starts_with(b"(")
                    || !compact(text, b'\n', &body)
                {
                    return None;
                }
                wrapper = Some(Forward {
                    name,
                    selector: target,
                    defined: i,
                    until: reader.all.len(),
                });
            }
            // A replacement or an unsupported directive ends the
            // forward here. It cannot undo an earlier use.
            Directive(_) => {
                wrapper.as_mut()?.until = i;
                break;
            }
            _ => {}
        }
    }
    wrapper
}

// A semicolon inside a for clause cannot begin a statement. Jump over
// whole expressions and completed blocks, never into their interiors.
fn statement_level(reader: &Reader, mut pos: usize, at: usize) -> bool {
    let mut boundary = true;
    let mut returned = false;
    while pos < at {
        match reader.all[pos].kind {
            Directive(_) => {
                while pos < at && reader.all[pos].kind != End {
                    pos += 1;
                }
            }
            _ if reader.names.inactive(pos) => {}
            Sign(b'(' | b'[' | b'{') => {
                let Some(close) = reader.names.pair(pos).filter(|end| *end < at) else {
                    return false;
                };
                pos = close;
                boundary = reader.all[pos].kind == Sign(b'}');
                returned = false;
            }
            Sign(b')' | b']' | b'}') => return false,
            ref kind => {
                returned = boundary && *kind == Word("return");
                boundary = *kind == Sign(b';');
            }
        }
        pos += 1;
    }
    boundary || returned
}

impl Forward<'_> {
    pub(super) fn record(&self, reader: &mut Reader, at: usize, caller: &str) -> Option<()> {
        let Word(name) = reader.all[at].kind else {
            return Some(());
        };
        if name != self.name
            || at <= self.defined
            || at >= self.until
            || reader.names.inactive(at)
            || reader.cpp_depth != 1
        {
            return Some(());
        }
        reader.file.budget.spend(1024)?;
        if reader.names.hidden(self.selector) || reader.names.uncertain(at) {
            let decision = if reader.names.uncertain(at) {
                SourceCall::Unresolved(LATER)
            } else {
                SourceCall::Unrelated
            };
            reader.record_call(decision, at, self.selector, Some(caller));
            return Some(());
        }
        let kind = |offset| reader.all.get(at + offset).map(|t: &Token| &t.kind);
        let (Some(Sign(b'(')), Some(Text(text)), Some(Sign(b')')), Some(Sign(b';'))) =
            (kind(1), kind(2), kind(3), kind(4))
        else {
            return Some(());
        };
        if text.len() > 48
            || !text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            || !compact(after(reader.source, name), b';', &format!("(\"{text}\")"))
        {
            return Some(());
        }

        // Require the straightforward function name immediately before
        // its only parameter list. Do not infer a caller from a return type.
        let start = at.saturating_sub(128);
        let Some(body) = (start..at).rev().find(|i| {
            reader.all[*i].kind == Sign(b'{')
                && reader.names.pair(*i).is_some_and(|close| close > at)
        }) else {
            return Some(());
        };
        if !statement_level(reader, body + 1, at) {
            return Some(());
        }
        let signature = reader.all[start..body]
            .rsplit(|t| matches!(t.kind, Sign(b';' | b'}') | End))
            .next()
            .unwrap_or_default();
        let Some((close, signature)) = signature.split_last() else {
            return Some(());
        };
        let Some(open) = signature.iter().position(|t| t.kind == Sign(b'(')) else {
            return Some(());
        };
        if open < 2
            || signature[open - 1].kind != Word(caller)
            || close.kind != Sign(b')')
            || signature[open + 1..]
                .iter()
                .any(|t| matches!(t.kind, Sign(b'(' | b')')))
        {
            return Some(());
        }
        for (algorithm, action) in spelled(text) {
            let compatible = match self.selector {
                "EVP_get_digestbyname" | "EVP_MD_fetch" => {
                    matches!(algorithm.primitive, Some("hash" | "xof"))
                }
                _ => matches!(
                    algorithm.primitive,
                    Some("block-cipher" | "stream-cipher" | "ae")
                ),
            };
            if compatible {
                reader.record_call(
                    SourceCall::Resolved((algorithm, action)),
                    at,
                    self.selector,
                    Some(caller),
                );
            }
        }
        Some(())
    }
}
