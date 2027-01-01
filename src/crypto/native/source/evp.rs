//! Add a call site for a literal passed through a simple EVP macro.
//! The ordinary reading of definitions and library names still runs.
use super::{openssl_header, place, spelled, Evidence, Kind::*, Reader, Token};

pub(super) struct Forward<'a> {
    name: &'a str,
    selector: &'a str,
    defined: usize,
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
    let mut seen = false;
    let word = |i: usize| match reader.all.get(i)?.kind {
        Word(name) if name.len() <= 96 => Some(name),
        _ => None,
    };
    for (i, token) in reader.all.iter().enumerate() {
        match token.kind {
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
                });
            }
            // Includes and one forwarding definition are the entire
            // supported directive set. Reject even a possible replacement.
            Directive(_) => return None,
            Word(name) if selector(name) => {
                if seen {
                    return None;
                }
                seen = true;
            }
            _ => {}
        }
    }
    wrapper
}

// The shared statement head resets at every semicolon, including the
// ones in a for clause. Check the bounded prefix from the function brace
// so only a semicolon at statement level can precede the call.
pub(super) fn statement_level(prefix: &[Token]) -> bool {
    let mut expected = Vec::new();
    for token in prefix {
        match token.kind {
            Sign(b'(') => expected.push(b')'),
            Sign(b'[') => expected.push(b']'),
            Sign(end @ (b')' | b']')) if expected.pop() != Some(end) => return false,
            Sign(b'}') | Directive(_) => return false,
            _ => {}
        }
    }
    expected.is_empty()
}

impl Forward<'_> {
    pub(super) fn record(
        &self,
        reader: &mut Reader,
        head: usize,
        at: usize,
        caller: &str,
    ) -> Option<()> {
        let Word(name) = reader.all[at].kind else {
            return Some(());
        };
        if name != self.name
            || at <= self.defined
            || reader.cpp_depth != 1
            || !(head == at || head + 1 == at && reader.all[head].kind == Word("return"))
        {
            return Some(());
        }
        reader.file.budget.spend(1024)?;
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
        let prefix = &reader.all[at.saturating_sub(128)..at];
        let Some(body) = prefix.iter().rposition(|t| t.kind == Sign(b'{')) else {
            return Some(());
        };
        if head == 0
            || !matches!(reader.all[head - 1].kind, Sign(b'{' | b';'))
            || !statement_level(&prefix[body + 1..])
        {
            return Some(());
        }
        let signature = prefix[..body]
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
                let site = place(
                    reader.file,
                    Evidence::Source,
                    reader.all[at].line,
                    self.selector,
                    Some(caller),
                );
                reader.into.found(algorithm, action, site);
            }
        }
        Some(())
    }
}
