//! Bounded tokens for JVM scripts. Reject ambiguous slash syntax.
use super::File;
use crate::SPENT;
#[derive(Clone, Copy)]
pub(super) struct Token<'a> {
    pub text: &'a str,
    pub line: u32,
}

pub(super) fn tokens<'a>(
    source: &'a str,
    file: &File,
    open: &'static str,
    limit: &'static str,
    scala: bool,
) -> Result<Vec<Token<'a>>, &'static str> {
    if source.len() > 4 << 20 {
        return Err(limit);
    }
    file.budget.spend(source.len()).ok_or(SPENT)?;
    let mut rest = source;
    let mut line = 1;
    let mut out = Vec::new();
    let mut stack = Vec::new();
    while !rest.is_empty() {
        let start = rest;
        let first = rest.as_bytes()[0];
        let mut keep = true;
        let len = match first {
            b if b.is_ascii_whitespace() => {
                keep = false;
                1
            }
            b'/' if rest.starts_with("//") => {
                keep = false;
                rest.find('\n').unwrap_or(rest.len())
            }
            b'#' if rest.starts_with("#!") => {
                keep = false;
                rest.find('\n').unwrap_or(rest.len())
            }
            b'/' if rest.starts_with("/*") => {
                keep = false;
                let end = rest[2..].find("*/").ok_or(open)? + 4;
                if rest[2..end].contains("/*") {
                    return Err(open);
                }
                end
            }
            // Slashy strings can contain whole programs. Do not scan their contents as code.
            b'/' if !scala => return Err(open),
            b'\'' | b'"' => {
                let width = if rest.as_bytes().starts_with(&[first; 3]) {
                    3
                } else {
                    1
                };
                let mut i = width;
                loop {
                    let next = *rest.as_bytes().get(i).ok_or(open)?;
                    if rest.as_bytes()[i..].starts_with(&rest.as_bytes()[..width]) {
                        break i + width;
                    }
                    if width == 1 && next == b'\n' {
                        return Err(open);
                    }
                    i += if next == b'\\' { 2 } else { 1 };
                }
            }
            b'(' | b'[' | b'{' => {
                if stack.len() >= 96 {
                    return Err(limit);
                }
                stack.push(first);
                1
            }
            b')' | b']' | b'}' => {
                if !matches!(
                    (stack.pop(), first),
                    (Some(b'('), b')') | (Some(b'['), b']') | (Some(b'{'), b'}')
                ) {
                    return Err(open);
                }
                1
            }
            b if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$') => rest
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$'))
                .count(),
            _ => rest.chars().next().unwrap().len_utf8(),
        };
        let text = &start[..len];
        rest = &rest[len..];
        if keep {
            if out.len() >= 131072 {
                return Err(limit);
            }
            file.budget.spend(96).ok_or(SPENT)?;
            out.push(Token { text, line });
        }
        line += text.bytes().filter(|b| *b == b'\n').count() as u32;
    }
    if !stack.is_empty() {
        return Err(open);
    }
    Ok(out)
}
