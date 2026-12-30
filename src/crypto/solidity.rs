//! Direct global digest functions from Solidity 0.8.30, units-and-global-variables.
//! No imports are fetched and no contract code is evaluated.
use super::{algorithms::named, Cryptography, Evidence, File, Occurrence};
const LIMIT: &str = "has more Solidity source than can be followed";
const BROKEN: &str = "has incomplete or unreadable Solidity source";
const OPEN: &str =
    "has Solidity imports, inheritance, assembly or possible shadowing that is not resolved";
const DIGESTS: [(&str, &str); 3] = [
    ("keccak256", "Keccak-256"),
    ("sha256", "SHA-256"),
    ("ripemd160", "RIPEMD-160"),
];

fn identifier(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$')
}

fn tokens(source: &str) -> Result<Vec<(&str, u32)>, &'static str> {
    let b = source.as_bytes();
    let (mut i, mut line) = (0, 1u32);
    let mut tokens = Vec::new();
    let mut stack = Vec::new();
    while let Some(&c) = b.get(i) {
        let start = i;
        let begin = line;
        i += 1;
        let text = match c {
            b'\n' => {
                line += 1;
                continue;
            }
            c if c.is_ascii_whitespace() => continue,
            b'/' if b.get(i) == Some(&b'/') => {
                while i < b.len() && !matches!(b[i], b'\r' | b'\n') {
                    i += 1;
                }
                continue;
            }
            b'/' if b.get(i) == Some(&b'*') => {
                i += 1;
                while !b[i..].starts_with(b"*/") {
                    line += u32::from(*b.get(i).ok_or(BROKEN)? == b'\n');
                    i += 1;
                }
                i += 2;
                continue;
            }
            b'"' | b'\'' => {
                loop {
                    let next = *b.get(i).ok_or(BROKEN)?;
                    i += 1;
                    if next == c {
                        break;
                    }
                    if matches!(next, b'\r' | b'\n') {
                        return Err(BROKEN);
                    }
                    if next == b'\\' {
                        line += u32::from(*b.get(i).ok_or(BROKEN)? == b'\n');
                        i += 1;
                    }
                }
                "(literal)"
            }
            c if identifier(c) => {
                while b.get(i).is_some_and(|c| identifier(*c)) {
                    i += 1;
                }
                &source[start..i]
            }
            c if c.is_ascii() => {
                match c {
                    b'(' | b'[' | b'{' => {
                        if stack.len() >= 256 {
                            return Err(LIMIT);
                        }
                        stack.push(if c == b'(' { b')' } else { c + 2 });
                    }
                    b')' | b']' | b'}' if stack.pop() != Some(c) => return Err(BROKEN),
                    _ => {}
                }
                &source[start..i]
            }
            _ => return Err(BROKEN),
        };
        if tokens.len() >= 500_000 {
            return Err(LIMIT);
        }
        tokens.push((text, begin));
    }
    if !stack.is_empty() {
        return Err(BROKEN);
    }
    Ok(tokens)
}

pub(super) fn read(into: &mut Cryptography, file: &File) -> Result<(), &'static str> {
    file.budget.spend(file.bytes.len()).ok_or(LIMIT)?;
    let all = tokens(std::str::from_utf8(file.bytes).map_err(|_| BROKEN)?)?;
    file.budget.spend(all.len() * 32).ok_or(LIMIT)?;
    let at = |i| all.get(i).map_or("", |&(word, _)| word);
    // A declaration can follow its uses. Withhold a conflicting name for
    // the whole file rather than guessing which scope supplied the call.
    let mut shadowed = [false; 3];
    let mut partial = false;
    let mut assembly = None;
    let mut depth = 0usize;
    let mut calls = Vec::new();
    for (i, &(word, line)) in all.iter().enumerate() {
        match word {
            "assembly" => {
                assembly = Some(depth);
                partial = true;
            }
            "{" => depth += 1,
            "}" => {
                depth -= 1;
                if assembly == Some(depth) {
                    assembly = None;
                }
            }
            "import" | "is" | "sha3" | "ecrecover" => partial = true,
            _ => {}
        }
        if assembly.is_some() {
            continue;
        }
        let Some(index) = DIGESTS.iter().position(|&(name, _)| name == word) else {
            continue;
        };
        let before = at(i.wrapping_sub(1));
        if before == "." {
            continue;
        }
        if at(i + 1) != "("
            || matches!(
                before,
                "function" | "error" | "event" | "modifier" | "struct" | "contract" | "new"
            )
        {
            shadowed[index] = true;
            partial = true;
        } else if at(i + 2) == ")" {
            partial = true;
        } else {
            calls.push((index, line));
        }
    }
    for (index, line) in calls {
        if shadowed[index] {
            continue;
        }
        file.budget.spend(file.path.len() + 64).ok_or(LIMIT)?;
        let (symbol, name) = DIGESTS[index];
        into.found(
            named(name).ok_or(BROKEN)?,
            None,
            Occurrence {
                evidence: Evidence::Source,
                location: file.path.to_owned(),
                line: Some(line),
                symbol: symbol.to_owned(),
                caller: None,
                source: None,
            },
        );
    }
    if partial {
        Err(OPEN)
    } else {
        Ok(())
    }
}
