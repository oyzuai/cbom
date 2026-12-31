//! One-shot SHA calls in a deliberately small subset of Julia source.
//! See docs/source.md for the pinned list of exported functions.
use super::{algorithms::named, Cryptography, Evidence, File, Occurrence};
use std::collections::BTreeSet;

const LIMIT: &str = "has more Julia source than can be followed";
const OPEN: &str = "only direct Julia SHA calls with known imports are read";

fn digest(name: &str) -> Option<&'static str> {
    Some(match name {
        "sha1" => "SHA-1",
        "sha224" | "sha2_224" => "SHA-224",
        "sha256" | "sha2_256" => "SHA-256",
        "sha384" | "sha2_384" => "SHA-384",
        "sha512" | "sha2_512" => "SHA-512",
        "sha3_224" => "SHA3-224",
        "sha3_256" => "SHA3-256",
        "sha3_384" => "SHA3-384",
        "sha3_512" => "SHA3-512",
        _ => return None,
    })
}

fn identifier(s: &str) -> bool {
    s.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn binding(s: &str) -> bool {
    identifier(s) && s != "SHA" && digest(s).is_none()
}

// Only accept a complete, single-line expression. Unknown syntax ends the
// prefix: a later line could belong to a string, quoted code or a new scope.
fn call(s: &str) -> Option<&str> {
    let (name, args) = s.strip_suffix(')')?.split_once('(')?;
    let arg = args.trim();
    if !identifier(arg) {
        let literal = arg.strip_prefix('"')?.strip_suffix('"')?;
        if literal.contains(['"', '\\', '$']) {
            return None;
        }
    }
    Some(name)
}

pub(super) fn read(into: &mut Cryptography, file: &File) -> Result<(), &'static str> {
    file.budget.spend(file.bytes.len()).ok_or(LIMIT)?;
    let text = std::str::from_utf8(file.bytes).map_err(|_| "has unreadable Julia source")?;
    let mut lines = text.trim_start_matches('\u{feff}').lines().enumerate();
    let mut module = false;
    let mut qualified = false;
    let mut imports = BTreeSet::new();
    let mut found = false;
    while let Some((mut row, raw)) = lines.next() {
        file.budget.spend(64).ok_or(LIMIT)?;
        if row >= 262144 || raw.len() > 65536 {
            return Err(LIMIT);
        }
        let mut line = raw.trim();
        if line.contains("#=") {
            break;
        }
        line = line.split('#').next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        if !module
            && !qualified
            && imports.is_empty()
            && line.strip_prefix("module ").is_some_and(binding)
        {
            module = true;
            continue;
        }
        if let Some(path) = line
            .strip_prefix("using ")
            .or_else(|| line.strip_prefix("import "))
        {
            if path == "SHA" {
                qualified = true;
            } else if let Some(list) = path.strip_prefix("SHA:") {
                for name in list.split(',').map(str::trim) {
                    if digest(name).is_none() {
                        return Err(OPEN);
                    }
                    imports.insert(name);
                }
            } else {
                break;
            }
            continue;
        }
        // Only a single expression followed by end. No local assignment
        // anywhere in the body can rebind the module or imported function.
        if let Some(header) = line.strip_prefix("function ") {
            let Some((name, param)) = header.strip_suffix(')').and_then(|h| h.split_once('('))
            else {
                break;
            };
            if !binding(name) || !binding(param.trim()) {
                break;
            }
            let (Some((at, body)), Some((_, end))) = (lines.next(), lines.next()) else {
                break;
            };
            if body.len() > 65536 || end.len() > 65536 {
                return Err(LIMIT);
            }
            if end.trim() != "end" {
                break;
            }
            row = at;
            line = body.trim().strip_prefix("return ").unwrap_or(body.trim());
        } else if let Some((left, right)) = line.split_once('=') {
            if !binding(left.trim()) {
                break;
            }
            line = right.trim();
        }
        let Some(symbol) = call(line) else { break };
        let name = match symbol.strip_prefix("SHA.") {
            Some(name) if qualified => name,
            None if imports.contains(symbol) => symbol,
            _ => break,
        };
        let Some(algorithm) = digest(name).and_then(named) else {
            break;
        };
        file.budget.spend(256 + file.path.len()).ok_or(LIMIT)?;
        into.found(
            algorithm,
            None,
            Occurrence {
                evidence: Evidence::Source,
                location: file.path.to_owned(),
                line: Some(row as u32 + 1),
                symbol: symbol.to_owned(),
                caller: None,
                source: None,
            },
        );
        found = true;
    }
    if !found {
        return Err(OPEN);
    }
    into.missed(file.path, OPEN);
    Ok(())
}
