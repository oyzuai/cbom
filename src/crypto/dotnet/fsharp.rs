//! Direct F# calls, checked against the shared .NET type and member catalog.
use super::{algorithm, api::API, Cryptography, Evidence, File, Occurrence};

const LIMIT: &str = "has more F# source than can be followed";
const OPEN: &str = "only direct F# calls to known .NET cryptography types are read";
const NS: &str = "System.Security.Cryptography";

pub(in crate::crypto) fn read(into: &mut Cryptography, file: &File) -> Result<(), &'static str> {
    file.budget.spend(file.bytes.len()).ok_or(LIMIT)?;
    let source = std::str::from_utf8(file.bytes).map_err(|_| "has unreadable F# source")?;
    let (mut comments, mut triple, mut imported, mut found) = (0, false, false, false);
    for (row, line) in source.trim_start_matches('\u{feff}').lines().enumerate() {
        if row >= 262144 || line.len() > 65536 {
            return Err(LIMIT);
        }
        file.budget.spend(32).ok_or(LIMIT)?;
        if comments == 0 && !triple {
            if line.trim_end() == "open System.Security.Cryptography" {
                imported = true;
                continue;
            }
            if ["module ", "namespace ", "type ", "open "]
                .iter()
                .any(|prefix| line.trim_start().starts_with(prefix))
            {
                imported = false;
            }
        }
        let mut s = line.as_bytes();
        while !s.is_empty() {
            if triple {
                if s.starts_with(b"\"\"\"") {
                    triple = false;
                    s = &s[3..];
                } else {
                    s = &s[1..];
                }
            } else if s.starts_with(b"(*") {
                comments += 1;
                if comments > 64 {
                    return Err(LIMIT);
                }
                s = &s[2..];
            } else if comments > 0 {
                if s[0] == b'"' {
                    return Err(OPEN);
                }
                if s.starts_with(b"*)") {
                    comments -= 1;
                    s = &s[2..];
                } else {
                    s = &s[1..];
                }
            } else if s.starts_with(b"//") {
                break;
            } else if s.starts_with(b"\"\"\"") {
                triple = true;
                s = &s[3..];
            } else if s[0] == b'"' {
                s = &s[1..];
                loop {
                    match s {
                        [b'"', rest @ ..] => {
                            s = rest;
                            break;
                        }
                        [b'\\', _, rest @ ..] => s = rest,
                        [_, rest @ ..] => s = rest,
                        [] => return Err(OPEN),
                    }
                }
            } else if matches!(s[0], b'$' | b'@' | b'\x60' | b'#') {
                return Err(OPEN);
            } else if ident(s[0]) {
                let end = s.iter().position(|b| !ident(*b)).unwrap_or(s.len());
                let token = &s[..end];
                s = &s[end..];
                if end > 96 {
                    continue;
                }
                let path = std::str::from_utf8(token).map_err(|_| OPEN)?;
                // A bare type in a binding or parameter may shadow a short name.
                if imported && !path.contains('.') && path.as_bytes()[0].is_ascii_uppercase() {
                    file.budget.spend(128).ok_or(LIMIT)?;
                    if API.by_path.contains_key(format!("{NS}.{path}").as_str()) {
                        imported = false;
                    }
                }
                if s.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'(') {
                    continue;
                }
                let Some((owner, member)) = path.rsplit_once('.') else {
                    continue;
                };
                if !matches!(member, "HashData" | "Create") {
                    continue;
                }
                let ty = match owner.rsplit_once('.') {
                    Some((NS, name)) => name,
                    None if imported => owner,
                    _ => continue,
                };
                file.budget.spend(256 + file.path.len()).ok_or(LIMIT)?;
                let Some(&index) = API.by_path.get(format!("{NS}.{ty}").as_str()) else {
                    continue;
                };
                if !API.types[index].members.contains_key(member) {
                    continue;
                }
                if let Some(a) = algorithm(ty, member) {
                    into.found(
                        a,
                        None,
                        Occurrence {
                            evidence: Evidence::Source,
                            location: file.path.to_owned(),
                            line: Some(row as u32 + 1),
                            symbol: path.to_owned(),
                            caller: None,
                            source: None,
                        },
                    );
                    found = true;
                }
            } else {
                s = &s[1..];
            }
        }
    }
    if !found {
        return Err(OPEN);
    }
    into.missed(file.path, OPEN);
    Ok(())
}

fn ident(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'\'') || !b.is_ascii()
}
