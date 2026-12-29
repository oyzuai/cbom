//! Rust uses of the libc Linux socket address.

use super::{Kind::*, Source};
use crate::crypto::{linux_kernel as kernel, Cryptography, File};
use std::collections::HashMap;

pub(super) fn read(into: &mut Cryptography, file: &File, source: &Source) -> Option<()> {
    let kind = |at| source.kind(at);
    // Whether the name in each of them was read.
    let mut addresses = HashMap::new();
    let (mut uses, mut read, mut open) = (false, false, false);
    let mut import_end = 0;
    file.budget.spend(source.tokens.len())?;
    for (at, token) in source.tokens.iter().enumerate() {
        let Word(word) = token.kind else { continue };
        if at < import_end {
            continue;
        }
        if word == "use" {
            import_end = source.until(at, |kind| kind == Sign(b';'));
            continue;
        }
        if word == "salg_name" && at >= 2 && kind(at - 1) == Some(Sign(b'.')) {
            let Some(Word(address)) = kind(at - 2) else {
                continue;
            };
            if let Some(written) = addresses.get_mut(address) {
                let name = value(source, at + 1).or_else(|| copy(source, at));
                *written |= kernel::source(
                    into,
                    file,
                    name,
                    None,
                    token.line,
                    "libc::sockaddr_alg.salg_name",
                )
                .ok()?;
                read = true;
            }
            continue;
        }
        if at >= 2 && kind(at - 1) == Some(Path) && matches!(kind(at - 2), Some(Word(_))) {
            continue;
        }
        let imports = source.imports.get(word);
        file.budget.spend(4 + imports.map_or(0, Vec::len) * 64)?;
        let relevant = matches!(word, "libc" | "nix" | "rustix" | "sockaddr_alg")
            || imports.is_some_and(|imports| {
                imports.iter().any(|import| {
                    matches!(
                        import.target.split("::").next(),
                        Some("libc" | "nix" | "rustix")
                    )
                })
            });
        if !relevant {
            continue;
        }
        file.budget.spend(64)?;
        let Some(written) = source.written(at) else {
            continue;
        };
        let mut paths = source.resolve(&written.parts, at);
        if paths.is_empty() && word == "sockaddr_alg" && source.globs.contains("libc") {
            paths.push("libc::sockaddr_alg".to_owned());
        }
        for path in paths {
            file.budget.spend(path.len())?;
            if matches!(
                path.as_str(),
                "nix::sys::socket::AddressFamily::Alg" | "rustix::net::AddressFamily::ALG"
            ) {
                uses = true;
                continue;
            }
            if path == "nix::sys::socket::AlgAddr::new" && kind(written.end) == Some(Sign(b'(')) {
                uses = true;
                let first = written.end + 1;
                if let (Some(Text(kind)), Some(Sign(b',')), Some(Text(algorithm))) =
                    source.next(first)
                {
                    if let Some(class) = kernel::class(kind) {
                        kernel::source(
                            into,
                            file,
                            std::str::from_utf8(algorithm).ok(),
                            Some(class),
                            token.line,
                            "nix::AlgAddr::new",
                        )
                        .ok()?;
                        read = true;
                        continue;
                    }
                }
                open = true;
                continue;
            }
            if path == "libc::socket" && kind(written.end) == Some(Sign(b'(')) {
                let family = written.end + 1;
                let first = kind(family);
                let bindings = match first {
                    Some(Word(name)) => source.imports.get(name).map_or(0, Vec::len),
                    _ => 0,
                };
                file.budget.spend(64 + 64 * bindings)?;
                uses |= first == Some(Number(u64::from(kernel::FAMILY)))
                    || source.written(family).is_some_and(|family_written| {
                        source
                            .resolve(&family_written.parts, family)
                            .iter()
                            .any(|path| matches!(path.as_str(), "libc::AF_ALG" | "libc::PF_ALG"))
                    });
            }
            if path != "libc::sockaddr_alg" {
                continue;
            }
            uses = true;
            if kind(written.end) == Some(Sign(b'{')) {
                let end = source.close(written.end).unwrap_or(written.end + 1);
                let fields = written.end + 1..end;
                file.budget.spend(fields.len() * 8)?;
                for field in fields.filter(|at| {
                    source.next(*at).0 == Some(Word("salg_name"))
                        && kind(*at + 1) == Some(Sign(b':'))
                }) {
                    kernel::source(
                        into,
                        file,
                        value(source, field + 1),
                        None,
                        source.tokens[field].line,
                        "libc::sockaddr_alg.salg_name",
                    )
                    .ok()?;
                    read = true;
                }
            } else {
                let before = (0..at).rev().take(4).find(|at| {
                    !matches!(kind(*at), Some(Sign(b'&' | b'*') | Word("mut" | "const")))
                });
                if let Some(colon) = before.filter(|at| kind(*at) == Some(Sign(b':'))) {
                    if let Some(Word(address)) = colon.checked_sub(1).and_then(kind) {
                        file.budget.spend(32 + address.len())?;
                        // What is only borrowed to be read was made elsewhere.
                        let is_read = kind(colon + 1) == Some(Sign(b'&'))
                            && kind(colon + 2) != Some(Word("mut"));
                        open |= addresses.insert(address, is_read) == Some(false);
                    }
                }
            }
        }
    }
    if open || uses && !read || addresses.values().any(|read| !read) {
        kernel::source_code::handled(into, file.path);
        into.missed(file.path, kernel::CHOSEN);
    }
    Some(())
}

fn value<'a>(source: &Source<'a>, mut at: usize) -> Option<&'a str> {
    if source.kind(at) == Some(Sign(b'[')) {
        at = source.close(at)? + 1;
    }
    let text = match source.next(at) {
        (Some(Sign(b'=' | b':')), Some(Text(text)), _) => text,
        (Some(Sign(b'=' | b':')), Some(Sign(b'*')), Some(Text(text))) => text,
        (Some(Sign(b'.')), Some(Word("copy_from_slice")), Some(Sign(b'('))) => {
            let (Some(Text(text)), Some(Sign(b')')), _) = source.next(at + 3) else {
                return None;
            };
            text
        }
        _ => return None,
    };
    text_of(text)
}

fn text_of(text: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(text).ok()?;
    Some(text.strip_suffix("\\0").unwrap_or(text))
}

fn copy<'a>(source: &Source<'a>, field: usize) -> Option<&'a str> {
    source.budget.spend(128)?;
    let is_copy = (field.saturating_sub(30)..field)
        .rev()
        .take_while(|at| !matches!(source.kind(*at), Some(Sign(b';' | b'{'))))
        .any(|at| {
            matches!(
                source.next(at),
                (
                    Some(Word("libc")),
                    Some(Path),
                    Some(Word("strcpy" | "strncpy"))
                )
            )
        });
    if !is_copy {
        return None;
    }
    for at in field + 1..(field + 32).min(source.tokens.len()) {
        match source.next(at) {
            (Some(Sign(b',')), Some(Text(text)), _) => return text_of(text),
            (Some(Sign(b';' | b'}')), ..) => return None,
            _ => {}
        }
    }
    None
}
