//! Calls and addresses from the Linux socket headers.

use super::{Kind::*, Token};
use crate::crypto::{linux_kernel as kernel, Cryptography, File};
use std::collections::HashMap;

pub(super) fn read(into: &mut Cryptography, file: &File, all: &[Token]) -> Option<()> {
    let kind = |at: usize| all.get(at).map(|token| &token.kind);
    file.budget.spend(all.len())?;
    let mut has_header = false;
    let mut has_socket = false;
    for (at, token) in all.iter().enumerate() {
        let Directive("include" | "include_next" | "import") = token.kind else {
            continue;
        };
        file.budget.spend(8)?;
        let header = |folder, name| {
            matches!(
                (kind(at + 1), kind(at + 2), kind(at + 3), kind(at + 4), kind(at + 5), kind(at + 6), kind(at + 7)),
                (Some(Sign(b'<')), Some(Word(found_folder)), Some(Sign(b'/')), Some(Word(found_name)),
                    Some(Sign(b'.')), Some(Word("h")), Some(Sign(b'>')))
                    if *found_folder == folder && *found_name == name
            )
        };
        has_header |= header("linux", "if_alg")
            || matches!(kind(at + 1), Some(Text(text)) if text == "linux/if_alg.h");
        has_socket |= header("sys", "socket")
            || matches!(kind(at + 1), Some(Text(text)) if text == "sys/socket.h");
    }
    if !has_header && !has_socket {
        return Some(());
    }
    file.budget.spend(all.len())?;
    let mut addresses = HashMap::new();
    let (mut read, mut socket) = (false, false);
    for (at, token) in all.iter().enumerate() {
        match token.kind {
            Word("socket") if has_socket && kind(at + 1) == Some(&Sign(b'(')) => {
                socket |= matches!(kind(at + 2), Some(Word("AF_ALG" | "PF_ALG")))
                    || kind(at + 2) == Some(&Number(u64::from(kernel::FAMILY)));
            }
            Word("sockaddr_alg" | "sockaddr_alg_new") if has_header => {
                let tail = all[at + 1..].iter().take(5).map(|token| &token.kind);
                let mut tail =
                    tail.skip_while(|kind| matches!(kind, Sign(b'*' | b'&') | Word("const")));
                let Some(Word(address)) = tail.next() else {
                    continue;
                };
                file.budget.spend(32 + address.len())?;
                addresses.insert(*address, false);
                let Some((open, _)) = (at + 2..(at + 8).min(all.len()))
                    .map(|index| (index, &all[index].kind))
                    .take_while(|(_, kind)| !matches!(kind, Sign(b';' | b')') | End))
                    .find(|(_, kind)| **kind == Sign(b'{'))
                else {
                    continue;
                };
                let (present, name, line) = initializer(file, &all[open + 1..], token.line)?;
                if present {
                    let found =
                        kernel::source(into, file, name, None, line, "sockaddr_alg.salg_name")
                            .ok()?;
                    read = true;
                    addresses.insert(*address, found);
                }
            }
            Word("salg_name") if has_header => {
                let receiver = match (
                    at.checked_sub(2).and_then(kind),
                    at.checked_sub(1).and_then(kind),
                ) {
                    (Some(Word(address)), Some(Sign(b'.'))) => Some(*address),
                    (Some(Sign(b'-')), Some(Sign(b'>'))) => {
                        match at.checked_sub(3).and_then(kind) {
                            Some(Word(address)) => Some(*address),
                            _ => None,
                        }
                    }
                    _ => None,
                };
                let Some(written) = receiver.and_then(|address| addresses.get_mut(address)) else {
                    continue;
                };
                let next = kind(at + 1);
                let copy = next == Some(&Sign(b',')) && is_copy(file, &all[..at])?;
                if copy || next == Some(&Sign(b'=')) {
                    let name = literal(&all[at + 2..]);
                    let found = kernel::source(
                        into,
                        file,
                        name,
                        None,
                        token.line,
                        "sockaddr_alg.salg_name",
                    )
                    .ok()?;
                    read = true;
                    *written |= found;
                } else if matches!(next, Some(Sign(b',' | b'['))) && !*written {
                    into.missed(file.path, kernel::CHOSEN);
                }
            }
            _ => {}
        }
    }
    if socket && !read {
        into.missed(file.path, kernel::CHOSEN);
    }
    Some(())
}

fn initializer<'a>(
    file: &File,
    all: &'a [Token],
    line: u32,
) -> Option<(bool, Option<&'a str>, u32)> {
    let mut members = 0;
    let mut start = 0;
    let mut depth = 0_usize;
    for (at, token) in all.iter().enumerate().take(128) {
        file.budget.spend(4)?;
        match token.kind {
            Sign(b'{' | b'(' | b'[') => depth += 1,
            Sign(b'}' | b')' | b']') if depth > 0 => depth -= 1,
            Sign(b',' | b'}') if depth == 0 => {
                let member = &all[start..at];
                if let [Token {
                    kind: Sign(b'.'), ..
                }, Token {
                    kind: Word("salg_name"),
                    line,
                }, Token {
                    kind: Sign(b'='), ..
                }, rest @ ..] = member
                {
                    return Some((true, literal(rest), *line));
                }
                if members == 4
                    && !matches!(member.first().map(|token| &token.kind), Some(Sign(b'.')))
                {
                    return Some((true, literal(member), token.line));
                }
                if token.kind == Sign(b'}') {
                    return Some((false, None, line));
                }
                members += 1;
                start = at + 1;
            }
            _ => {}
        }
    }
    Some((true, None, line))
}

fn is_copy(file: &File, before: &[Token]) -> Option<bool> {
    for pair in before.windows(2).rev().take(32) {
        file.budget.spend(4)?;
        match (&pair[0].kind, &pair[1].kind) {
            (Word("strcpy" | "strncpy" | "strlcpy" | "OPENSSL_strlcpy"), Sign(b'(')) => {
                return Some(true);
            }
            (Sign(b';' | b',' | b'{'), _) => break,
            _ => {}
        }
    }
    Some(false)
}

fn literal<'a>(all: &'a [Token]) -> Option<&'a str> {
    match all {
        [Token {
            kind: Text(text), ..
        }, rest @ ..]
            if rest
                .first()
                .is_none_or(|token| matches!(token.kind, Sign(b',' | b')' | b';' | b'}'))) =>
        {
            Some(text.split('\0').next()?)
        }
        _ => None,
    }
}
