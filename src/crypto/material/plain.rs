//! Structures as DER writes them: each part says how long it is, and texts are
//! in one piece. BER allows more, and signatures of Apple and many key stores
//! use it.

use super::{Der, BITS, OCTETS, SEQUENCE};
use crate::Budget;
use std::borrow::Cow;

/// A bit for the parts that hold others.
const HOLDS: u8 = 0x20;
/// Structures in structures, with those in a certificate.
const MAX_LEVELS: usize = 64;

/// A part that is not at its end yet.
struct Level {
    tag: u8,
    /// Where it begins, before and after.
    start: usize,
    out: usize,
    /// How long its tag and length are.
    head: usize,
    /// It ends here. One without a length ends before.
    end: usize,
    open: bool,
}

/// Rewrites a structure in one go. What can't be read stays as it is, so whoever
/// reads the result stops there. `None` if it asks for too much work.
pub(super) fn plain<'a>(budget: &Budget, der: &'a [u8]) -> Option<Cow<'a, [u8]>> {
    budget.spend(der.len())?;
    let mut out = Vec::with_capacity(der.len());
    let mut changed = false;
    let mut at = 0;
    let mut level = Level {
        tag: 0,
        start: 0,
        out: 0,
        head: 0,
        end: der.len(),
        open: false,
    };
    let mut around: Vec<Level> = Vec::new();
    loop {
        let rest = &der[at..level.end];
        if (level.open && rest.starts_with(&[0, 0])) || (!level.open && rest.is_empty()) {
            let Some(outer) = around.pop() else {
                break;
            };
            at += if level.open { 2 } else { 0 };
            changed |= close(budget, &mut out, &level, outer.tag)?;
            level = outer;
            continue;
        }
        let part = Der::start(rest).and_then(|(head, length)| {
            let end = length.map_or(Some(rest.len()), |length| head.checked_add(length))?;
            let holds = rest[0] & HOLDS != 0;
            let fits = end <= rest.len() && (!holds || around.len() < MAX_LEVELS);
            fits.then_some((holds, head, end, length.is_none()))
        });
        if let Some((holds, head, end, open)) = part {
            let copied = if holds { head } else { end };
            if holds {
                let inner = Level {
                    tag: rest[0],
                    start: at,
                    out: out.len(),
                    head,
                    end: at + end,
                    open,
                };
                around.push(std::mem::replace(&mut level, inner));
            }
            out.extend_from_slice(&rest[..copied]);
            at += copied;
            continue;
        }
        // Only a part that says how long it is can be stepped over.
        while level.open {
            at = level.start;
            out.truncate(level.out);
            level = around.pop()?;
        }
        out.extend_from_slice(&der[at..level.end]);
        at = level.end;
    }
    Some(if changed {
        Cow::Owned(out)
    } else {
        Cow::Borrowed(der)
    })
}

/// Ends a part whose content is written. Says if anything had to change.
fn close(budget: &Budget, out: &mut Vec<u8>, level: &Level, outer: u8) -> Option<bool> {
    let content = level.out + level.head;
    let size = out.len() - content;
    let in_pieces = [OCTETS | HOLDS, BITS | HOLDS].contains(&level.tag);
    if in_pieces {
        // Each piece can be in pieces, too.
        if outer == level.tag {
            budget.spend(size)?;
            out.drain(level.out..content);
            return Some(true);
        }
        budget.spend(size)?;
        let joined = if level.tag == BITS | HOLDS {
            joined_bits(&out[content..])
        } else {
            joined(&out[content..]).filter(|text| is_structure(text))
        };
        if let Some(text) = joined {
            out.truncate(level.out);
            out.push(level.tag & !HOLDS);
            push_length(out, text.len());
            out.extend_from_slice(&text);
            return Some(true);
        }
    }
    if !level.open && size == level.end - level.start - level.head {
        return Some(false);
    }
    budget.spend(size)?;
    // The tag can have more than one byte.
    let tag = Der::tag(&out[level.out..])?;
    let mut length = Vec::new();
    push_length(&mut length, size);
    out.splice(level.out + tag..content, length);
    Some(true)
}

pub(super) fn push_length(out: &mut Vec<u8>, length: usize) {
    if length < 0x80 {
        out.push(length as u8);
        return;
    }
    let digits = length.to_be_bytes();
    let zeros = digits.iter().take_while(|digit| **digit == 0).count();
    out.push(0x80 | (digits.len() - zeros) as u8);
    out.extend_from_slice(&digits[zeros..]);
}

fn joined(pieces: &[u8]) -> Option<Vec<u8>> {
    let mut rest = Der(pieces);
    let mut text = Vec::new();
    while !rest.0.is_empty() {
        text.extend_from_slice(rest.of(OCTETS)?);
    }
    Some(text)
}

/// Each piece says first how many bits at its end don't count. Only the last
/// can have some.
fn joined_bits(pieces: &[u8]) -> Option<Vec<u8>> {
    let mut rest = Der(pieces);
    let mut text = vec![0];
    while !rest.0.is_empty() {
        let (unused, piece) = rest.of(BITS)?.split_first()?;
        if text[0] != 0 {
            return None;
        }
        text[0] = *unused;
        text.extend_from_slice(piece);
    }
    Some(text)
}

/// If a text is made of parts to its end, or to one with an open length, and not
/// of any bytes that happen to begin like a part.
pub(super) fn is_structure(text: &[u8]) -> bool {
    if text.first() != Some(&SEQUENCE) {
        return false;
    }
    let mut rest = Der(text);
    while rest.item().is_some() {}
    rest.0.is_empty() || matches!(Der::start(rest.0), Some((_, None)))
}
