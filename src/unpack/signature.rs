//! The signature of a program for Windows (Authenticode): PKCS #7, whose certificates
//! others read. Here it is made sure that nothing else is in it.

use super::program::is_packed;

/// What PKCS #7 calls signed data (1.2.840.113549.1.7.2), as the first thing in it.
const SIGNED: &[u8] = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02";
/// Those of real programs have some ten thousand bytes.
pub const MAX: usize = 4 << 20;
const MAX_DEPTH: usize = 64;
/// No signature that is in use is longer, nor any key that stands by itself.
const MAX_VALUE: usize = 1 << 10;

/// Each part has a kind and a size, and all that is in it or it has parts of its own.
struct Part<'a> {
    kind: u8,
    content: &'a [u8],
}

fn split(bytes: &[u8]) -> Option<(Part<'_>, &[u8])> {
    let (kind, size) = (*bytes.first()?, *bytes.get(1)?);
    let more = match size {
        0..=0x7f => 0,
        0x81..=0x84 => usize::from(size & 0xf),
        _ => return None,
    };
    let (long, rest) = bytes.get(2..)?.split_at_checked(more)?;
    let size = match more {
        0 => size.into(),
        _ => long
            .iter()
            .fold(0, |size, byte| size << 8 | usize::from(*byte)),
    };
    let (content, rest) = rest.split_at_checked(size)?;
    // Kinds with higher numbers go on in the next byte, and no signature has them.
    (kind & 0x1f != 0x1f).then_some((Part { kind, content }, rest))
}

/// The signature without what fills it up, and everything in it that can be anything.
/// `None` if it isn't one, or has something else behind its end.
pub fn read(bytes: &[u8]) -> Option<(&[u8], Vec<&[u8]>)> {
    let (whole, rest) = split(bytes)?;
    let is_filled = rest.len() < 8 && super::is_empty(rest);
    let (_, inner) = split(whole.content.strip_prefix(SIGNED).map(|_| whole.content)?)?;
    let (inner, behind) = split(inner)?;
    if whole.kind != 0x30 || inner.kind != 0xa0 || !behind.is_empty() || !is_filled {
        return None;
    }
    let mut values = Vec::new();
    is_whole(whole.content, 0, &mut values).then_some((&bytes[..bytes.len() - rest.len()], values))
}

/// Whether all of this is parts, down to the last. Adds what can hide something.
fn is_whole<'a>(mut bytes: &'a [u8], depth: usize, values: &mut Vec<&'a [u8]>) -> bool {
    if depth > MAX_DEPTH {
        return false;
    }
    while !bytes.is_empty() {
        let Some((part, rest)) = split(bytes) else {
            return false;
        };
        bytes = rest;
        if part.kind & 0x20 != 0 {
            if !is_whole(part.content, depth + 1, values) {
                return false;
            }
            continue;
        }
        // Bits start with how many of the last ones don't count.
        let content = match (part.kind, part.content) {
            (3, [_, content @ ..]) => content,
            (_, content) => content,
        };
        // Extensions of certificates have parts in what is a value from the outside.
        let known = values.len();
        if content.len() > 1 && is_whole(content, depth + 1, values) {
            continue;
        }
        values.truncate(known);
        if let Some(at) = hidden(content) {
            values.push(&content[at..]);
        }
    }
    true
}

/// Where something starts in a value that isn't just a number, a name or a sum.
fn hidden(value: &[u8]) -> Option<usize> {
    const MARKS: [&[u8]; 8] = [
        b"\x1f\x8b\x08",
        b"\xfd7zXZ\0",
        b"\x28\xb5\x2f\xfd",
        b"\x04\x22\x4d\x18",
        b"BZh",
        b"PK\x03\x04",
        b"7z\xbc\xaf\x27\x1c",
        b"MSCF\0\0\0\0",
    ];
    if is_packed(value) {
        return Some(0);
    }
    let marked = |at: &usize| MARKS.iter().any(|mark| value[*at..].starts_with(mark));
    let found = (0..value.len()).find(marked);
    found.or((value.len() > MAX_VALUE).then_some(0))
}
