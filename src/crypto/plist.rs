//! Apple's lists of settings (property lists), as text and in their binary form.

use super::{settings, Cryptography, File};
use crate::SPENT;

/// Which old protocols and keys the system lets an app use, by server.
const CONNECTIONS: &str = "says how connections are secured, which is not read yet";
const KEY: &str = "NSAppTransportSecurity";
const UNCLEAR: &str = "has settings whose names are written in a way that is not read";

pub(super) fn is_binary(bytes: &[u8]) -> bool {
    bytes.starts_with(b"bplist0")
}

/// One that is text is read as any other text, except for this.
pub(super) fn text(into: &mut Cryptography, file: &File) {
    let name = file.name().as_bytes();
    let end = name.len().saturating_sub(".plist".len());
    if !name[end..].eq_ignore_ascii_case(b".plist") {
        return;
    }
    if crate::contains(file.bytes, KEY.as_bytes()) {
        into.missed(file.path, CONNECTIONS);
    } else if is_unclear(&String::from_utf8_lossy(file.bytes)) {
        into.missed(file.path, UNCLEAR);
    }
}

/// Whether the names in a text can be others than they look like.
fn is_unclear(text: &str) -> bool {
    // The older form is no XML, and `\U0053` is a letter in it. Apple tells the two
    // apart by how they start.
    let start = text.trim_start_matches('\u{feff}').trim_start();
    if !start.starts_with('<') {
        return text.contains('\\');
    }
    let head = text.split("<plist").next().unwrap_or(text);
    let encoding = head.split_once("encoding").map(|(_, name)| {
        let name = name.trim_start().trim_start_matches('=').trim_start();
        name.trim_start_matches(['"', '\''])
    });
    let is_known = encoding.is_none_or(|name| {
        ["utf-8", "us-ascii", "iso-8859-1"].iter().any(|one| {
            let start = name.get(..one.len());
            start.is_some_and(|start| start.eq_ignore_ascii_case(one))
        })
    });
    // `&#83;`, a name of the document's own, or a comment inside of the name.
    // The names that XML has itself are for signs.
    const SIGNS: &[&str] = &["amp;", "lt;", "gt;", "quot;", "apos;"];
    let is_split = |key: &str| {
        let key = key.split("</key").next().unwrap_or(key);
        let mut names = key.split('&').skip(1);
        key.contains('<') || names.any(|name| !SIGNS.iter().any(|sign| name.starts_with(sign)))
    };
    !is_known || text.split("<key").skip(1).any(is_split)
}

/// All of its texts, read as if they were lines of a text.
pub(super) fn read(into: &mut Cryptography, file: &File) -> Result<(), &'static str> {
    let Some(lines) = lines(file) else {
        return Err(if file.budget.is_spent() {
            SPENT
        } else {
            "is a list of settings that could not be read"
        });
    };
    if lines.lines().any(|line| line == KEY) {
        into.missed(file.path, CONNECTIONS);
    }
    let text = File {
        bytes: lines.as_bytes(),
        ..*file
    };
    settings::read(into, &text, &Default::default());
    Ok(())
}

fn number(bytes: &[u8], at: usize, size: usize) -> Option<usize> {
    let bytes = bytes.get(at..at.checked_add(size)?)?;
    let all = bytes.iter().try_fold(0_usize, |all, byte| {
        Some(all.checked_mul(256)? | usize::from(*byte))
    });
    all.filter(|_| (1..=8).contains(&size))
}

fn lines(file: &File) -> Option<String> {
    let bytes = file.bytes;
    // The end says where the list of all values is, and how it is written.
    let end = bytes.len().checked_sub(32)?;
    let size = usize::from(*bytes.get(end + 6)?);
    let (count, table) = (number(bytes, end + 8, 8)?, number(bytes, end + 24, 8)?);
    if table.checked_add(count.checked_mul(size)?)? != end {
        return None;
    }
    let mut out = String::new();
    for index in 0..count {
        let at = number(bytes, table + index * size, size)?;
        let head = *bytes.get(at)?;
        let (mut length, mut start) = (usize::from(head & 0xf), at + 1);
        // Longer ones have their length in a number of its own.
        if length == 0xf && head >> 4 >= 4 {
            let size = 1_usize.checked_shl(u32::from(*bytes.get(start)? & 0xf))?;
            length = number(bytes, start + 1, size)?;
            start += 1 + size;
        }
        file.budget.spend(1)?;
        match head >> 4 {
            // Nothing, yes or no, numbers and dates.
            0..=3 => {}
            // Bytes, which can be a list in themselves. What is in them is
            // looked for in the whole file.
            4 => {
                bytes.get(start..start.checked_add(length)?)?;
            }
            // Every value can be the same one, so each is paid for.
            5 => {
                file.budget.spend(length)?;
                let text = bytes.get(start..start.checked_add(length)?)?;
                out.extend(text.iter().map(|byte| char::from(*byte)));
                out.push('\n');
            }
            6 => {
                file.budget.spend(length)?;
                let text = bytes.get(start..start.checked_add(length.checked_mul(2)?)?)?;
                let units = text.as_chunks::<2>().0.iter();
                let units = units.map(|unit| u16::from_be_bytes(*unit));
                out.extend(char::decode_utf16(units).map(|c| c.unwrap_or('\u{fffd}')));
                out.push('\n');
            }
            // References between the values.
            8 | 0xa..=0xd => {}
            _ => return None,
        }
        // It is all in memory at once.
        if out.len() > bytes.len().saturating_mul(4) {
            return None;
        }
    }
    Some(out)
}
