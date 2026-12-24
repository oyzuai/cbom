//! Apple's lists of settings (property lists), as text and in their binary form.

use super::{settings, Cryptography, File};
use crate::SPENT;

/// Which old protocols and keys the system lets an app use, by server.
const CONNECTIONS: &str = "says how connections are secured, which is not read yet";
const KEY: &str = "NSAppTransportSecurity";

pub(super) fn is_binary(bytes: &[u8]) -> bool {
    bytes.starts_with(b"bplist0")
}

/// One that is text is read as any other text, except for this.
pub(super) fn text(into: &mut Cryptography, file: &File) {
    let is_list = file.name().ends_with(".plist") && crate::contains(file.bytes, b"<plist");
    if is_list && crate::contains(file.bytes, KEY.as_bytes()) {
        into.missed(file.path, CONNECTIONS);
    }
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
