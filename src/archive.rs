//! The archive formats that are read as they come: tar, in all the forms that
//! image layers and packages use, and ar, which Debian packages are. Reading
//! them here keeps every length that a file claims under our own limits.

use std::io::{self, Read};

pub const BLOCK: usize = 512;
pub const AR: &[u8] = b"!<arch>\n";
/// Names and attributes are kept in memory. Real ones are far smaller.
const MAX_ATTRIBUTES: u64 = 1 << 20;

fn damaged() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "damaged archive")
}

/// Every header has a sum of its own bytes, also in tars from before there was
/// a mark to know them by.
pub fn is_tar(head: &[u8]) -> bool {
    let Some(block) = head.first_chunk::<BLOCK>() else {
        return false;
    };
    let sum = |signed: bool| -> i64 {
        let value = |byte: u8| {
            if signed {
                i64::from(byte as i8)
            } else {
                i64::from(byte)
            }
        };
        let all: i64 = block.iter().map(|byte| value(*byte)).sum();
        let field: i64 = block[148..156].iter().map(|byte| value(*byte)).sum();
        all - field + 8 * i64::from(b' ')
    };
    let claimed = number(&block[148..156]).and_then(|sum| i64::try_from(sum).ok());
    block[0] != 0
        && block[148..156].iter().any(u8::is_ascii_digit)
        && claimed.is_some_and(|claimed| claimed == sum(false) || claimed == sum(true))
}

/// Digits of base eight, or the number itself behind a set first bit.
fn number(field: &[u8]) -> Option<u64> {
    if field[0] & 0x80 != 0 {
        if field[0] & 0x7f != 0 {
            return None;
        }
        return field[1..].iter().try_fold(0_u64, |sum, byte| {
            sum.checked_mul(256)?.checked_add(u64::from(*byte))
        });
    }
    let text = std::str::from_utf8(field).ok()?;
    let text = text.trim_matches([' ', '\0']);
    let text = text.split('\0').next()?.trim_end();
    if text.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(text, 8).ok()
}

/// Name, why it can't be read, and the contents.
type TarEntry<'a> = dyn FnMut(&str, Option<&'static str>, &mut dyn Read) + 'a;

pub fn tar(input: &mut dyn Read, each: &mut TarEntry) -> io::Result<()> {
    let (mut long_name, mut long_size) = (None, None);
    loop {
        let mut block = Vec::with_capacity(BLOCK);
        (&mut *input).take(BLOCK as u64).read_to_end(&mut block)?;
        // Some writers leave out the empty blocks at the end.
        if block.is_empty() || block.iter().all(|byte| *byte == 0) {
            return Ok(());
        }
        if !is_tar(&block) {
            return Err(damaged());
        }
        let stated = number(&block[124..136]).ok_or_else(damaged)?;
        let kind = block[156];
        // These describe the entry after them.
        if matches!(kind, b'x' | b'L') {
            if stated > MAX_ATTRIBUTES {
                return Err(damaged());
            }
            let mut text = vec![0; stated as usize];
            input.read_exact(&mut text)?;
            skip(input, padding(stated))?;
            if kind == b'L' {
                let end = text.iter().position(|byte| *byte == 0);
                text.truncate(end.unwrap_or(text.len()));
                long_name = Some(String::from_utf8_lossy(&text).into_owned());
            } else {
                attributes(&text, &mut long_name, &mut long_size)?;
            }
            continue;
        }
        let size = long_size.take().unwrap_or(stated);
        let name = long_name.take().unwrap_or_else(|| short_name(&block));
        let mut content = (&mut *input).take(size);
        match kind {
            b'0' | 0 | b'7' if !name.ends_with('/') => each(&name, None, &mut content),
            b'S' => each(
                &name,
                Some("is stored with holes, which is not read yet"),
                &mut content,
            ),
            // Folders, links and devices hold nothing.
            _ => {}
        }
        let rest = content.limit();
        skip(input, rest)?;
        skip(input, padding(size))?;
    }
}

fn padding(size: u64) -> u64 {
    (BLOCK as u64 - size % BLOCK as u64) % BLOCK as u64
}

fn skip(input: &mut dyn Read, count: u64) -> io::Result<()> {
    let skipped = io::copy(&mut (&mut *input).take(count), &mut io::sink())?;
    if skipped == count {
        Ok(())
    } else {
        Err(damaged())
    }
}

fn text(field: &[u8]) -> String {
    let end = field.iter().position(|byte| *byte == 0);
    String::from_utf8_lossy(&field[..end.unwrap_or(field.len())]).into_owned()
}

fn short_name(block: &[u8]) -> String {
    let name = text(&block[..100]);
    let prefix = text(&block[345..500]);
    // GNU's own form keeps times where the prefix would be.
    if &block[257..263] == b"ustar\0" && !prefix.is_empty() {
        format!("{prefix}/{name}")
    } else {
        name
    }
}

/// Lines of `<length> <key>=<value>`, where the length counts the whole line.
fn attributes(
    mut text: &[u8],
    name: &mut Option<String>,
    size: &mut Option<u64>,
) -> io::Result<()> {
    while !text.is_empty() {
        let space = text.iter().position(|byte| *byte == b' ');
        let length = space
            .and_then(|space| std::str::from_utf8(&text[..space]).ok()?.parse().ok())
            .filter(|length| {
                space.is_some_and(|space| *length > space + 1) && *length <= text.len()
            })
            .ok_or_else(damaged)?;
        let line = &text[space.unwrap_or(0) + 1..length];
        let line = line.strip_suffix(b"\n").unwrap_or(line);
        if let Some(path) = line.strip_prefix(b"path=") {
            *name = Some(String::from_utf8_lossy(path).into_owned());
        } else if let Some(stated) = line.strip_prefix(b"size=") {
            let stated = std::str::from_utf8(stated).ok();
            *size = Some(stated.and_then(|s| s.parse().ok()).ok_or_else(damaged)?);
        }
        text = &text[length..];
    }
    Ok(())
}

pub fn ar(input: &mut dyn Read, each: &mut dyn FnMut(&str, &mut dyn Read)) -> io::Result<()> {
    skip(input, AR.len() as u64)?;
    loop {
        let mut header = Vec::with_capacity(60);
        (&mut *input).take(60).read_to_end(&mut header)?;
        if header.is_empty() {
            return Ok(());
        }
        if header.len() < 60 || &header[58..] != b"`\n" {
            return Err(damaged());
        }
        let size = std::str::from_utf8(&header[48..58]).ok();
        let size: u64 = size
            .and_then(|size| size.trim().parse().ok())
            .ok_or_else(damaged)?;
        let name = String::from_utf8_lossy(&header[..16]);
        let name = name.trim_end();
        let mut content = (&mut *input).take(size);
        // The list of symbols and the table of long names.
        if !matches!(name, "/" | "//" | "/SYM64/" | "__.SYMDEF") {
            each(name.trim_end_matches('/'), &mut content);
        }
        let rest = content.limit();
        skip(input, rest)?;
        // The last one may go without its padding.
        if size % 2 == 1 {
            io::copy(&mut (&mut *input).take(1), &mut io::sink())?;
        }
    }
}

/// A zip begins with its first file, or with a script or program that opens
/// it, and then only its end tells.
pub fn is_zip(bytes: &[u8]) -> bool {
    if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") {
        return true;
    }
    let tail = &bytes[bytes.len().saturating_sub(65_557)..];
    bytes.starts_with(b"#!") && tail.windows(4).any(|window| window == b"PK\x05\x06")
}
