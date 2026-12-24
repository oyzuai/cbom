//! cpio, which is in RPM packages, in the installers of macOS and in what Linux
//! starts from. In its three forms that write numbers as text: `new`, the same with
//! a sum, and `odc`.

use super::{damaged, exactly, link, skip, Out, MAX_LINK};
use std::io::{self, Read};

const MAX_NAME: u64 = 64 << 10;
const LAST: &str = "TRAILER!!!";
/// What one entry costs, so that millions of empty ones have an end.
const ENTRY: usize = 256;

const KIND: u64 = 0o170_000;
const FOLDER: u64 = 0o040_000;
const FILE: u64 = 0o100_000;
const LINK: u64 = 0o120_000;

pub fn is_cpio(head: &[u8]) -> bool {
    [&b"070701"[..], b"070702", b"070707"]
        .iter()
        .any(|mark| head.starts_with(mark))
        // One that ends here already is still one, and a broken one.
        && head[6..].iter().take(24).all(u8::is_ascii_hexdigit)
}

struct Entry {
    mode: u64,
    size: u64,
    name: u64,
    /// What names and contents are filled up to a multiple of.
    round: u64,
    header: u64,
}

fn number(text: &[u8], base: u32) -> io::Result<u64> {
    let text = std::str::from_utf8(text).map_err(|_| damaged())?;
    u64::from_str_radix(text, base).map_err(|_| damaged())
}

fn entry(input: &mut dyn Read, mark: [u8; 6]) -> io::Result<Entry> {
    match &mark {
        b"070701" | b"070702" => {
            let mut rest = [0; 104];
            input.read_exact(&mut rest)?;
            let field = |index: usize| number(&rest[8 * index..8 * index + 8], 16);
            Ok(Entry {
                mode: field(1)?,
                size: field(6)?,
                name: field(11)?,
                round: 4,
                header: 110,
            })
        }
        b"070707" => {
            let mut rest = [0; 70];
            input.read_exact(&mut rest)?;
            Ok(Entry {
                mode: number(&rest[12..18], 8)?,
                size: number(&rest[59..70], 8)?,
                name: number(&rest[53..59], 8)?,
                round: 1,
                header: 76,
            })
        }
        _ => Err(damaged()),
    }
}

/// Everything in the input is given out: also what stands behind the end, where
/// Linux keeps its second archive, compressed, behind the first.
pub fn read(input: &mut dyn Read, out: &mut dyn Out) -> io::Result<()> {
    let mut ended = false;
    loop {
        out.pay(ENTRY)?;
        let mut mark = [0; 6];
        // Zeros fill up what is behind the end.
        let mut byte = [0];
        loop {
            if input.read(&mut byte)? == 0 {
                return match ended {
                    true => Ok(()),
                    false => Err(damaged()),
                };
            }
            if byte[0] != 0 {
                break;
            }
            out.pay(1)?;
        }
        mark[0] = byte[0];
        let mut length = 1;
        while length < 6 {
            match input.read(&mut mark[length..])? {
                0 => break,
                count => length += count,
            }
        }
        let known = matches!(&mark, b"070701" | b"070702" | b"070707");
        if ended && !known {
            let mut rest = io::Cursor::new(mark[..length].to_vec()).chain(input);
            out.file("(behind the end)", &mut rest);
            return Ok(());
        }
        let entry = entry(input, mark)?;
        ended = false;
        let padding = |size: u64| (entry.round - size % entry.round) % entry.round;
        if entry.name == 0 || entry.name > MAX_NAME {
            return Err(damaged());
        }
        let name = exactly(input, entry.name)?;
        skip(input, padding(entry.header + entry.name), out)?;
        let name = name.strip_suffix(b"\0").unwrap_or(&name);
        let name = String::from_utf8_lossy(name);
        if name == LAST && entry.size == 0 {
            ended = true;
            continue;
        }
        let mut content = (&mut *input).take(entry.size);
        one(&name, entry.mode, entry.size, &mut content, out)?;
        let left = content.limit();
        skip(input, left, out)?;
        skip(input, padding(entry.size), out)?;
    }
}

/// Only what is known to have no contents is left out.
pub fn one(
    name: &str,
    mode: u64,
    size: u64,
    content: &mut dyn Read,
    out: &mut dyn Out,
) -> io::Result<()> {
    match mode & KIND {
        FILE => out.file(name, content),
        LINK if size < MAX_LINK => link(name, content, out)?,
        FOLDER | LINK if size == 0 => {}
        // Devices, and whatever else, are no files as long as they are empty.
        _ if size == 0 => {}
        _ => out.file(name, content),
    }
    Ok(())
}
