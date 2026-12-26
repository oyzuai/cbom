//! What both file systems of macOS have in common: files that are compressed, with the
//! packed bytes in an attribute or in the second fork of the file.

use super::{
    damaged,
    disk::{array, bytes, u32_at, u64_at, Disk, Part, Spread},
    lzfse, Meter, Out,
};
use std::io::{self, Read};

/// The attribute that says how a file is compressed.
pub const PACKED: &str = "com.apple.decmpfs";
/// What macOS shows of a file besides its contents.
pub const FORK: &str = "..namedfork/rsrc";
pub const UNKNOWN: &str = "is compressed in a way that is not read yet";

const BLOCK: usize = 64 << 10;
const MAX_TABLE: u64 = 16 << 20;

#[derive(Clone, Copy, PartialEq)]
enum How {
    Plain,
    Deflate,
    Lzvn,
    Lzfse,
}

/// A file, and from where to where the second fork has something of it.
pub struct Opened<'a> {
    pub content: Box<dyn Read + 'a>,
    pub used: Vec<(u64, u64)>,
}

/// The file, if this is known. `fork` is needed for all but the smallest.
pub fn open<'a>(
    about: &[u8],
    fork: Spread<'a>,
    meter: &Meter,
) -> io::Result<Result<Opened<'a>, &'static str>> {
    if !about.starts_with(b"fpmc") {
        return Err(damaged());
    }
    let (kind, size) = (u32_at(about, 4), u64_at(about, 8));
    let how = match kind {
        1 => How::Plain,
        3 | 4 => How::Deflate,
        7 | 8 => How::Lzvn,
        11 | 12 => How::Lzfse,
        _ => return Ok(Err(UNKNOWN)),
    };
    let mut blocks = Blocks {
        fork,
        meter: meter.clone(),
        how,
        places: Vec::new(),
        next: 0,
        left: size,
        block: io::Cursor::default(),
    };
    if matches!(kind, 1 | 3 | 7 | 11) {
        // All of it is here.
        let packed = about.get(16..).ok_or_else(damaged)?;
        let size = usize::try_from(size)
            .ok()
            .filter(|size| *size <= 16 * BLOCK);
        let block = unpacked(packed, size.ok_or_else(damaged)?, how, meter)?;
        blocks.block = io::Cursor::new(block);
        blocks.left = 0;
        return Ok(Ok(Opened {
            content: Box::new(blocks),
            used: Vec::new(),
        }));
    }
    let fork = &blocks.fork;
    let mut used = Vec::new();
    blocks.places = match kind {
        4 => {
            // It is a resource like others, behind a head and its own size.
            let head: [u8; 4] = array(fork, 0)?;
            let start = u64::from(u32::from_be_bytes(head)) + 4;
            let count = u64::from(u32::from_le_bytes(array(fork, start)?));
            let table = table(fork, start + 4, 8 * count, meter)?;
            used.extend([(0, 16), (start - 4, start + 4 + 8 * count)]);
            // What a list of resources takes that says that there is this one.
            let list = [4, 12].map(|at| array(fork, at).map(u32::from_be_bytes));
            if let [Ok(at), Ok(size @ ..=50)] = list {
                used.push((at.into(), u64::from(at) + u64::from(size)));
            }
            let entries = table.as_chunks::<8>().0.iter();
            let place = |entry: &[u8; 8]| (start + u64::from(u32_at(entry, 0)), u32_at(entry, 4));
            entries
                .map(place)
                .map(|(at, size)| (at, size.into()))
                .collect()
        }
        _ => {
            let first = u32::from_le_bytes(array(fork, 0)?);
            let table = table(fork, 0, first.into(), meter)?;
            used.push((0, first.into()));
            let ends: Vec<u32> = table
                .as_chunks()
                .0
                .iter()
                .map(|n| u32::from_le_bytes(*n))
                .collect();
            let mut places = Vec::new();
            for pair in ends.windows(2) {
                let size = pair[1].checked_sub(pair[0]).ok_or_else(damaged)?;
                places.push((pair[0].into(), size.into()));
            }
            places
        }
    };
    let count = size.div_ceil(BLOCK as u64);
    if count > blocks.places.len() as u64 {
        return Err(damaged());
    }
    blocks.places.truncate(count as usize);
    let places = blocks.places.iter();
    used.extend(places.map(|(at, size)| (*at, at.saturating_add(*size))));
    Ok(Ok(Opened {
        content: Box::new(blocks),
        used,
    }))
}

/// What the second fork of a compressed file has that is no part of it.
pub fn rest(
    fork: &dyn Disk,
    mut used: Vec<(u64, u64)>,
    path: &str,
    out: &mut dyn Out,
) -> io::Result<()> {
    used.sort_unstable();
    used.push((fork.size(), u64::MAX));
    let (mut at, mut count) = (0, 0);
    for (from, to) in used {
        out.pay(64)?;
        let gap = Part::new(fork, at, from.saturating_sub(at));
        if gap.size() > 0 && super::has_content(&gap, 0, &out.meter())? {
            count += 1;
            out.disk(&format!("{path}/{FORK} (unused {count})"), &gap);
        }
        at = at.max(to);
    }
    Ok(())
}

fn table(fork: &dyn Disk, at: u64, size: u64, meter: &Meter) -> io::Result<Vec<u8>> {
    if size > MAX_TABLE {
        return Err(damaged());
    }
    bytes(fork, at, size, meter)
}

struct Blocks<'a> {
    fork: Spread<'a>,
    meter: Meter,
    how: How,
    places: Vec<(u64, u64)>,
    next: usize,
    left: u64,
    block: io::Cursor<Vec<u8>>,
}

impl Read for Blocks<'_> {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        loop {
            let count = self.block.read(into)?;
            if count > 0 || into.is_empty() || self.left == 0 {
                return Ok(count);
            }
            let (at, packed) = *self.places.get(self.next).ok_or_else(damaged)?;
            self.next += 1;
            if packed > 2 * BLOCK as u64 {
                return Err(damaged());
            }
            let size = self.left.min(BLOCK as u64);
            let packed = bytes(&self.fork, at, packed, &self.meter)?;
            let block = unpacked(&packed, size as usize, self.how, &self.meter)?;
            self.left -= size;
            self.block = io::Cursor::new(block);
        }
    }
}

/// One that would have become larger is kept as it is, behind a byte that says so.
fn unpacked(packed: &[u8], size: usize, how: How, meter: &Meter) -> io::Result<Vec<u8>> {
    let is_plain = match (how, packed.first()) {
        (How::Deflate, Some(first)) => first & 15 == 15,
        (How::Lzvn, Some(first)) => *first == 6,
        (How::Lzfse, Some(first)) => *first == 0xff,
        _ => false,
    };
    meter.pay(size)?;
    let block = match how {
        How::Plain => packed.to_vec(),
        _ if is_plain => packed[1..].to_vec(),
        How::Deflate => super::zlib(packed, size as u64)?,
        How::Lzvn => lzfse::lzvn(packed, size, meter)?,
        How::Lzfse => lzfse::lzfse(packed, size, meter)?,
    };
    // Whatever else is there would be seen by nobody.
    match block.split_at_checked(size) {
        Some((block, rest)) if super::is_empty(rest) => Ok(block.to_vec()),
        _ => Err(damaged()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Budget;
    use std::rc::Rc;

    #[test]
    fn a_block_has_nothing_behind_its_end() {
        let meter = Meter::new(&Rc::new(Budget::new(1 << 20)));
        for (how, mark) in [
            (How::Plain, &b""[..]),
            (How::Deflate, b"\xff"),
            (How::Lzvn, b"\x06"),
            (How::Lzfse, b"\xff"),
        ] {
            let block = |rest: &[u8]| {
                let packed = [mark, b"hello", rest].concat();
                unpacked(&packed, 5, how, &meter)
            };
            assert_eq!(block(b"").unwrap(), b"hello");
            assert_eq!(block(b"\0\0").unwrap(), b"hello");
            assert!(block(b"key").is_err());
        }
    }
}
