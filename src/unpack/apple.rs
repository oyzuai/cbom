//! What both file systems of macOS have in common: files that are compressed, with the
//! packed bytes in an attribute or in the second fork of the file.

use super::{
    damaged,
    disk::{array, bytes, has, u32_at, u64_at, Disk, Part, Spread},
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

/// What ends the second fork of a file that Apple's programs pack: a list of resources,
/// of which there is one.
const LIST: [u8; 50] = *b"\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\
    \0\x1c\0\x32\0\0cmpf\0\0\0\x0a\0\x01\xff\xff\0\0\0\0\0\0\0\0";

/// A file, and from where to where the second fork has something of it.
pub struct Opened<'a, 'b> {
    pub content: Box<dyn Read + 'a>,
    pub used: Vec<(u64, u64)>,
    /// What the attribute has besides.
    pub about: &'b [u8],
}

/// The file, if this is known. `fork` is needed for all but the smallest.
pub fn open<'a, 'b>(
    about: &'b [u8],
    fork: Spread<'a>,
    meter: &Meter,
) -> io::Result<Result<Opened<'a, 'b>, &'static str>> {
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
            about: &[],
        }));
    }
    // Of the list of blocks only as many are looked at as the file has.
    let needed = size.div_ceil(BLOCK as u64);
    let fork = &blocks.fork;
    let mut used = Vec::new();
    blocks.places = match kind {
        4 => {
            // It is a resource like others, behind a head and its own size.
            let head: [u8; 4] = array(fork, 0)?;
            let start = u64::from(u32::from_be_bytes(head)) + 4;
            let count = u64::from(u32::from_le_bytes(array(fork, start)?));
            let table = table(fork, start + 4, 8 * count, meter)?;
            used.extend([(0, 16), (start - 4, start + 4 + 8 * count.min(needed))]);
            let list = u32::from_be_bytes(array(fork, 4)?).into();
            if has(fork, list, &LIST) {
                used.push((list, list + LIST.len() as u64));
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
            used.push((0, u64::from(first).min(4 * (needed + 1))));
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
    if needed > blocks.places.len() as u64 {
        return Err(damaged());
    }
    blocks.places.truncate(needed as usize);
    let places = blocks.places.iter();
    used.extend(places.map(|(at, size)| (*at, at.saturating_add(*size))));
    Ok(Ok(Opened {
        content: Box::new(blocks),
        used,
        about: about.get(16..).unwrap_or_default(),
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
    use crate::{unpack::disk::Runs, Budget};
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

    /// Lists that are longer than the file, and an attribute that is.
    #[test]
    fn a_compressed_file_has_nothing_besides() {
        let meter = Meter::new(&Rc::new(Budget::new(1 << 20)));
        let packed = b"\xffhello";
        let secret = [7; 8];
        let opened = |kind: u8, fork: Vec<u8>, more: &[u8]| {
            let about = [&b"fpmc"[..], &[kind, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0], more].concat();
            let size = fork.len() as u64;
            let bytes = &fork[..];
            let fork = Spread::new(&bytes, Runs::one(0, size), size);
            let mut opened = open(&about, fork, &meter).unwrap().unwrap();
            let mut content = Vec::new();
            opened.content.read_to_end(&mut content).unwrap();
            assert_eq!(content, b"hello");
            opened.used.sort_unstable();
            (opened.used, opened.about.to_vec())
        };
        // One block, and another one that nothing asks for.
        let fork = [&[12, 0, 0, 0, 18, 0, 0, 0, 7, 7, 7, 7][..], packed].concat();
        assert_eq!(opened(12, fork, b""), (vec![(0, 8), (12, 18)], vec![]));

        let resource = |list: &[u8]| {
            let inner = [&[2, 0, 0, 0, 20, 0, 0, 0, 6, 0, 0, 0][..], &secret, packed].concat();
            let size = inner.len() as u8;
            let head = [
                0,
                0,
                0,
                16,
                0,
                0,
                0,
                20 + size,
                0,
                0,
                0,
                4 + size,
                0,
                0,
                0,
                50,
            ];
            [&head[..], &[0, 0, 0, size], &inner, list].concat()
        };
        let (used, about) = opened(4, resource(&LIST), &secret);
        assert_eq!(used, [(0, 16), (16, 32), (40, 46), (46, 96)]);
        assert_eq!(about, secret);
        let (used, _) = opened(4, resource(&[7; 50]), b"");
        assert_eq!(used, [(0, 16), (16, 32), (40, 46)]);
    }
}
