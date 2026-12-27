//! The disk images of macOS (dmg): the parts of a disk in chunks that are compressed
//! each for itself, with a list of them behind the last one.

use super::{
    compress, damaged,
    disk::{array, bytes, has, Disk, Part},
    exactly, lzfse,
    used::outside,
    xml::{self, Xml},
    Meter, Out,
};
use crate::crypto::base64;
use std::{
    cell::RefCell,
    collections::{HashMap, VecDeque},
    io::{self, Read},
    rc::Rc,
};

const FOOT: u64 = 512;
const SECTOR: u64 = 512;
const MAX_LIST: u64 = 64 << 20;
/// Most have chunks of up to 8 MiB.
const MAX_CHUNK: u64 = 64 << 20;
/// Of unpacked chunks that are kept.
const KEPT: u64 = 64 << 20;
const MAX_KEPT: usize = 64;
const MAX_SIZE: u64 = 1 << 46;
const TAG: usize = 64;
/// For the decoder of a chunk.
const DECODER: u64 = 64 << 20;

pub fn is_dmg(disk: &dyn Disk) -> bool {
    let foot = disk.size().checked_sub(FOOT);
    foot.is_some_and(|at| has(disk, at, b"koly\0\0\0\x04"))
}

/// Its first chunk is one sector, and small enough for the next to begin here too.
/// Otherwise it looks like any other compressed file.
pub fn may_begin(head: &[u8]) -> bool {
    let marks: [(&[u8], &[u8]); 3] = [
        (b"\xfd7zXZ\0", b"\xfd7zXZ\0"),
        (b"BZh", b"BZh"),
        (b"bvx", b"bvx$"),
    ];
    marks.iter().any(|(first, next)| {
        let mut rest = head.windows(next.len()).skip(1);
        head.starts_with(first) && rest.any(|window| window == *next)
    })
}

fn big32(bytes: &[u8], at: usize) -> u32 {
    let field = bytes.get(at..at + 4).and_then(|field| field.first_chunk());
    field.map_or(0, |field| u32::from_be_bytes(*field))
}

fn big64(bytes: &[u8], at: usize) -> u64 {
    u64::from(big32(bytes, at)) << 32 | u64::from(big32(bytes, at + 4))
}

pub fn read(disk: &dyn Disk, out: &mut dyn Out) -> io::Result<()> {
    let foot: [u8; FOOT as usize] = array(disk, disk.size() - FOOT)?;
    if big32(&foot, 60) > 1 {
        out.missed("(disk)", "is partly in another file");
        return Ok(());
    }
    if !is_foot(&foot) {
        // Without its mark, or it would be an image too.
        out.file("(end)", &mut &foot[8..]);
    }
    let (start, list) = (big64(&foot, 24), (big64(&foot, 216), big64(&foot, 224)));
    if list.1 == 0 || list.1 > MAX_LIST {
        out.missed("(disk)", "is a form of disk image that is not read yet");
        return Ok(());
    }
    out.hold(2 * list.1)?;
    let mut used = vec![
        (disk.size() - FOOT, disk.size()),
        (list.0, list.0.saturating_add(list.1)),
    ];
    let list = bytes(disk, list.0, list.1, &out.meter())?;
    out.file("(list)", &mut &list[..]);
    let mut chunks = Vec::new();
    let mut settings = HashMap::new();
    resources(
        &String::from_utf8_lossy(&list),
        out,
        &mut |kind, name, data, out| match kind {
            "blkx" => {
                let (is_known, rest) = part(&data, start, &mut chunks, out)?;
                let path = format!("(resources)/blkx/{name}");
                if !is_known {
                    out.file(&path, &mut &data[..]);
                }
                if !super::is_empty(rest) {
                    out.file(&format!("{path} {}", super::BEHIND), &mut &rest[..]);
                }
                Ok(())
            }
            _ => {
                let count: &mut usize = settings.entry(kind.to_owned()).or_default();
                *count += 1;
                if is_setting(kind, &data, *count) {
                    return Ok(());
                }
                out.file(&format!("(resources)/{kind}/{name}"), &mut &data[..]);
                Ok(())
            }
        },
    )?;
    let signature = (big64(&foot, 296), big64(&foot, 304));
    if signature.1 > 0 {
        let signature = Part::new(disk, signature.0, signature.1);
        out.file("(signature)/code", &mut super::Pieces::whole(&signature));
    }
    used.push((signature.0, signature.0.saturating_add(signature.1)));
    chunks.sort_by_key(|chunk| chunk.start);
    // Of two for the same place, only one would be seen.
    let is_twice = |pair: &[Chunk]| pair[0].start + pair[0].size > pair[1].start;
    if chunks.windows(2).any(is_twice) {
        return Err(damaged());
    }
    used.extend(chunks.iter().map(|chunk| {
        let size = match chunk.how {
            How::Zeros => 0,
            How::Plain => chunk.packed.min(chunk.size),
            _ => chunk.packed,
        };
        (chunk.at, chunk.at.saturating_add(size))
    }));
    let end = chunks.iter().map(|chunk| chunk.start + chunk.size).max();
    let size = end
        .unwrap_or(0)
        .max(big64(&foot, 492).saturating_mul(SECTOR));
    if size > MAX_SIZE {
        return Err(damaged());
    }
    let largest = chunks.iter().filter(|chunk| chunk.how.is_packed());
    let largest = largest.map(|chunk| chunk.size).max().unwrap_or(0);
    out.hold(KEPT.max(largest) + DECODER)?;
    let chunks = Chunks {
        disk,
        meter: out.meter(),
        chunks,
        size,
        kept: RefCell::default(),
    };
    out.disk("", &chunks);
    outside(disk, used, "unused", out)
}

/// Whether it has nothing but what is known: places, and two sums with their sizes. The
/// number of the image is its own, and so are the sums.
fn is_foot(foot: &[u8]) -> bool {
    let is_empty = |from: usize, to: usize| super::is_empty(&foot[from..to]);
    // The list is right behind the chunks.
    let end = big64(foot, 24).checked_add(big64(foot, 32));
    (big32(foot, 4), big32(foot, 8)) == (4, 512)
        // Made in one go, and to be opened once it was downloaded.
        && big32(foot, 12) & !0b101 == 0
        && is_empty(16, 24)
        && end == Some(big64(foot, 216))
        && is_empty(40, 56)
        && matches!((big32(foot, 56), big32(foot, 60)), (0, 0) | (1, 1))
        // A whole disk, or a part of one.
        && matches!(big32(foot, 488), 1 | 2)
        && is_sum(&foot[80..216])
        && is_sum(&foot[352..488])
        && is_empty(232, 296)
        && is_empty(312, 352)
        && is_empty(500, 512)
}

/// Its kind and its size in bits, and room for the largest one. All programs of today
/// write a CRC-32, or nothing.
fn is_sum(sum: &[u8]) -> bool {
    match (big32(sum, 0), big32(sum, 4)) {
        (0, 0) => super::is_empty(sum),
        (2, 32) => super::is_empty(&sum[12..]),
        _ => false,
    }
}

/// The number that a disk image has for itself, and settings of the image, which are a few
/// numbers between many zeros. There is one of each.
fn is_setting(kind: &str, data: &[u8], count: usize) -> bool {
    let has_most = |most: usize| data.iter().filter(|byte| **byte != 0).count() <= most;
    match kind {
        "uuid" => data.len() == 16 && count == 1,
        "plst" | "size" => has_most(12) && count == 1,
        _ => false,
    }
}

/// Takes a value of the list: the key it is in, its own key, and itself.
type Each<'a> = dyn FnMut(&str, &str, Vec<u8>, &mut dyn Out) -> io::Result<()> + 'a;

/// Everything the list has under `resource-fork`: what kind it is, its number, and
/// the bytes.
fn resources(list: &str, out: &mut dyn Out, each: &mut Each) -> io::Result<()> {
    let mut others = 0;
    let mut other = |data: &[u8], out: &mut dyn Out| {
        others += 1;
        out.file(&format!("(list)/{others}"), &mut &*data);
    };
    // The key that comes before each dictionary or list that is open now.
    let mut open: Vec<String> = Vec::new();
    let (mut key, mut words) = (String::new(), String::new());
    let (mut number, mut data) = (String::new(), None);
    for part in Xml::new(list) {
        out.pay(TAG)?;
        match part {
            xml::Part::Open("dict" | "array", _) => {
                if open.len() >= 16 {
                    return Err(damaged());
                }
                open.push(std::mem::take(&mut key));
            }
            xml::Part::Open(..) => words.clear(),
            xml::Part::Text(text) => words.push_str(&text),
            xml::Part::Close("dict" | "array") => {
                let is_one = open.len() == 4 && open[1] == "resource-fork";
                match data.take() {
                    Some(data) if is_one => each(&open[2], &number, data, out)?,
                    Some(data) => other(&data, out),
                    None => {}
                }
                open.pop().ok_or_else(damaged)?;
            }
            xml::Part::Close("key") => key = std::mem::take(&mut words),
            xml::Part::Close("data") => {
                out.pay(words.len())?;
                let value = base64(words.as_bytes()).ok_or_else(damaged)?;
                // Of two, or under another key, only what is used below is no file.
                match (key == "Data").then(|| data.replace(value.clone())) {
                    Some(None) => {}
                    Some(Some(before)) => other(&before, out),
                    None => other(&value, out),
                }
            }
            xml::Part::Close("string") if key == "ID" => number = std::mem::take(&mut words),
            xml::Part::Close(_) => {}
        }
    }
    match open.is_empty() {
        true => Ok(()),
        false => Err(damaged()),
    }
}

#[derive(Clone, Copy, PartialEq)]
enum How {
    Zeros,
    Plain,
    Adc,
    Deflate,
    Bzip2,
    Lzfse,
    Xz,
    Unknown,
}

impl How {
    fn is_packed(self) -> bool {
        !matches!(self, Self::Zeros | Self::Plain)
    }
}

struct Chunk {
    start: u64,
    size: u64,
    at: u64,
    packed: u64,
    how: How,
}

/// The chunks of one part of the disk, whose bytes start from there in the file. Returns
/// whether there was nothing else in the list, and what stands behind the end of it.
fn part<'a>(
    list: &'a [u8],
    from: u64,
    all: &mut Vec<Chunk>,
    out: &mut dyn Out,
) -> io::Result<(bool, &'a [u8])> {
    if !list.starts_with(b"mish") || list.len() < 204 {
        return Err(damaged());
    }
    let (first, base) = (big64(list, 8), big64(list, 24));
    let count = big32(list, 200) as usize;
    let rows = list[204..].as_chunks::<40>().0;
    if count > rows.len() {
        return Err(damaged());
    }
    out.hold(96 * count as u64)?;
    let mut is_known =
        big32(list, 4) == 1 && super::is_empty(&list[40..64]) && is_sum(&list[64..200]);
    let (mut used, mut end) = (0, 0);
    // Where the packed bytes end that came last, which is written for what has none too.
    let mut place = all
        .last()
        .map(|chunk| chunk.at.saturating_add(chunk.packed));
    for row in &rows[..count] {
        used += 1;
        let (note, first_of, size) = (big32(row, 4), big64(row, 8), big64(row, 16));
        let (at, packed) = (big64(row, 24), big64(row, 32));
        let has_nothing = packed == 0
            && (at == 0 || base.checked_add(at).and_then(|at| at.checked_add(from)) == place);
        let how = match big32(row, 0) {
            0 | 2 => How::Zeros,
            1 => How::Plain,
            0x8000_0004 => How::Adc,
            0x8000_0005 => How::Deflate,
            0x8000_0006 => How::Bzip2,
            0x8000_0007 => How::Lzfse,
            0x8000_0008 => How::Xz,
            // Remarks, and the end.
            kind @ (0x7fff_fffe | u32::MAX) => {
                let is_note = matches!(&note.to_be_bytes(), b"\0\0\0\0" | b"+beg" | b"+end");
                is_known &= is_note && first_of == end && size == 0 && has_nothing;
                match kind {
                    u32::MAX => break,
                    _ => continue,
                }
            }
            _ => How::Unknown,
        };
        let chunk = || {
            let start = first.checked_add(first_of)?.checked_mul(SECTOR)?;
            let size = size.checked_mul(SECTOR)?;
            start.checked_add(size).filter(|end| *end <= MAX_SIZE)?;
            Some(Chunk {
                start,
                size,
                at: base.checked_add(at)?.checked_add(from)?,
                packed,
                how,
            })
        };
        let chunk = chunk().ok_or_else(damaged)?;
        is_known &= note == 0 && size > 0 && (how != How::Zeros || has_nothing);
        end = first_of + size;
        if how != How::Zeros {
            place = Some(chunk.at.saturating_add(packed));
        }
        if chunk.size > 0 {
            all.push(chunk);
        }
    }
    let rest = list.get(204 + 40 * used..).unwrap_or_default();
    Ok((is_known && end > 0 && end == big64(list, 16), rest))
}

struct Chunks<'a> {
    disk: &'a dyn Disk,
    meter: Meter,
    chunks: Vec<Chunk>,
    size: u64,
    /// Those that were unpacked last, by their number.
    kept: RefCell<VecDeque<(usize, Rc<Vec<u8>>)>>,
}

impl Chunks<'_> {
    /// The one that this is in, or how far it is to the next.
    fn find(&self, at: u64) -> Result<usize, u64> {
        let next = self.chunks.partition_point(|chunk| chunk.start <= at);
        let last = next.checked_sub(1);
        if let Some(index) = last.filter(|index| {
            let chunk = &self.chunks[*index];
            at < chunk.start + chunk.size
        }) {
            return Ok(index);
        }
        let next = self.chunks.get(next).map_or(self.size, |chunk| chunk.start);
        Err(next - at)
    }

    fn unpacked(&self, index: usize) -> io::Result<Rc<Vec<u8>>> {
        let mut kept = self.kept.borrow_mut();
        if let Some(at) = kept.iter().position(|(known, _)| *known == index) {
            let known = kept.remove(at).expect("it was found");
            kept.push_front(known.clone());
            return Ok(known.1);
        }
        let chunk = &self.chunks[index];
        if chunk.size > MAX_CHUNK || chunk.packed > 2 * MAX_CHUNK {
            return Err(damaged());
        }
        let mut held: u64 = kept.iter().map(|(_, bytes)| bytes.len() as u64).sum();
        while held + chunk.size > KEPT || kept.len() >= MAX_KEPT {
            let Some((_, bytes)) = kept.pop_back() else {
                break;
            };
            held -= bytes.len() as u64;
        }
        self.meter.pay(2 * chunk.size as usize)?;
        let packed = bytes(self.disk, chunk.at, chunk.packed, &self.meter)?;
        let bytes = self.unpack(chunk, &packed)?;
        let bytes = Rc::new(bytes);
        kept.push_front((index, bytes.clone()));
        Ok(bytes)
    }

    fn unpack(&self, chunk: &Chunk, packed: &[u8]) -> io::Result<Vec<u8>> {
        let library = |kind| -> io::Result<Vec<u8>> {
            // What it makes before it starts.
            self.meter
                .pay(compress::needs(kind, packed).min(DECODER) as usize / 16)?;
            let opened = compress::open(kind, packed, packed, DECODER, &self.meter);
            let mut opened = opened.ok_or_else(damaged)?;
            let bytes = exactly(&mut opened, chunk.size)?;
            // Nothing may be left, neither unpacked nor packed.
            match opened.read(&mut [0])? == 0 && opened.rest()?.is_none() {
                true => Ok(bytes),
                false => Err(damaged()),
            }
        };
        let bytes = match chunk.how {
            How::Deflate => super::zlib(packed, chunk.size)?,
            How::Bzip2 => library(compress::Kind::Bzip2)?,
            How::Xz => library(compress::Kind::Xz)?,
            How::Lzfse => lzfse::lzfse(packed, chunk.size as usize, &self.meter)?,
            How::Adc => adc(packed, chunk.size as usize)?,
            How::Zeros | How::Plain | How::Unknown => return Err(damaged()),
        };
        match bytes.len() as u64 == chunk.size {
            true => Ok(bytes),
            false => Err(damaged()),
        }
    }
}

impl Disk for Chunks<'_> {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_at(&self, mut at: u64, mut into: &mut [u8]) -> io::Result<()> {
        let end = at.checked_add(into.len() as u64);
        if end.is_none_or(|end| end > self.size) {
            return Err(damaged());
        }
        while !into.is_empty() {
            self.meter.pay(64)?;
            let found = self.find(at);
            let left = match found {
                Ok(index) => self.chunks[index].start + self.chunks[index].size - at,
                Err(left) => left,
            };
            let (now, rest) = into.split_at_mut(left.min(into.len() as u64) as usize);
            match found.map(|index| (index, &self.chunks[index])) {
                Ok((_, chunk)) if chunk.how == How::Plain => {
                    let from = at - chunk.start;
                    // It is stored without the zeros at its end.
                    let there = chunk.packed.saturating_sub(from).min(now.len() as u64) as usize;
                    let place = chunk.at.checked_add(from).ok_or_else(damaged)?;
                    self.disk.read_at(place, &mut now[..there])?;
                    now[there..].fill(0);
                }
                Ok((index, chunk)) if chunk.how.is_packed() => {
                    let from = (at - chunk.start) as usize;
                    now.copy_from_slice(&self.unpacked(index)?[from..from + now.len()]);
                }
                _ => now.fill(0),
            }
            at += now.len() as u64;
            into = rest;
        }
        Ok(())
    }

    fn hole(&self, at: u64) -> io::Result<u64> {
        self.meter.pay(64)?;
        Ok(match self.find(at) {
            Ok(index) => {
                let chunk = &self.chunks[index];
                match chunk.how {
                    How::Zeros => chunk.start + chunk.size - at,
                    _ => 0,
                }
            }
            Err(left) => left,
        })
    }
}

/// The compression of the first versions of macOS.
fn adc(mut packed: &[u8], size: usize) -> io::Result<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    while out.len() < size {
        let (code, rest) = packed.split_first().ok_or_else(damaged)?;
        let code = usize::from(*code);
        let byte = |at: usize| {
            rest.get(at)
                .map(|byte| usize::from(*byte))
                .ok_or_else(damaged)
        };
        let (used, distance, count) = match code {
            0x80.. => {
                let count = (code & 0x7f) + 1;
                out.extend(rest.get(..count).ok_or_else(damaged)?);
                packed = &rest[count..];
                continue;
            }
            0x40.. => (2, byte(0)? << 8 | byte(1)?, (code & 0x3f) + 4),
            _ => (1, (code & 3) << 8 | byte(0)?, (code >> 2) + 3),
        };
        let from = out.len().checked_sub(distance + 1).ok_or_else(damaged)?;
        for at in from..from + count {
            out.push(out[at]);
        }
        packed = &rest[used..];
    }
    match super::is_empty(packed) {
        true => Ok(out),
        false => Err(damaged()),
    }
}
