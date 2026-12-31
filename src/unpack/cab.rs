//! Cabinets, in which Windows installers have their files: each folder is one stream
//! that is compressed in blocks, with the files behind each other.

use super::{
    damaged,
    disk::{array, bytes, has, u16_at, u32_at, Disk},
    lzx::Lzx,
    used::outside,
    Meter, Out,
};
use miniz_oxide::inflate::core::{decompress, inflate_flags, DecompressorOxide};
use std::{
    collections::BTreeMap,
    io::{self, Read},
};

/// What it costs to list one file.
const LISTED: usize = 256;
/// Of a block when it is unpacked. The one that comes before is needed for it.
const BLOCK: usize = 32 << 10;
const MAX_NAME: u64 = 1 << 10;

pub fn is_cab(disk: &dyn Disk) -> bool {
    has(disk, 0, b"MSCF\0\0\0\0")
}

/// Whether this can be the header of one, for those who come upon the mark somewhere.
/// Returns its size.
pub fn size(head: &[u8]) -> Option<u64> {
    let (size, files) = (u32_at(head, 8), u32_at(head, 16));
    let is_header = head.get(24..26) == Some(&[3, 1]) && (36..size).contains(&files);
    is_header.then_some(size.into())
}

/// By what they are called in a cabinet, the names of files where they belong.
pub type Names = BTreeMap<String, String>;

struct Folder {
    start: u64,
    blocks: u16,
    how: u16,
}

struct File {
    name: String,
    folder: u16,
    at: u64,
    size: u64,
}

/// Those that have a name are taken out of the list of names.
pub fn read(disk: &dyn Disk, names: &mut Names, out: &mut dyn Out) -> io::Result<()> {
    let meter = out.meter();
    let head: [u8; 36] = array(disk, 0)?;
    let (folders, files) = (u16_at(&head, 26), u16_at(&head, 28));
    let flags = u16_at(&head, 30);
    let mut at = 36;
    let (mut used, mut lists) = (Vec::new(), 0);
    let (mut kept_folder, mut kept_block) = (0, 0);
    if flags & 4 != 0 {
        let kept: [u8; 4] = array(disk, at)?;
        // Something of whoever made it, which nobody else can read.
        used.push((0, at + 4));
        at += 4 + u64::from(u16_at(&kept, 0));
        lists = at;
        (kept_folder, kept_block) = (kept[2].into(), kept[3].into());
    }
    // The names of the cabinets before and after this one.
    for flag in [1, 1, 2, 2] {
        if flags & flag != 0 {
            at += text(disk, at, &meter)?.len() as u64 + 1;
        }
    }
    let mut all = Vec::new();
    for _ in 0..folders {
        let folder: [u8; 8] = array(disk, at)?;
        // What is kept with it is only for whoever made it, too.
        used.push((lists, at + 8));
        at += 8 + kept_folder;
        lists = at;
        meter.pay(LISTED)?;
        all.push((
            Folder {
                start: u32_at(&folder, 0).into(),
                blocks: u16_at(&folder, 4),
                how: u16_at(&folder, 6),
            },
            Vec::new(),
        ));
    }
    used.push((lists, at));
    let mut at = u64::from(u32_at(&head, 16));
    let files_from = at;
    for _ in 0..files {
        let entry: [u8; 16] = array(disk, at)?;
        let name = text(disk, at + 16, &meter)?;
        at += 17 + name.len() as u64;
        meter.pay(LISTED)?;
        out.hold((LISTED + name.len()) as u64)?;
        let name = super::text(&name);
        let file = File {
            folder: u16_at(&entry, 8),
            name: names.remove(&name).unwrap_or(name.replace('\\', "/")),
            at: u32_at(&entry, 4).into(),
            size: u32_at(&entry, 0).into(),
        };
        match all.get_mut(usize::from(file.folder)) {
            Some((_, files)) => files.push(file),
            None if file.folder >= 0xfffd => {
                out.missed(&file.name, "is partly in another cabinet");
            }
            None => return Err(damaged()),
        }
    }
    used.push((files_from, at));
    for (index, (folder, files)) in all.into_iter().enumerate() {
        // A broken compressed block can still have a readable CFDATA record.
        // Keep the decode error until its independent checksum pass has run.
        let decoded = content(disk, (index + 1, &folder), files, kept_block, out);
        let (mut at, mut start) = (folder.start, folder.start);
        for block in 1..=folder.blocks {
            meter.pay(16)?;
            let head: [u8; 8] = array(disk, at)?;
            let content = at + 8 + kept_block;
            if kept_block > 0 {
                out.hold(32)?;
                used.push((start, at + 8));
                start = content;
            }
            let size = u64::from(u16_at(&head, 4));
            let expected = u32_at(&head, 0);
            if expected != 0 {
                let data = bytes(disk, at + 8, kept_block + size, &meter)?;
                // CFDATA starts a fresh word for the packed bytes even when
                // the reserved part of the header ends mid-word.
                let (reserved, packed) = data.split_at(kept_block as usize);
                if u32_at(&head, 4) ^ checksum(reserved) ^ checksum(packed) != expected {
                    let name = format!("(folder {}, block {block})", index + 1);
                    out.missed(&name, "has a wrong checksum");
                }
            }
            at = content + size;
        }
        used.push((start, at));
        decoded?;
    }
    outside(disk, used, "unused", out)
}

/// XOR little-endian words as in Microsoft's cabinet format (CSUMCompute).
/// The final one to three bytes form a word in the opposite order.
fn checksum(data: &[u8]) -> u32 {
    let (words, rest) = data.as_chunks::<4>();
    let tail = rest
        .iter()
        .fold(0_u32, |sum, &byte| sum << 8 | u32::from(byte));
    words
        .iter()
        .fold(tail, |sum, &word| sum ^ u32::from_le_bytes(word))
}

fn text(disk: &dyn Disk, at: u64, meter: &Meter) -> io::Result<Vec<u8>> {
    let size = disk.size().saturating_sub(at).min(MAX_NAME);
    let mut text = bytes(disk, at, size, meter)?;
    let end = text.iter().position(|byte| *byte == 0);
    text.truncate(end.ok_or_else(damaged)?);
    Ok(text)
}

fn content(
    disk: &dyn Disk,
    (number, folder): (usize, &Folder),
    mut files: Vec<File>,
    kept: u64,
    out: &mut dyn Out,
) -> io::Result<()> {
    out.pay(LISTED)?;
    let how = match folder.how & 0xf {
        0 => How::Plain,
        1 => How::Zip(Box::default()),
        // Its window is made at once.
        3 if out.pay(1 << (folder.how >> 8 & 0x1f)).is_err() => return Err(damaged()),
        3 => {
            let lzx = Lzx::new(folder.how >> 8 & 0x1f);
            How::Lzx(Box::new(lzx.ok_or_else(damaged)?))
        }
        2 => {
            const UNREAD: &str = "is compressed in a way that is not read yet";
            if files.is_empty() {
                out.missed(&format!("(folder {number})"), UNREAD);
            }
            for file in files {
                out.missed(&file.name, UNREAD);
            }
            return Ok(());
        }
        _ => return Err(damaged()),
    };
    let mut blocks = Blocks {
        disk,
        meter: out.meter(),
        kept,
        at: folder.start,
        left: folder.blocks,
        how,
        room: vec![0; 2 * BLOCK],
        given: BLOCK,
        end: BLOCK,
        done: 0,
        has_more: false,
    };
    files.sort_by_key(|file| (file.at, file.size));
    // Files that are the same are kept once, under all of their names.
    for same in files.chunk_by(|a, b| (a.at, a.size) == (b.at, b.size)) {
        let (at, size) = (same[0].at, same[0].size);
        if size > 0 && at < blocks.done {
            for file in same {
                out.missed(&file.name, "is a part of another file");
            }
            continue;
        }
        if size > 0 {
            unnamed(&mut blocks, at, out)?;
        }
        match same {
            [file] => out.file(&file.name, &mut Exactly(&mut blocks, size)),
            _ if size > out.memory() / 2 => {
                for file in same {
                    out.missed(&file.name, super::compress::TOO_MUCH);
                }
            }
            _ => {
                let mut content = Vec::new();
                Exactly(&mut blocks, size).read_to_end(&mut content)?;
                for file in same {
                    out.file(&file.name, &mut &content[..]);
                }
            }
        }
        // Whoever got it may have had enough.
        let left = (at + size).saturating_sub(blocks.done);
        io::copy(&mut Exactly(&mut blocks, left), &mut io::sink())?;
    }
    unnamed(&mut blocks, u64::MAX, out)?;
    if blocks.has_more {
        let reason = "has more in its blocks than is unpacked from them";
        out.missed(&format!("(folder {number})"), reason);
    }
    Ok(())
}

/// What is there up to this place, and in no file.
fn unnamed(blocks: &mut Blocks, until: u64, out: &mut dyn Out) -> io::Result<()> {
    if blocks.done >= until || !blocks.is_more()? {
        return Ok(());
    }
    let from = blocks.done;
    let mut rest = (&mut *blocks).take(until - from);
    out.file(&format!("(unused at {from})"), &mut rest);
    io::copy(&mut rest, &mut io::sink())?;
    if until != u64::MAX && blocks.done != until {
        return Err(damaged());
    }
    Ok(())
}

/// This many bytes, and an error if there are fewer.
pub struct Exactly<R>(pub R, pub u64);

impl<R: Read> Read for Exactly<R> {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        let most = self.1.min(into.len() as u64) as usize;
        if most == 0 {
            return Ok(0);
        }
        let count = self.0.read(&mut into[..most])?;
        if count == 0 {
            return Err(damaged());
        }
        self.1 -= count as u64;
        Ok(count)
    }
}

enum How {
    Plain,
    Zip(Box<DecompressorOxide>),
    Lzx(Box<Lzx>),
}

struct Blocks<'a> {
    disk: &'a dyn Disk,
    meter: Meter,
    /// How many bytes stand in front of each that only others use.
    kept: u64,
    at: u64,
    left: u16,
    how: How,
    /// The block before, and this one.
    room: Vec<u8>,
    given: usize,
    end: usize,
    done: u64,
    /// Something stands behind what is packed in one of them.
    has_more: bool,
}

impl Blocks<'_> {
    fn is_more(&mut self) -> io::Result<bool> {
        if self.given == self.end && self.left > 0 {
            self.next()?;
        }
        Ok(self.given < self.end)
    }

    fn next(&mut self) -> io::Result<()> {
        // None follows one that is damaged.
        let left = std::mem::take(&mut self.left);
        let head: [u8; 8] = array(self.disk, self.at)?;
        let (size, whole) = (u16_at(&head, 4), usize::from(u16_at(&head, 6)));
        let packed = self.at + 8 + self.kept;
        let packed = bytes(self.disk, packed, size.into(), &self.meter)?;
        self.at += 8 + self.kept + u64::from(size);
        // One without a size goes on in another cabinet.
        if whole == 0 || whole > BLOCK {
            return Err(damaged());
        }
        self.meter.pay(whole)?;
        // Only a block that is full has another behind it.
        self.room.copy_within(BLOCK.., 0);
        let used = match &mut self.how {
            How::Plain => {
                let content = packed.get(..whole).ok_or_else(damaged)?;
                self.room[BLOCK..BLOCK + whole].copy_from_slice(content);
                whole
            }
            How::Zip(decoder) => {
                let content = packed.strip_prefix(b"CK").ok_or_else(damaged)?;
                decoder.init();
                let flags = inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
                let (_, used, count) = decompress(decoder, content, &mut self.room, BLOCK, flags);
                if count != whole {
                    return Err(damaged());
                }
                2 + used
            }
            How::Lzx(decoder) => decoder.next(&packed, &mut self.room[BLOCK..BLOCK + whole])?,
        };
        let rest = packed.get(used..).unwrap_or_default();
        self.has_more |= rest.iter().any(|byte| *byte != 0);
        (self.given, self.end) = (BLOCK, BLOCK + whole);
        self.left = left - 1;
        Ok(())
    }
}

impl Read for Blocks<'_> {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        if self.given == self.end {
            if self.left == 0 || into.is_empty() {
                return Ok(0);
            }
            self.next()?;
        }
        let rest = &self.room[self.given..self.end];
        let count = rest.len().min(into.len());
        into[..count].copy_from_slice(&rest[..count]);
        self.given += count;
        self.done += count as u64;
        Ok(count)
    }
}
