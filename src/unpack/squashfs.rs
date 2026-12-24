//! SquashFS, version 4: what Snap packages, AppImages and the systems on live media
//! and in small devices are.

use super::{
    compress, damaged,
    disk::{array, bytes, u16_at, u32_at, u64_at, Disk},
    lzo,
    tree::{self, Node, Tree},
    Meter, Out,
};
use std::{
    collections::HashMap,
    io::{self, Read},
    rc::Rc,
};

const MARK: &[u8] = b"hsqs";
const META: usize = 8 << 10;
/// Where a list or a table has none.
const NONE: u32 = u32::MAX;
/// The size of a block that is kept as it is.
const PLAIN: u32 = 1 << 24;
/// How many blocks of the lists are kept unpacked, since they are read in small steps.
const KEPT: usize = 256;
const ENDS: usize = 16;
/// Of all attributes of one file.
const MAX_ATTRIBUTES: usize = 1 << 20;

pub fn is_squashfs(disk: &dyn Disk) -> bool {
    super::disk::has(disk, 0, MARK)
}

#[derive(Clone, Copy)]
enum Packing {
    Zlib,
    Lzma,
    Lzo,
    Xz,
    Lz4,
    Zstandard,
}

struct Squash<'a> {
    disk: &'a dyn Disk,
    meter: Meter,
    packing: Packing,
    block: usize,
    inodes: u64,
    folders: u64,
    fragments: u64,
    fragment_count: u32,
    /// Where the list of attributes is, if there is one.
    attributes: u64,
    kept: HashMap<u64, (Rc<Vec<u8>>, u64)>,
    /// The ends of small files are together in a block. The last ones are kept, the
    /// newest at the end, since files don't always lie in the order of their names.
    ends: Vec<(u64, Rc<Vec<u8>>)>,
}

/// What of an inode is needed, by what it is.
struct Inode {
    kind: Kind,
    /// Which of the lists of attributes is its own.
    attributes: u32,
}

enum Kind {
    Folder {
        number: u32,
        block: u32,
        offset: u16,
        size: u32,
    },
    File(Contents),
    Link(Vec<u8>),
    Other,
}

struct Contents {
    start: u64,
    size: u64,
    fragment: u32,
    offset: u32,
    blocks: Vec<u32>,
}

enum Place {
    Folder {
        block: u32,
        offset: u16,
        size: u32,
        attributes: u32,
    },
    /// Where its inode is.
    File(u64),
    /// Which of the lists of them.
    Attributes(u32),
}

/// Reads on through the blocks of a list.
struct Cursor {
    block: u64,
    at: usize,
}

pub fn read(disk: &dyn Disk, out: &mut dyn Out) -> io::Result<()> {
    let head: [u8; 96] = array(disk, 0)?;
    if u16_at(&head, 28) != 4 {
        out.missed("(files)", "is a version of SquashFS that is not read yet");
        return Ok(());
    }
    let block = u32_at(&head, 12);
    let packing = match u16_at(&head, 20) {
        1 => Packing::Zlib,
        2 => Packing::Lzma,
        3 => Packing::Lzo,
        4 => Packing::Xz,
        5 => Packing::Lz4,
        6 => Packing::Zstandard,
        _ => return Err(damaged()),
    };
    if !block.is_power_of_two() || !(4 << 10..=1 << 20).contains(&block) {
        return Err(damaged());
    }
    out.hold(((KEPT * META) as u64) + (ENDS as u64 + 3) * u64::from(block) + (64 << 20))?;
    let mut squash = Squash {
        disk,
        meter: out.meter(),
        packing,
        block: block as usize,
        inodes: u64_at(&head, 64),
        folders: u64_at(&head, 72),
        fragments: u64_at(&head, 80),
        fragment_count: u32_at(&head, 16),
        attributes: u64_at(&head, 56),
        kept: HashMap::new(),
        ends: Vec::new(),
    };
    let root = squash.inode(u64_at(&head, 32))?;
    match root.kind {
        Kind::Folder {
            number,
            block,
            offset,
            size,
        } => {
            let place = Place::Folder {
                block,
                offset,
                size,
                attributes: root.attributes,
            };
            tree::walk(&mut squash, number.into(), place, out)?;
        }
        _ => return Err(damaged()),
    }
    super::behind(disk, u64_at(&head, 40), out)
}

impl Squash<'_> {
    fn unpack(&self, packed: &[u8], most: usize) -> io::Result<Vec<u8>> {
        // xz is some times slower than anything else that is paid for by the byte.
        self.meter.pay(4 * most)?;
        let read = |input: &mut dyn Read| {
            let mut bytes = Vec::new();
            input.take(most as u64 + 1).read_to_end(&mut bytes)?;
            Ok(bytes)
        };
        let bytes = match self.packing {
            Packing::Zlib => read(&mut flate2::read::ZlibDecoder::new(packed)),
            Packing::Lzma | Packing::Xz | Packing::Zstandard => {
                let kind = match self.packing {
                    Packing::Lzma => compress::Kind::Lzma,
                    Packing::Xz => compress::Kind::Xz,
                    _ => compress::Kind::Zstandard,
                };
                let opened = compress::open(kind, packed, packed, 64 << 20, &self.meter);
                read(&mut opened.ok_or_else(damaged)?)
            }
            Packing::Lzo => lzo::unpack(packed, most).ok_or_else(damaged),
            Packing::Lz4 => {
                let mut bytes = vec![0; most];
                let count = lz4_flex::block::decompress_into(packed, &mut bytes);
                bytes.truncate(count.map_err(|_| damaged())?);
                Ok(bytes)
            }
        }?;
        if bytes.len() > most {
            return Err(damaged());
        }
        Ok(bytes)
    }

    /// A block of a list, and where the next one starts.
    fn meta(&mut self, at: u64) -> io::Result<(Rc<Vec<u8>>, u64)> {
        if let Some(known) = self.kept.get(&at) {
            return Ok(known.clone());
        }
        let head = u16::from_le_bytes(array(self.disk, at)?);
        let size = head & 0x7fff;
        if usize::from(size) > META {
            return Err(damaged());
        }
        let packed = bytes(self.disk, at + 2, size.into(), &self.meter)?;
        let whole = match head & 0x8000 {
            0 => self.unpack(&packed, META)?,
            _ => packed,
        };
        if self.kept.len() >= KEPT {
            self.kept.clear();
        }
        let block = (Rc::new(whole), at + 2 + u64::from(size));
        self.kept.insert(at, block.clone());
        Ok(block)
    }

    fn take(&mut self, cursor: &mut Cursor, count: usize) -> io::Result<Vec<u8>> {
        self.meter.pay(count)?;
        let mut taken = Vec::new();
        while taken.len() < count {
            let (block, next) = self.meta(cursor.block)?;
            let rest = block.get(cursor.at..).ok_or_else(damaged)?;
            if rest.is_empty() {
                // One with nothing in it leads nowhere.
                if block.is_empty() {
                    return Err(damaged());
                }
                *cursor = Cursor { block: next, at: 0 };
                continue;
            }
            let more = rest.len().min(count - taken.len());
            taken.extend(&rest[..more]);
            cursor.at += more;
        }
        Ok(taken)
    }

    fn inode(&mut self, place: u64) -> io::Result<Inode> {
        let mut cursor = Cursor {
            block: self.inodes.checked_add(place >> 16).ok_or_else(damaged)?,
            at: (place & 0xffff) as usize,
        };
        let head = self.take(&mut cursor, 16)?;
        let number = u32_at(&head, 12);
        let mut attributes = NONE;
        let kind = match u16_at(&head, 0) {
            1 => {
                let rest = self.take(&mut cursor, 16)?;
                Kind::Folder {
                    number,
                    block: u32_at(&rest, 0),
                    offset: u16_at(&rest, 10),
                    size: u16_at(&rest, 8).into(),
                }
            }
            8 => {
                let rest = self.take(&mut cursor, 24)?;
                attributes = u32_at(&rest, 20);
                Kind::Folder {
                    number,
                    block: u32_at(&rest, 8),
                    offset: u16_at(&rest, 18),
                    size: u32_at(&rest, 4),
                }
            }
            2 => {
                let rest = self.take(&mut cursor, 16)?;
                let start = u32_at(&rest, 0).into();
                self.contents(&mut cursor, start, u32_at(&rest, 12).into(), &rest[4..12])?
            }
            9 => {
                let rest = self.take(&mut cursor, 40)?;
                attributes = u32_at(&rest, 36);
                self.contents(
                    &mut cursor,
                    u64_at(&rest, 0),
                    u64_at(&rest, 8),
                    &rest[28..36],
                )?
            }
            kind @ (3 | 10) => {
                let rest = self.take(&mut cursor, 8)?;
                // Linux takes none that is longer than this.
                let size = u32_at(&rest, 4) as usize;
                if size > 64 << 10 {
                    return Err(damaged());
                }
                self.meter.pay(size)?;
                let to = self.take(&mut cursor, size)?;
                if kind == 10 {
                    attributes = u32_at(&self.take(&mut cursor, 4)?, 0);
                }
                Kind::Link(to)
            }
            4..=7 => Kind::Other,
            // A device has a number, and the others don't.
            kind @ 11..=14 => {
                let skipped = if kind < 13 { 8 } else { 4 };
                attributes = u32_at(&self.take(&mut cursor, skipped + 4)?, skipped);
                Kind::Other
            }
            _ => return Err(damaged()),
        };
        Ok(Inode { kind, attributes })
    }

    fn attributes(&mut self, index: u32) -> io::Result<Vec<(String, Vec<u8>)>> {
        let mut all = Vec::new();
        if index == NONE || self.attributes == u64::MAX {
            return Ok(all);
        }
        let head: [u8; 16] = array(self.disk, self.attributes)?;
        let start = u64_at(&head, 0);
        if index >= u32_at(&head, 8) {
            return Err(damaged());
        }
        let table = self.attributes.checked_add(16 + u64::from(index / 512) * 8);
        let block = u64::from_le_bytes(array(self.disk, table.ok_or_else(damaged)?)?);
        let mut cursor = Cursor {
            block,
            at: index as usize % 512 * 16,
        };
        let about = self.take(&mut cursor, 16)?;
        let place = |place: u64| {
            io::Result::Ok(Cursor {
                block: start.checked_add(place >> 16).ok_or_else(damaged)?,
                at: (place & 0xffff) as usize,
            })
        };
        let mut cursor = place(u64_at(&about, 0))?;
        let mut left = MAX_ATTRIBUTES;
        for _ in 0..u32_at(&about, 8) {
            self.meter.pay(tree::LISTED)?;
            let head = self.take(&mut cursor, 4)?;
            let kind = u16_at(&head, 0);
            let name = self.take(&mut cursor, u16_at(&head, 2).into())?;
            let space = match kind & 0xff {
                0 => "user.",
                1 => "trusted.",
                2 => "security.",
                _ => "(other).",
            };
            let mut size = u32_at(&self.take(&mut cursor, 4)?, 0) as usize;
            // The same value for many files is kept in one place.
            let mut elsewhere = None;
            if kind & 0x100 != 0 {
                let mut there = place(u64_at(&self.take(&mut cursor, 8)?, 0))?;
                size = u32_at(&self.take(&mut there, 4)?, 0) as usize;
                elsewhere = Some(there);
            }
            left = left.checked_sub(size + name.len()).ok_or_else(damaged)?;
            // Many files can have the same one, and it's looked at again for each.
            self.meter.pay(32 * size)?;
            let value = self.take(elsewhere.as_mut().unwrap_or(&mut cursor), size)?;
            let name = format!("{space}{}", String::from_utf8_lossy(&name));
            all.push((name, value));
        }
        Ok(all)
    }

    fn contents(
        &mut self,
        cursor: &mut Cursor,
        start: u64,
        size: u64,
        end: &[u8],
    ) -> io::Result<Kind> {
        let fragment = u32_at(end, 0);
        let block = self.block as u64;
        let count = match fragment {
            NONE => size.div_ceil(block),
            _ => size / block,
        };
        // Each has four bytes here, and no list of them can be longer than this file
        // says it is, but a hostile one says anything.
        let length = usize::try_from(count).ok().and_then(|c| c.checked_mul(4));
        let length = length.filter(|length| *length <= 64 << 20);
        let list = self.take(cursor, length.ok_or_else(damaged)?)?;
        let blocks = list.as_chunks().0.iter().map(|b| u32::from_le_bytes(*b));
        Ok(Kind::File(Contents {
            start,
            size,
            fragment,
            offset: u32_at(end, 4),
            blocks: blocks.collect(),
        }))
    }

    fn data(&self, at: u64, size: u32) -> io::Result<Vec<u8>> {
        let length = size & (PLAIN - 1);
        if length as usize > self.block {
            return Err(damaged());
        }
        let packed = bytes(self.disk, at, length.into(), &self.meter)?;
        match size & PLAIN {
            0 => self.unpack(&packed, self.block),
            _ => Ok(packed),
        }
    }

    fn fragment(&mut self, index: u32) -> io::Result<Rc<Vec<u8>>> {
        if index >= self.fragment_count {
            return Err(damaged());
        }
        let table = self.fragments.checked_add(u64::from(index / 512) * 8);
        let block = u64::from_le_bytes(array(self.disk, table.ok_or_else(damaged)?)?);
        let mut cursor = Cursor {
            block,
            at: index as usize % 512 * 16,
        };
        let entry = self.take(&mut cursor, 16)?;
        let at = u64_at(&entry, 0);
        let known = self.ends.iter().position(|(known, _)| *known == at);
        let end = match known {
            Some(known) => self.ends.remove(known),
            None => {
                if self.ends.len() >= ENDS {
                    self.ends.remove(0);
                }
                (at, Rc::new(self.data(at, u32_at(&entry, 8))?))
            }
        };
        self.ends.push(end.clone());
        Ok(end.1)
    }
}

impl Tree for Squash<'_> {
    type Place = Place;

    fn list(&mut self, folder: &Place) -> io::Result<Vec<(String, Node<Place>)>> {
        let Place::Folder {
            block,
            offset,
            size,
            attributes,
        } = folder
        else {
            return Err(damaged());
        };
        let mut cursor = Cursor {
            block: self
                .folders
                .checked_add((*block).into())
                .ok_or_else(damaged)?,
            at: (*offset).into(),
        };
        // The size counts three bytes that aren't there.
        let mut left = i64::from(*size) - 3;
        let mut entries = Vec::new();
        if *attributes != NONE {
            tree::add(
                &mut entries,
                String::new(),
                Node::Besides(Place::Attributes(*attributes)),
            )?;
        }
        while left > 0 {
            let head = self.take(&mut cursor, 12)?;
            left -= 12;
            let (count, start) = (u32_at(&head, 0), u32_at(&head, 4));
            if count >= 256 {
                return Err(damaged());
            }
            for _ in 0..=count {
                self.meter.pay(tree::LISTED)?;
                let entry = self.take(&mut cursor, 8)?;
                let length = usize::from(u16_at(&entry, 6)) + 1;
                if length > 256 {
                    return Err(damaged());
                }
                let name = self.take(&mut cursor, length)?;
                left -= 8 + length as i64;
                let place = u64::from(start) << 16 | u64::from(u16_at(&entry, 0));
                let name = String::from_utf8_lossy(&name).into_owned();
                let inode = self.inode(place);
                let attributes = inode.as_ref().map_or(NONE, |inode| inode.attributes);
                // A folder says itself what it has.
                let is_folder = |inode: &Inode| matches!(inode.kind, Kind::Folder { .. });
                if attributes != NONE && !inode.as_ref().is_ok_and(is_folder) {
                    let more = Node::Besides(Place::Attributes(attributes));
                    tree::add(&mut entries, name.clone(), more)?;
                }
                let node = match inode.map(|inode| inode.kind) {
                    Ok(Kind::Folder {
                        number,
                        block,
                        offset,
                        size,
                    }) => {
                        let place = Place::Folder {
                            block,
                            offset,
                            size,
                            attributes,
                        };
                        Node::Folder(number.into(), place)
                    }
                    Ok(Kind::File(_)) => Node::File(Place::File(place)),
                    Ok(Kind::Link(to)) => Node::Link(to),
                    Ok(Kind::Other) => Node::Nothing,
                    Err(_) => Node::Unread(tree::BROKEN),
                };
                tree::add(&mut entries, name, node)?;
            }
        }
        Ok(entries)
    }

    fn besides(&mut self, file: &Place) -> io::Result<Vec<(String, Node<Place>)>> {
        let Place::Attributes(index) = file else {
            return Err(damaged());
        };
        let all = self.attributes(*index)?.into_iter();
        let all = all.map(|(name, value)| {
            let value = super::attribute(&name, value);
            (name, value)
        });
        Ok(all.collect())
    }

    fn open<'a>(&'a mut self, file: &Place) -> io::Result<Box<dyn Read + 'a>> {
        let Place::File(place) = file else {
            return Err(damaged());
        };
        let Kind::File(file) = self.inode(*place)?.kind else {
            return Err(damaged());
        };
        Ok(Box::new(Content {
            at: file.start,
            left: file.size,
            next: 0,
            file,
            block: Vec::new(),
            given: 0,
            squash: self,
        }))
    }
}

struct Content<'a, 'b> {
    squash: &'a mut Squash<'b>,
    file: Contents,
    at: u64,
    /// How much of the file has not been unpacked yet.
    left: u64,
    next: usize,
    block: Vec<u8>,
    given: usize,
}

impl Content<'_, '_> {
    fn more(&mut self) -> io::Result<()> {
        let most = self.left.min(self.squash.block as u64) as usize;
        self.given = 0;
        self.block = match self.file.blocks.get(self.next) {
            // A hole.
            Some(0) => vec![0; most],
            Some(size) => {
                let block = self.squash.data(self.at, *size)?;
                let length = u64::from(size & (PLAIN - 1));
                self.at = self.at.checked_add(length).ok_or_else(damaged)?;
                block
            }
            None => {
                let end = self.squash.fragment(self.file.fragment)?;
                let from = end.get(self.file.offset as usize..);
                let part = from.and_then(|rest| rest.get(..most));
                part.ok_or_else(damaged)?.to_vec()
            }
        };
        self.next += 1;
        if self.block.len() != most {
            return Err(damaged());
        }
        self.left -= most as u64;
        Ok(())
    }
}

impl Read for Content<'_, '_> {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        if self.given == self.block.len() {
            if self.left == 0 || into.is_empty() {
                return Ok(0);
            }
            self.more()?;
        }
        let rest = &self.block[self.given..];
        let count = rest.len().min(into.len());
        into[..count].copy_from_slice(&rest[..count]);
        self.given += count;
        Ok(count)
    }
}
