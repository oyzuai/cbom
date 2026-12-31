//! The file systems of Linux called ext2, ext3 and ext4, in images of whole machines.

use super::{
    damaged,
    disk::{array, bytes, crc32c, u16_at, u32_at, Disk, Pieces, Runs},
    tree::{self, Node, Tree},
    Meter, Out, MAX_LINK,
};
use std::io::{self, Read};

const SUPER: u64 = 1024;
const ROOT: u32 = 2;

/// Forms of the file system that change where things are.
mod form {
    pub const ENTRY_KINDS: u32 = 0x2;
    pub const RECOVER: u32 = 0x4;
    pub const META_GROUPS: u32 = 0x10;
    pub const EXTENTS: u32 = 0x40;
    pub const LARGE: u32 = 0x80;
    pub const MULTIPLE_MOUNT: u32 = 0x100;
    pub const FLEXIBLE_GROUPS: u32 = 0x200;
    pub const LARGE_ATTRIBUTES: u32 = 0x400;
    pub const SUM_SEED: u32 = 0x2000;
    pub const LARGE_FOLDERS: u32 = 0x4000;
    pub const INLINE: u32 = 0x8000;
    pub const ENCRYPTED: u32 = 0x10000;
    pub const CASES: u32 = 0x20000;
    pub const KNOWN: u32 = ENTRY_KINDS
        | RECOVER
        | META_GROUPS
        | EXTENTS
        | LARGE
        | MULTIPLE_MOUNT
        | FLEXIBLE_GROUPS
        | LARGE_ATTRIBUTES
        | SUM_SEED
        | LARGE_FOLDERS
        | INLINE
        | ENCRYPTED
        | CASES;
}

const ENCRYPTED: u32 = 0x800;
const IS_VALUE: u32 = 0x20_0000;
const HAS_EXTENTS: u32 = 0x80000;
const HAS_INLINE: u32 = 0x1000_0000;
const HAS_VERITY: u32 = 0x10_0000;

/// Linux has no limit, but this is a folder with a million files.
const MAX_FOLDER: u64 = 64 << 20;
/// Of all attributes of one file.
const MAX_ATTRIBUTES: usize = 1 << 20;
const ATTRIBUTES: u32 = 0xea02_0000;
/// The place in the inode where the contents of a small file go on.
const DATA: &str = "system.data";
const VERITY: &str = "is a sum of the file, and can be a signature, which is not read yet";

/// Two bytes are not much of a mark, so the rest has to make sense too.
pub fn is_ext(disk: &dyn Disk) -> bool {
    let Ok(head) = array::<264>(disk, SUPER) else {
        return false;
    };
    u16_at(&head, 56) == 0xef53
        && u32_at(&head, 24) <= 6
        && u32_at(&head, 76) <= 1
        && u32_at(&head, 40) != 0
        && u32_at(&head, 32) != 0
        && u32_at(&head, 20) <= 1
        && u32_at(&head, 0) != 0
}

struct Ext<'a> {
    disk: &'a dyn Disk,
    meter: Meter,
    block: u64,
    first: u64,
    per_group: u32,
    inodes: u32,
    inode: u64,
    descriptor: u64,
    form: u32,
    checksum_seed: u32,
    metadata_csum: bool,
    /// The group from which on the descriptors are in the groups themselves.
    meta_groups: u64,
    blocks_per_group: u64,
}

struct Inode {
    raw: Vec<u8>,
    flags: u32,
    size: u64,
}

impl Inode {
    fn mode(&self) -> u16 {
        u16_at(&self.raw, 0) & 0xf000
    }

    /// Those that are in it.
    fn attributes(&self) -> Option<&[u8]> {
        let start = 128 + usize::from(u16_at(&self.raw, 128));
        let inside = self.raw.get(start..).unwrap_or_default();
        let is_there = self.raw.len() > 128 && u32_at(inside, 0) == ATTRIBUTES;
        is_there.then(|| &inside[4..])
    }
}

pub fn read(disk: &dyn Disk, out: &mut dyn Out) -> io::Result<()> {
    let head: [u8; 1024] = array(disk, SUPER)?;
    let old = u32_at(&head, 76) == 0;
    let form = if old { 0 } else { u32_at(&head, 96) };
    if form & !form::KNOWN != 0 {
        out.missed("(files)", "is a form of ext4 that is not read yet");
        return Ok(());
    }
    if form & form::RECOVER != 0 {
        out.missed(
            "(journal)",
            "has changes that were not written to the files yet",
        );
    }
    out.hold(Runs::MEMORY + MAX_FOLDER)?;
    let mut ext = Ext {
        disk,
        meter: out.meter(),
        block: 1024 << u32_at(&head, 24),
        first: u32_at(&head, 20).into(),
        per_group: u32_at(&head, 40),
        inodes: u32_at(&head, 0),
        inode: if old { 128 } else { u16_at(&head, 88).into() },
        descriptor: match form & form::LARGE {
            0 => 32,
            _ => u16_at(&head, 254).max(32).into(),
        },
        form,
        metadata_csum: !old && u32_at(&head, 100) & 0x400 != 0,
        checksum_seed: if form & form::SUM_SEED != 0 {
            u32_at(&head, 0x270)
        } else {
            crc32c(u32::MAX, &head[104..120])
        },
        meta_groups: u32_at(&head, 260).into(),
        blocks_per_group: u32_at(&head, 32).into(),
    };
    if ext.inode < 128 || ext.inode > ext.block || !ext.descriptor.is_power_of_two() {
        return Err(damaged());
    }
    tree::walk(&mut ext, ROOT.into(), ROOT, out)?;
    let high = match form & form::LARGE {
        0 => 0,
        _ => u32::from_le_bytes(array(disk, SUPER + 336)?),
    };
    let blocks = u64::from(high) << 32 | u64::from(u32_at(&head, 4));
    super::before(disk, SUPER, out)?;
    super::behind(disk, ext.at(blocks)?, out)
}

impl Ext<'_> {
    fn at(&self, block: u64) -> io::Result<u64> {
        block.checked_mul(self.block).ok_or_else(damaged)
    }

    fn descriptor(&self, group: u64) -> io::Result<Vec<u8>> {
        let each = self.block / self.descriptor;
        let block = group / each;
        let place = match self.form & form::META_GROUPS {
            0 => self.first + 1 + block,
            _ if block < self.meta_groups => self.first + 1 + block,
            _ => {
                // At the start of the first of the groups it is about, behind the
                // copy of the first block if there is one.
                let owner = block * each;
                let is_power = |of: u64| {
                    let mut value = of;
                    while value < owner {
                        value *= of;
                    }
                    value == owner
                };
                let copy = owner <= 1 || [3, 5, 7].into_iter().any(is_power);
                self.first + owner * self.blocks_per_group + u64::from(copy)
            }
        };
        let at = self.at(place)? + group % each * self.descriptor;
        bytes(self.disk, at, self.descriptor, &self.meter)
    }

    fn inode(&self, number: u32) -> io::Result<Inode> {
        if number == 0 || number > self.inodes {
            return Err(damaged());
        }
        let (group, index) = ((number - 1) / self.per_group, (number - 1) % self.per_group);
        let group = self.descriptor(group.into())?;
        let mut table = u64::from(u32_at(&group, 8));
        if self.descriptor >= 64 {
            table |= u64::from(u32_at(&group, 40)) << 32;
        }
        let at = self.at(table)?.checked_add(u64::from(index) * self.inode);
        let raw = bytes(self.disk, at.ok_or_else(damaged)?, self.inode, &self.meter)?;
        let size = u64::from(u32_at(&raw, 4)) | u64::from(u32_at(&raw, 108)) << 32;
        Ok(Inode {
            flags: u32_at(&raw, 32),
            size,
            raw,
        })
    }

    /// The attributes in the inode and in the block that it names, with their names.
    fn attributes(&self, inode: &Inode) -> io::Result<Vec<(String, Vec<u8>)>> {
        let mut all = Vec::new();
        if let Some(inside) = inode.attributes() {
            // Places count from the first of them on.
            self.named(inside, 0, &mut all)?;
        }
        let number = self.attribute_block(inode);
        if number != 0 {
            let mut block = bytes(self.disk, self.at(number)?, self.block, &self.meter)?;
            if u32_at(&block, 0) != ATTRIBUTES || u32_at(&block, 8) != 1 {
                return Err(damaged());
            }
            if self.metadata_csum {
                // Linux ext4_xattr_block_csum includes the physical block
                // number, then the entire block with h_checksum zeroed.
                self.meter.pay(8 * block.len())?;
                let expected = u32_at(&block, 16);
                block[16..20].fill(0);
                let seed = crc32c(self.checksum_seed, &number.to_le_bytes());
                if crc32c(seed, &block) != expected {
                    return Err(damaged());
                }
            }
            self.named(&block, 32, &mut all)?;
        }
        Ok(all)
    }

    fn attribute_block(&self, inode: &Inode) -> u64 {
        let high = match self.form & form::LARGE {
            0 => 0,
            _ => u16_at(&inode.raw, 118),
        };
        u64::from(high) << 32 | u64::from(u32_at(&inode.raw, 104))
    }

    /// Whether there is anything that isn't its contents.
    fn has_more(&self, inode: &Inode) -> bool {
        let is_more = inode.attributes().is_some() || self.attribute_block(inode) != 0;
        is_more || inode.flags & HAS_VERITY != 0
    }

    fn named(
        &self,
        area: &[u8],
        mut at: usize,
        all: &mut Vec<(String, Vec<u8>)>,
    ) -> io::Result<()> {
        let mut left = MAX_ATTRIBUTES;
        while area.get(at..).is_some_and(|rest| rest.len() >= 4) && u32_at(area, at) != 0 {
            self.meter.pay(tree::LISTED)?;
            let entry = area.get(at..at + 16).ok_or_else(damaged)?;
            let length = usize::from(entry[0]);
            let raw_name = area.get(at + 16..at + 16 + length).ok_or_else(damaged)?;
            let space = match entry[1] {
                1 => "user.",
                2 => "system.posix_acl_access",
                3 => "system.posix_acl_default",
                4 => "trusted.",
                6 => "security.",
                7 => "system.",
                8 => "system.richacl",
                _ => "(other).",
            };
            let name = format!("{space}{}", String::from_utf8_lossy(raw_name));
            let count = u32_at(entry, 8) as usize;
            left = left.checked_sub(count).ok_or_else(damaged)?;
            // Many files can have the same one, and it's looked at again for each.
            self.meter.pay(32 * count)?;
            let value = match u32_at(entry, 4) {
                0 => {
                    let from = usize::from(u16_at(entry, 2));
                    let end = from.checked_add(count).ok_or_else(damaged)?;
                    area.get(from..end).ok_or_else(damaged)?.to_vec()
                }
                // The contents of a file never are in another one.
                _ if name == DATA => return Err(damaged()),
                number => self.value(number, count as u64, raw_name, u32_at(entry, 12))?,
            };
            all.push((name, value));
            at = (at + 16 + length).next_multiple_of(4);
        }
        Ok(())
    }

    /// A value that is so long that it is a file of its own, which no folder has.
    fn value(&self, number: u32, size: u64, name: &[u8], expected: u32) -> io::Result<Vec<u8>> {
        let inode = self.inode(number)?;
        let is_value = inode.flags & IS_VALUE != 0 && inode.flags & HAS_INLINE == 0;
        // The reference count occupies the change time and version fields.
        let referenced = u32_at(&inode.raw, 12) != 0 || u32_at(&inode.raw, 36) != 0;
        if self.form & form::LARGE_ATTRIBUTES == 0
            || !is_value
            || inode.size != size
            || inode.mode() != 0x8000
            || u16_at(&inode.raw, 26) != 1
            || u32_at(&inode.raw, 20) != 0
            || !referenced
        {
            return Err(damaged());
        }
        let mut content = Pieces::new(self.disk, self.pieces(&inode)?, size);
        let value = super::exactly(&mut content, size)?;
        // The value hash is stored in the access time. The attribute entry
        // combines it with the original name, without the namespace prefix.
        let hash = crc32c(self.checksum_seed, &value);
        if hash != u32_at(&inode.raw, 8) {
            return Err(damaged());
        }
        // Linux also accepts names hashed with signed bytes by older writers.
        let entry_hash = |signed: bool| {
            let name_hash = name.iter().fold(0_u32, |sum, &byte| {
                let byte = if signed {
                    byte as i8 as u32
                } else {
                    u32::from(byte)
                };
                sum.rotate_left(5) ^ byte
            });
            name_hash.rotate_left(16) ^ hash
        };
        if expected != entry_hash(false) && expected != entry_hash(true) {
            return Err(damaged());
        }
        Ok(value)
    }

    /// What is written into the inode itself: some of it where the places of the
    /// blocks would be, the rest as an attribute.
    fn inline(&self, inode: &Inode) -> io::Result<Vec<u8>> {
        let size = usize::try_from(inode.size).map_err(|_| damaged())?;
        let mut content = inode.raw[40..100].to_vec();
        if size > content.len() {
            let mut all = self.attributes(inode)?.into_iter();
            let rest = all.find(|(name, _)| name == DATA);
            content.extend(rest.ok_or_else(damaged)?.1);
        }
        content.truncate(size);
        Ok(content)
    }

    fn pieces(&self, inode: &Inode) -> io::Result<Runs> {
        let mut pieces = Pieced {
            ext: self,
            all: Runs::default(),
            next: 0,
            blocks: inode.size.div_ceil(self.block),
        };
        let start = &inode.raw[40..100];
        if inode.flags & HAS_EXTENTS != 0 {
            pieces.extents(start, 6)?;
        } else {
            for index in 0..15 {
                if pieces.next >= pieces.blocks {
                    break;
                }
                let place = u32_at(start, 4 * index);
                pieces.listed(place.into(), index.saturating_sub(11) as u32)?;
            }
        }
        // What isn't mentioned at the end is a hole like any other.
        let blocks = pieces.blocks;
        pieces.hole(blocks)?;
        Ok(pieces.all)
    }

    /// Where a link leads. A short path stands where the places of blocks would be.
    fn target(&self, inode: &Inode) -> io::Result<Vec<u8>> {
        if inode.size < 60 && inode.flags & (HAS_EXTENTS | HAS_INLINE) == 0 {
            return Ok(inode.raw[40..40 + inode.size as usize].to_vec());
        }
        self.meter.pay(inode.size as usize)?;
        let mut to = Vec::new();
        self.content(inode)?.take(inode.size).read_to_end(&mut to)?;
        Ok(to)
    }

    fn content(&self, inode: &Inode) -> io::Result<Box<dyn Read + '_>> {
        if inode.flags & HAS_INLINE != 0 {
            // Linux reads zeros where the inode has less than the size says.
            let content = self.inline(inode)?;
            let rest = inode.size - content.len() as u64;
            let content = io::Cursor::new(content).chain(io::repeat(0).take(rest));
            return Ok(Box::new(content));
        }
        let pieces = self.pieces(inode)?;
        Ok(Box::new(Pieces::new(self.disk, pieces, inode.size)))
    }
}

struct Pieced<'a, 'b> {
    ext: &'a Ext<'b>,
    all: Runs,
    /// The block of the file that comes next, and how many it has.
    next: u64,
    blocks: u64,
}

impl Pieced<'_, '_> {
    fn hole(&mut self, until: u64) -> io::Result<()> {
        if until > self.next {
            let size = self.ext.at(until - self.next)?;
            self.all.add(None, size)?;
            self.next = until;
        }
        Ok(())
    }

    fn extents(&mut self, node: &[u8], most: u16) -> io::Result<()> {
        let (count, depth) = (u16_at(node, 2), u16_at(node, 6));
        if u16_at(node, 0) != 0xf30a || depth >= most {
            return Err(damaged());
        }
        for index in 1..=usize::from(count) {
            self.ext.meter.pay(64)?;
            let entry = node.get(12 * index..12 * index + 12).ok_or_else(damaged)?;
            if depth > 0 {
                let place = u64::from(u32_at(entry, 4)) | u64::from(u16_at(entry, 8)) << 32;
                let at = self.ext.at(place)?;
                let below = bytes(self.ext.disk, at, self.ext.block, &self.ext.meter)?;
                self.extents(&below, depth)?;
                continue;
            }
            let (first, length) = (u64::from(u32_at(entry, 0)), u16_at(entry, 4));
            // They are in order, and one that isn't leads back into the file.
            if first < self.next {
                return Err(damaged());
            }
            self.hole(first)?;
            let place = u64::from(u32_at(entry, 8)) | u64::from(u16_at(entry, 6)) << 32;
            // Above this it was set aside and never written, and reads as zeros.
            let (place, length) = match length {
                0..=0x8000 => (Some(self.ext.at(place)?), length),
                _ => (None, length - 0x8000),
            };
            let size = u64::from(length) * self.ext.block;
            self.all.add(place, size)?;
            self.next += u64::from(length);
        }
        Ok(())
    }

    /// The older way: lists of blocks, in lists of lists.
    fn listed(&mut self, place: u64, depth: u32) -> io::Result<()> {
        self.ext.meter.pay(16)?;
        if self.next >= self.blocks {
            return Ok(());
        }
        let each = self.ext.block / 4;
        if place == 0 {
            let covers = each.checked_pow(depth).ok_or_else(damaged)?;
            return self.hole(self.next.saturating_add(covers).min(self.blocks));
        }
        let at = self.ext.at(place)?;
        if depth == 0 {
            self.next += 1;
            return self.all.add(Some(at), self.ext.block);
        }
        let list = bytes(self.ext.disk, at, self.ext.block, &self.ext.meter)?;
        for entry in list.as_chunks().0 {
            self.listed(u32::from_le_bytes(*entry).into(), depth - 1)?;
        }
        Ok(())
    }
}

impl Tree for Ext<'_> {
    type Place = u32;

    fn list(&mut self, folder: &u32) -> io::Result<Vec<(String, Node<u32>)>> {
        let inode = self.inode(*folder)?;
        let mut content = Vec::new();
        if inode.size > MAX_FOLDER {
            return Err(damaged());
        }
        self.meter.pay(inode.size as usize)?;
        self.content(&inode)?.read_to_end(&mut content)?;
        let mut entries = Vec::new();
        if self.has_more(&inode) {
            tree::add(&mut entries, String::new(), Node::Besides(*folder))?;
        }
        let is_inline = inode.flags & HAS_INLINE != 0;
        // An entry never goes from one block into the next.
        let blocks: Vec<&[u8]> = match is_inline {
            false => content.chunks(self.block as usize).collect(),
            // The first four bytes are the number of the folder above, and what is
            // in the attribute begins anew.
            true => {
                let (first, second) = content.split_at(content.len().min(60));
                vec![first.get(4..).unwrap_or_default(), second]
            }
        };
        for block in blocks {
            let mut rest = block;
            while rest.len() >= 8 {
                let number = u32_at(rest, 0);
                let length = usize::from(u16_at(rest, 4));
                let entry = rest.get(..length.max(8)).ok_or_else(damaged)?;
                if length < 8 {
                    return Err(damaged());
                }
                rest = &rest[length..];
                if number == 0 {
                    continue;
                }
                self.meter.pay(tree::LISTED)?;
                let name = entry.get(8..8 + usize::from(entry[6]));
                let name = name.ok_or_else(damaged)?;
                if name == b"." || name == b".." {
                    continue;
                }
                let name = String::from_utf8_lossy(name).into_owned();
                let inode = self.inode(number);
                // A folder says itself what it has.
                let has_more = |inode: &Inode| inode.mode() != 0x4000 && self.has_more(inode);
                if inode.as_ref().is_ok_and(has_more) {
                    tree::add(&mut entries, name.clone(), Node::Besides(number))?;
                }
                let node = match inode {
                    Err(_) => Node::Unread(tree::BROKEN),
                    Ok(inode) if inode.flags & ENCRYPTED != 0 => Node::Unread("is encrypted"),
                    Ok(inode) => match inode.mode() {
                        0x4000 => Node::Folder(number.into(), number),
                        0x8000 => Node::File(number),
                        0xa000 if inode.size > MAX_LINK => Node::File(number),
                        0xa000 => match self.target(&inode) {
                            Ok(to) => Node::Link(to),
                            Err(_) => Node::Unread(tree::BROKEN),
                        },
                        0x1000 | 0x2000 | 0x6000 | 0xc000 => Node::Nothing,
                        _ => Node::Unread(tree::BROKEN),
                    },
                };
                tree::add(&mut entries, name, node)?;
            }
        }
        Ok(entries)
    }

    fn besides(&mut self, file: &u32) -> io::Result<Vec<(String, Node<u32>)>> {
        let inode = self.inode(*file)?;
        let mut all = Vec::new();
        if inode.flags & HAS_VERITY != 0 {
            all.push(("fs-verity".to_owned(), Node::Unread(VERITY)));
        }
        let Ok(values) = self.attributes(&inode) else {
            all.push((String::new(), Node::Unread(tree::BROKEN)));
            return Ok(all);
        };
        for (name, value) in values.into_iter().filter(|(name, _)| name != DATA) {
            let value = super::attribute(&name, value);
            all.push((name, value));
        }
        Ok(all)
    }

    fn open<'a>(&'a mut self, file: &u32) -> io::Result<Box<dyn Read + 'a>> {
        let inode = self.inode(*file)?;
        self.content(&inode)
    }
}
