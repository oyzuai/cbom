//! The disks of virtual machines, in the forms of QEMU (qcow2), VMware (vmdk),
//! VirtualBox (vdi) and Microsoft (vhd, vhdx). Each keeps only the pieces that were ever written.

use super::{
    damaged,
    disk::{self, array, bytes, has, u16_at, u32_at, u64_at, Disk, Part, Runs},
    Meter, Out,
};
use std::{
    cell::RefCell,
    collections::HashMap,
    io::{self, Read},
    rc::Rc,
};

/// Unpacked pieces, and parts of the tables, that are kept.
const KEPT: usize = 32;
/// Of a disk that is read, however little of it is there.
const MAX_SIZE: u64 = 1 << 46;
const MAX_TABLE: u64 = 64 << 20;
/// Of the text about a disk.
const MAX_TEXT: u64 = 1 << 20;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Qemu,
    Vmware,
    VirtualBox,
    Fixed,
    Dynamic,
    New,
}

pub fn kind(disk: &dyn Disk) -> Option<Kind> {
    let last = disk.size().checked_sub(512);
    if has(disk, 0, b"QFI\xfb") {
        Some(Kind::Qemu)
    } else if has(disk, 0, b"KDMV") {
        Some(Kind::Vmware)
    } else if has(disk, 64, b"\x7f\x10\xda\xbe") {
        Some(Kind::VirtualBox)
    } else if has(disk, 0, b"vhdxfile") {
        Some(Kind::New)
    } else if has(disk, 0, b"conectix") {
        Some(Kind::Dynamic)
    } else if last.is_some_and(|at| has(disk, at, b"conectix")) {
        Some(Kind::Fixed)
    } else {
        None
    }
}

pub fn read(kind: Kind, disk: &dyn Disk, out: &mut dyn Out) -> io::Result<()> {
    if kind == Kind::Fixed {
        out.disk("", &Part::new(disk, 0, disk.size() - 512));
        return Ok(());
    }
    let mut used = Used::new(disk.size(), out)?;
    let shown = show(kind, disk, &mut used, out);
    if let Some(start) = zip_behind(disk, &out.meter())? {
        super::behind(disk, start, out)?;
        used.mark(start, disk.size() - start, &out.meter())?;
    }
    // Where the tables can't be read, nobody knows what they leave out.
    match shown? {
        true => used.rest(disk, out),
        false => Ok(()),
    }
}

/// `false` if it can't be read.
fn show(kind: Kind, disk: &dyn Disk, used: &mut Used, out: &mut dyn Out) -> io::Result<bool> {
    let opened = match kind {
        Kind::Qemu => qemu(disk, used, out)?,
        Kind::Vmware => vmware(disk, used, out)?,
        Kind::VirtualBox => virtual_box(disk, used, out)?,
        Kind::New => new(disk, used, out)?,
        Kind::Dynamic | Kind::Fixed => dynamic(disk, used, out)?,
    };
    let pieces = match opened {
        Ok(pieces) => pieces,
        Err(reason) => {
            out.missed("(disk)", reason);
            return Ok(false);
        }
    };
    out.disk("", &pieces);
    pieces.mark(used)?;
    if kind == Kind::Qemu {
        snapshots(disk, used, out)?;
    }
    Ok(true)
}

/// Which parts of the file something in it points to, in sectors.
struct Used {
    sectors: Vec<u64>,
    size: u64,
}

impl Used {
    const SECTOR: u64 = 512;

    fn new(size: u64, out: &mut dyn Out) -> io::Result<Self> {
        let words = size.div_ceil(Self::SECTOR).div_ceil(64);
        out.hold(8 * words + Runs::MEMORY)?;
        out.pay(words as usize)?;
        let sectors = vec![0; words as usize];
        Ok(Self { sectors, size })
    }

    fn mark(&mut self, at: u64, size: u64, meter: &Meter) -> io::Result<()> {
        let end = at.saturating_add(size).min(self.size);
        let (mut at, end) = (at / Self::SECTOR, end.div_ceil(Self::SECTOR));
        meter.pay((end.saturating_sub(at) / 64) as usize + 16)?;
        while at < end {
            let count = (64 - at % 64).min(end - at);
            self.sectors[(at / 64) as usize] |= u64::MAX >> (64 - count) << (at % 64);
            at += count;
        }
        Ok(())
    }

    /// The first sector from here on that is marked, or that isn't.
    fn next(&self, at: u64, is_marked: bool) -> u64 {
        let mut at = at;
        while let Some(word) = self.sectors.get((at / 64) as usize) {
            let word = if is_marked { *word } else { !*word };
            let word = word >> (at % 64);
            if word != 0 {
                return at + u64::from(word.trailing_zeros());
            }
            at = (at / 64 + 1) * 64;
        }
        u64::MAX
    }

    /// Show what nothing points to: what stands behind the end, and what is left of
    /// something that was deleted or hidden.
    fn rest(&self, disk: &dyn Disk, out: &mut dyn Out) -> io::Result<()> {
        let meter = out.meter();
        meter.pay(self.sectors.len())?;
        let mut between = Runs::default();
        let mut at = self.next(0, false);
        while at.saturating_mul(Self::SECTOR) < self.size {
            let mut start = at * Self::SECTOR;
            let end = self.next(at, true);
            if end == u64::MAX {
                // This kind says at its end again what it is.
                if has(disk, start, b"conectix") {
                    start += Self::SECTOR;
                }
                super::behind(disk, start, out)?;
                break;
            }
            let gap = Part::new(disk, start, (end - at) * Self::SECTOR);
            meter.pay(64)?;
            if super::has_content(&gap, 0, &meter)? {
                between.add(Some(start), gap.size())?;
            }
            at = self.next(end, false);
        }
        let size = between.size();
        if size > 0 {
            out.file("(unused)", &mut disk::Pieces::new(disk, between, size));
        }
        Ok(())
    }
}

/// A zip that ends with the file can be opened as it is, by those who look for one from
/// its end.
fn zip_behind(disk: &dyn Disk, meter: &Meter) -> io::Result<Option<u64>> {
    let size = disk.size().min(22 + u64::from(u16::MAX));
    let start = disk.size() - size;
    let last = bytes(disk, start, size, meter)?;
    let mut ends = last.windows(22).enumerate().rev();
    let end = ends.find(|(at, end)| {
        end.starts_with(b"PK\x05\x06") && at + 22 + usize::from(u16_at(end, 20)) == last.len()
    });
    Ok(end.map(|(at, end)| {
        let before = u64::from(u32_at(end, 12)) + u64::from(u32_at(end, 16));
        // One whose places count from the start of all of this.
        (start + at as u64).saturating_sub(before)
    }))
}

const BASED: &str = "is only what changed since another image, which is not here";
const LOCKED: &str = "is encrypted";
const PARTIAL: &str = "is only in part in this file";
const FORM: &str = "is a form of disk image that is not read yet";

enum Place {
    /// Never written, so zeros, and so are the ones behind it, up to this many.
    Nowhere(u64),
    Plain(u64),
    Packed {
        at: u64,
        size: u64,
        how: Packing,
    },
}

#[derive(Clone, Copy)]
enum Packing {
    Deflate,
    Zstandard,
    /// With a head of its own before it.
    Grain,
}

type Find<'a> = Box<dyn Fn(&Pieces, u64) -> io::Result<Place> + 'a>;

/// A disk of pieces of the same size.
struct Pieces<'a> {
    disk: &'a dyn Disk,
    meter: Meter,
    size: u64,
    piece: u64,
    find: Find<'a>,
    kept: RefCell<HashMap<u64, Rc<Vec<u8>>>>,
    tables: RefCell<HashMap<u64, Rc<Vec<u8>>>>,
}

impl<'a> Pieces<'a> {
    fn new(
        disk: &'a dyn Disk,
        out: &mut dyn Out,
        (size, piece): (u64, u64),
        find: Find<'a>,
    ) -> io::Result<Self> {
        if size > MAX_SIZE || !(512..=256 << 20).contains(&piece) {
            return Err(damaged());
        }
        Ok(Self {
            disk,
            meter: out.meter(),
            size,
            piece,
            find,
            kept: RefCell::default(),
            tables: RefCell::default(),
        })
    }

    /// Where all of them are.
    fn mark(&self, used: &mut Used) -> io::Result<()> {
        let mut index = 0;
        while index < self.size.div_ceil(self.piece) {
            self.meter.pay(64)?;
            match (self.find)(self, index)? {
                Place::Nowhere(count) => {
                    index += count.max(1);
                    continue;
                }
                Place::Plain(at) => used.mark(at, self.piece, &self.meter)?,
                Place::Packed { at, size, how } => {
                    let size = match how {
                        Packing::Grain => {
                            12 + u64::from(u32::from_le_bytes(array(self.disk, at + 8)?))
                        }
                        _ => size,
                    };
                    used.mark(at, size, &self.meter)?;
                }
            }
            index += 1;
        }
        Ok(())
    }

    /// Part of a table, which is read again for each piece.
    fn table(&self, at: u64, size: u64) -> io::Result<Rc<Vec<u8>>> {
        if let Some(known) = self.tables.borrow().get(&at) {
            return Ok(known.clone());
        }
        let table = Rc::new(bytes(self.disk, at, size, &self.meter)?);
        let mut tables = self.tables.borrow_mut();
        if tables.len() >= KEPT {
            tables.clear();
        }
        tables.insert(at, table.clone());
        Ok(table)
    }

    fn unpacked(
        &self,
        index: u64,
        (at, size): (u64, u64),
        how: Packing,
    ) -> io::Result<Rc<Vec<u8>>> {
        if let Some(known) = self.kept.borrow().get(&at) {
            return Ok(known.clone());
        }
        if self.piece > 4 << 20 {
            return Err(damaged());
        }
        self.meter.pay(2 * self.piece as usize)?;
        let (at_data, size) = match how {
            Packing::Grain => (
                at + 12,
                u32::from_le_bytes(array(self.disk, at + 8)?).into(),
            ),
            _ => (at, size.min(self.disk.size().saturating_sub(at))),
        };
        if size > 2 * self.piece + 512 {
            return Err(damaged());
        }
        let packed = bytes(self.disk, at_data, size, &self.meter)?;
        let mut piece = Vec::new();
        let mut take = |input: &mut dyn Read| input.take(self.piece).read_to_end(&mut piece);
        match how {
            Packing::Deflate => take(&mut flate2::read::DeflateDecoder::new(&packed[..])),
            Packing::Grain => take(&mut flate2::read::ZlibDecoder::new(&packed[..])),
            // What stands behind it in its last sector isn't part of it.
            Packing::Zstandard => {
                let decoder = ruzstd::decoding::StreamingDecoder::new(&packed[..]);
                take(&mut decoder.map_err(|_| damaged())?)
            }
        }?;
        // The last one can end with the disk.
        if (piece.len() as u64) < self.piece.min(self.size - index * self.piece) {
            return Err(damaged());
        }
        piece.resize(self.piece as usize, 0);
        let piece = Rc::new(piece);
        let mut kept = self.kept.borrow_mut();
        if kept.len() >= KEPT {
            kept.clear();
        }
        kept.insert(at, piece.clone());
        Ok(piece)
    }
}

impl Disk for Pieces<'_> {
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
            let (index, from) = (at / self.piece, at % self.piece);
            let count = (self.piece - from).min(into.len() as u64);
            let (now, rest) = into.split_at_mut(count as usize);
            match (self.find)(self, index)? {
                Place::Nowhere(_) => now.fill(0),
                Place::Plain(place) => {
                    let place = place.checked_add(from).ok_or_else(damaged)?;
                    // The last one can end where the file does.
                    let there = self.disk.size().saturating_sub(place).min(count) as usize;
                    self.disk.read_at(place, &mut now[..there])?;
                    now[there..].fill(0);
                }
                Place::Packed { at, size, how } => {
                    let piece = self.unpacked(index, (at, size), how)?;
                    let from = from as usize;
                    now.copy_from_slice(&piece[from..from + now.len()]);
                }
            }
            at += count;
            into = rest;
        }
        Ok(())
    }

    fn hole(&self, at: u64) -> io::Result<u64> {
        self.meter.pay(64)?;
        Ok(match (self.find)(self, at / self.piece)? {
            Place::Nowhere(count) => count.max(1).saturating_mul(self.piece) - at % self.piece,
            _ => 0,
        })
    }
}

type Opened<'a> = io::Result<Result<Pieces<'a>, &'static str>>;

fn big32(bytes: &[u8], at: usize) -> u32 {
    u32_at(bytes, at).swap_bytes()
}

fn big64(bytes: &[u8], at: usize) -> u64 {
    u64_at(bytes, at).swap_bytes()
}

/// What all disks in one image of QEMU have in common.
#[derive(Clone, Copy)]
struct Shape {
    version: u32,
    bits: u32,
    how: Packing,
}

impl Shape {
    fn of(disk: &dyn Disk) -> io::Result<Result<Self, &'static str>> {
        let head: [u8; 105] = array(disk, 0)?;
        let (version, bits) = (big32(&head, 4), big32(&head, 20));
        if !(9..=21).contains(&bits) {
            return Err(damaged());
        }
        if big64(&head, 8) != 0 {
            return Ok(Err(BASED));
        }
        if big32(&head, 32) != 0 {
            return Ok(Err(LOCKED));
        }
        let mut how = Packing::Deflate;
        match version {
            2 => {}
            3 => {
                let form = big64(&head, 72);
                // Dirty, damaged, another way to compress, and nothing else.
                if form & !0b1011 != 0 {
                    return Ok(Err(FORM));
                }
                if form & 8 != 0 {
                    how = match head[104] {
                        0 => Packing::Deflate,
                        1 => Packing::Zstandard,
                        _ => return Ok(Err(FORM)),
                    };
                }
            }
            _ => return Ok(Err(FORM)),
        }
        Ok(Ok(Self { version, bits, how }))
    }
}

fn qemu<'a>(disk: &'a dyn Disk, used: &mut Used, out: &mut dyn Out) -> Opened<'a> {
    let shape = match Shape::of(disk)? {
        Ok(shape) => shape,
        Err(reason) => return Ok(Err(reason)),
    };
    let head: [u8; 64] = array(disk, 0)?;
    let piece = 1 << shape.bits;
    out.hold(KEPT as u64 * 2 * piece)?;
    // The first piece, and how often each piece is in use.
    let meter = out.meter();
    used.mark(0, piece, &meter)?;
    let counts = (big64(&head, 48), u64::from(big32(&head, 56)) * piece);
    if counts.1 > MAX_TABLE {
        return Err(damaged());
    }
    used.mark(counts.0, counts.1, &meter)?;
    for entry in bytes(disk, counts.0, counts.1, &meter)?.as_chunks::<8>().0 {
        match u64::from_be_bytes(*entry) & !0x1ff {
            0 => {}
            at => used.mark(at, piece, &meter)?,
        }
    }
    let first = (big64(&head, 40), u64::from(big32(&head, 36)));
    mapped(disk, shape, (big64(&head, 24), first), used, out)
}

/// A disk by its first table, of which there is one for each snapshot too.
fn mapped<'a>(
    disk: &'a dyn Disk,
    shape: Shape,
    (size, (first, count)): (u64, (u64, u64)),
    used: &mut Used,
    out: &mut dyn Out,
) -> Opened<'a> {
    let Shape { version, bits, how } = shape;
    let piece = 1 << bits;
    if count * 8 > MAX_TABLE {
        return Err(damaged());
    }
    out.hold(count * 8)?;
    let meter = out.meter();
    used.mark(first, count * 8, &meter)?;
    let first = bytes(disk, first, count * 8, &meter)?;
    for entry in first.as_chunks::<8>().0 {
        match u64::from_be_bytes(*entry) & 0x00ff_ffff_ffff_fe00 {
            0 => {}
            at => used.mark(at, piece, &meter)?,
        }
    }
    let each = piece / 8;
    let find = move |pieces: &Pieces, index: u64| {
        let at = usize::try_from(index / each).map_err(|_| damaged())?;
        let table = big64(first.get(8 * at..).ok_or_else(damaged)?, 0) & 0x00ff_ffff_ffff_fe00;
        if table == 0 {
            return Ok(Place::Nowhere(each - index % each));
        }
        let table = pieces.table(table, piece)?;
        let entry = big64(&table, 8 * (index % each) as usize);
        if entry >> 62 & 1 == 0 {
            let at = entry & 0x00ff_ffff_ffff_fe00;
            // The last bit says that it reads as zeros.
            return Ok(match at == 0 || version == 3 && entry & 1 == 1 {
                true => Place::Nowhere(1),
                false => Place::Plain(at),
            });
        }
        let shift = 62 - (bits - 8);
        let at = entry & ((1 << shift) - 1);
        let sectors = (entry & 0x3fff_ffff_ffff_ffff) >> shift;
        Ok(Place::Packed {
            at,
            size: (sectors + 1) * 512 - at % 512,
            how,
        })
    };
    Pieces::new(disk, out, (size, piece), Box::new(find)).map(Ok)
}

/// The disk as it was at other times. One can go back to each of them.
fn snapshots(disk: &dyn Disk, used: &mut Used, out: &mut dyn Out) -> io::Result<()> {
    const MOST: u32 = 1024;
    let (head, shape) = (array::<105>(disk, 0)?, Shape::of(disk)?);
    let (Ok(shape), count) = (shape, big32(&head, 60)) else {
        return Ok(());
    };
    if count > MOST {
        out.missed("(snapshots)", "are more than are read");
        return Ok(());
    }
    let meter = out.meter();
    let mut at = big64(&head, 64);
    for index in 1..=count {
        let head: [u8; 40] = array(disk, at)?;
        let [id, name] = [12, 14].map(|at| u64::from(u16_at(&head, at).swap_bytes()));
        let more = u64::from(big32(&head, 36));
        let length = 40 + more + id + name;
        used.mark(at, length, &meter)?;
        let more = bytes(disk, at + 40, more.min(16), &meter)?;
        let memory = big64(&more, 0).max(big32(&head, 32).into());
        // Before the third version it could not have another size.
        let size = match more.len() {
            16 => big64(&more, 8),
            _ => big64(&array::<105>(disk, 0)?, 24),
        };
        let name = format!("(snapshot {index})");
        if memory > 0 {
            let reason = "has the memory of the machine, which is not read yet";
            out.missed(&name, reason);
        }
        let first = (big64(&head, 0), u64::from(big32(&head, 8)));
        match mapped(disk, shape, (size, first), used, out) {
            Ok(Ok(pieces)) => {
                out.disk(&name, &pieces);
                pieces.mark(used)?;
            }
            Ok(Err(reason)) => out.missed(&name, reason),
            Err(error) => {
                meter.pay(1).map_err(|_| error)?;
                out.missed(&name, super::tree::BROKEN);
            }
        }
        at = at
            .checked_add(length)
            .ok_or_else(damaged)?
            .next_multiple_of(8);
    }
    Ok(())
}

/// Whether the text about a disk says that it is all in this file, and if not, what it
/// lacks. Every line counts, also one that is only a remark: not everyone who reads it
/// passes over those.
fn about(text: &[u8], sectors: u64) -> Option<&'static str> {
    let text = String::from_utf8_lossy(text);
    // Some look for these anywhere, and not only where a line begins.
    let lower = text.to_ascii_lowercase();
    let is_based = |after: &str| {
        let value = after.trim_start().strip_prefix('=').unwrap_or_default();
        !value.trim_start().starts_with("ffffffff")
    };
    if lower.contains("parentfilenamehint") || lower.split("parentcid").skip(1).any(is_based) {
        return Some(BASED);
    }
    let mut extents = 0;
    let mut covered = 0_u64;
    let mut is_elsewhere = false;
    for line in text.split(['\n', '\r', '\0']) {
        let line = line.trim_start_matches(['#', ' ', '\t']);
        let mut words = line.split_whitespace();
        let access = words.next().unwrap_or_default();
        if ["RW", "RDONLY", "NOACCESS"].contains(&access) {
            let size = words.next().and_then(|size| size.parse::<u64>().ok());
            covered = covered.saturating_add(size.unwrap_or(u64::MAX));
            extents += 1;
            is_elsewhere |= words.next() != Some("SPARSE");
        }
    }
    (extents > 1 || is_elsewhere || covered > sectors).then_some(PARTIAL)
}

fn vmware<'a>(disk: &'a dyn Disk, used: &mut Used, out: &mut dyn Out) -> Opened<'a> {
    let meter = out.meter();
    let mut head: [u8; 512] = array(disk, 0)?;
    used.mark(0, 512, &meter)?;
    // One that was written in one go has its table at the end, and says so there.
    if u64_at(&head, 56) == u64::MAX {
        let at = disk.size().checked_sub(1024).ok_or_else(damaged)?;
        head = array(disk, at)?;
        if !head.starts_with(b"KDMV") {
            return Err(damaged());
        }
        // Between two marks.
        used.mark(at - 512, 3 * 512, &meter)?;
    }
    let form = u32_at(&head, 8);
    let is_packed = form & (1 << 16) != 0;
    if is_packed && u16_at(&head, 77) != 1 || !matches!(u32_at(&head, 4), 1..=3) {
        return Ok(Err(FORM));
    }
    let (sectors, grain) = (u64_at(&head, 12), u64_at(&head, 20));
    let each = u64::from(u32_at(&head, 44));
    if !grain.is_power_of_two() || grain > 1 << 13 || each == 0 || each > 1 << 16 {
        return Err(damaged());
    }
    // It is described in text, which names another image if it is based on one.
    let text = (u64_at(&head, 28), u64_at(&head, 36));
    if text.0 != 0 {
        let at = text.0.checked_mul(512).ok_or_else(damaged)?;
        if text.1 > MAX_TEXT / 512 {
            return Ok(Err("is described at such length that it is not read"));
        }
        let text = bytes(disk, at, text.1 * 512, &meter)?;
        used.mark(at, text.len() as u64, &meter)?;
        match about(&text, sectors) {
            Some(PARTIAL) => out.missed("(disk)", PARTIAL),
            Some(reason) => return Ok(Err(reason)),
            None => {}
        }
    }
    let size = sectors.checked_mul(512).ok_or_else(damaged)?;
    let tables = sectors.div_ceil(grain * each) * 4;
    if size > MAX_SIZE || tables > MAX_TABLE {
        return Err(damaged());
    }
    out.hold(tables + KEPT as u64 * (4 * each + 512 * grain))?;
    // There can be a second one that says the same. Before each in a packed one is a
    // sector that says what comes.
    let before = if is_packed { 512 } else { 0 };
    let mut read = |place: u64| {
        let at = place.checked_mul(512).ok_or_else(damaged)?;
        let first = bytes(disk, at, tables, &meter)?;
        used.mark(at.saturating_sub(before), tables + before, &meter)?;
        for entry in first.as_chunks::<4>().0 {
            let at = u64::from(u32::from_le_bytes(*entry)) * 512;
            if at != 0 {
                used.mark(at.saturating_sub(before), 4 * each + before, &meter)?;
            }
        }
        io::Result::Ok(first)
    };
    let first = read(u64_at(&head, 56))?;
    if form & 2 != 0 {
        read(u64_at(&head, 48))?;
    }
    let find = move |pieces: &Pieces, index: u64| {
        let table = u64::from(u32_at(&first, 4 * (index / each) as usize));
        if table == 0 {
            return Ok(Place::Nowhere(each - index % each));
        }
        let table = pieces.table(table * 512, 4 * each)?;
        let at = u64::from(u32_at(&table, 4 * (index % each) as usize)) * 512;
        Ok(match at {
            // The second one stands for zeros that were written.
            0 | 512 => Place::Nowhere(1),
            _ if is_packed => Place::Packed {
                at,
                size: 0,
                how: Packing::Grain,
            },
            _ => Place::Plain(at),
        })
    };
    Pieces::new(disk, out, (size, 512 * grain), Box::new(find)).map(Ok)
}

fn virtual_box<'a>(disk: &'a dyn Disk, used: &mut Used, out: &mut dyn Out) -> Opened<'a> {
    let head: [u8; 388] = array(disk, 0)?;
    match (u16_at(&head, 70), u32_at(&head, 76)) {
        (1, 1 | 2) => {}
        (1, 3 | 4) => return Ok(Err(BASED)),
        _ => return Ok(Err(FORM)),
    }
    let (table, start) = (u32_at(&head, 340).into(), u64::from(u32_at(&head, 344)));
    let (size, piece) = (u64_at(&head, 368), u64::from(u32_at(&head, 376)));
    let count = u64::from(u32_at(&head, 384)) * 4;
    if count > MAX_TABLE || u32_at(&head, 380) != 0 {
        return Err(damaged());
    }
    out.hold(count)?;
    let meter = out.meter();
    used.mark(0, 512, &meter)?;
    used.mark(table, count, &meter)?;
    let table = bytes(disk, table, count, &meter)?;
    let find = move |_: &Pieces, index: u64| {
        let entry = usize::try_from(index)
            .ok()
            .and_then(|at| table.get(4 * at..));
        let entry = u32_at(entry.ok_or_else(damaged)?, 0);
        Ok(match entry {
            // Never written, and thrown away.
            u32::MAX | 0xffff_fffe => Place::Nowhere(1),
            _ => Place::Plain(start + u64::from(entry) * piece),
        })
    };
    Pieces::new(disk, out, (size, piece), Box::new(find)).map(Ok)
}

fn dynamic<'a>(disk: &'a dyn Disk, used: &mut Used, out: &mut dyn Out) -> Opened<'a> {
    let foot: [u8; 512] = array(disk, 0)?;
    match big32(&foot, 60) {
        3 => {}
        4 => return Ok(Err(BASED)),
        _ => return Ok(Err(FORM)),
    }
    let head: [u8; 1024] = array(disk, big64(&foot, 16))?;
    if !head.starts_with(b"cxsparse") {
        return Err(damaged());
    }
    let (size, piece) = (big64(&foot, 48), u64::from(big32(&head, 32)));
    let count = u64::from(big32(&head, 28)) * 4;
    if !piece.is_power_of_two() || piece < 4096 || count > MAX_TABLE {
        return Err(damaged());
    }
    out.hold(count)?;
    let meter = out.meter();
    for (at, size) in [
        (0, 512),
        (big64(&foot, 16), 1024),
        (big64(&head, 16), count),
    ] {
        used.mark(at, size, &meter)?;
    }
    let table = bytes(disk, big64(&head, 16), count, &meter)?;
    // Which of its sectors were written stands before each. The others are zeros.
    let written = (piece / 512 / 8).next_multiple_of(512);
    for entry in table.as_chunks::<4>().0 {
        match u32::from_be_bytes(*entry) {
            u32::MAX => {}
            sector => used.mark(u64::from(sector) * 512, written, &meter)?,
        }
    }
    let find = move |_: &Pieces, index: u64| {
        let entry = usize::try_from(index)
            .ok()
            .and_then(|at| table.get(4 * at..));
        Ok(match entry.map(|entry| big32(entry, 0)) {
            None | Some(u32::MAX) => Place::Nowhere(1),
            Some(sector) => Place::Plain(u64::from(sector) * 512 + written),
        })
    };
    Pieces::new(disk, out, (size, piece), Box::new(find)).map(Ok)
}

/// The numbers of what vhdx keeps, as they are written.
mod guid {
    pub const TABLE: [u8; 16] = [
        0x66, 0x77, 0xc2, 0x2d, 0x23, 0xf6, 0x00, 0x42, 0x9d, 0x64, 0x11, 0x5e, 0x9b, 0xfd, 0x4a,
        0x08,
    ];
    pub const ABOUT: [u8; 16] = [
        0x06, 0xa2, 0x7c, 0x8b, 0x90, 0x47, 0x9a, 0x4b, 0xb8, 0xfe, 0x57, 0x5f, 0x05, 0x0f, 0x88,
        0x6e,
    ];
    pub const PIECE: [u8; 16] = [
        0x37, 0x67, 0xa1, 0xca, 0x36, 0xfa, 0x43, 0x4d, 0xb3, 0xb6, 0x33, 0xf0, 0xaa, 0x44, 0xe7,
        0x6b,
    ];
    pub const SIZE: [u8; 16] = [
        0x24, 0x42, 0xa5, 0x2f, 0x1b, 0xcd, 0x76, 0x48, 0xb2, 0x11, 0x5d, 0xbe, 0xd8, 0x3b, 0xf4,
        0xb8,
    ];
    pub const SECTOR: [u8; 16] = [
        0x1d, 0xbf, 0x41, 0x81, 0x6f, 0xa9, 0x09, 0x47, 0xba, 0x47, 0xf2, 0x33, 0xa8, 0xfa, 0xab,
        0x5f,
    ];
}

fn new<'a>(disk: &'a dyn Disk, used: &mut Used, out: &mut dyn Out) -> Opened<'a> {
    let meter = out.meter();
    // Of the two heads the one with the higher number counts.
    let heads = [64 << 10, 128 << 10].map(|at| array::<80>(disk, at));
    let mut heads: Vec<_> = heads.into_iter().flatten().collect();
    heads.retain(|head| head.starts_with(b"head"));
    let head = heads.iter().max_by_key(|head| u64_at(*head, 8));
    let head = head.ok_or_else(damaged)?;
    if head[48..64] != [0; 16] {
        return Ok(Err("has changes that were not written to the disk yet"));
    }
    let regions = bytes(disk, 192 << 10, 64 << 10, &meter)?;
    if !regions.starts_with(b"regi") {
        return Err(damaged());
    }
    // Its name, both heads, both tables, and what was noted before it was written.
    let noted = (u64_at(head, 72), u64::from(u32_at(head, 68)));
    let heads = [(0, 520), (64 << 10, 4 << 10), (128 << 10, 4 << 10)];
    for (at, size) in heads.into_iter().chain([(192 << 10, 128 << 10), noted]) {
        used.mark(at, size, &meter)?;
    }
    for entry in regions[16..].as_chunks::<32>().0 {
        let known = [guid::TABLE, guid::ABOUT];
        if known.iter().any(|known| entry[..16] == *known) {
            used.mark(u64_at(entry, 16), u32_at(entry, 24).into(), &meter)?;
        } else if u32_at(entry, 28) & 1 != 0 && entry[..16] != [0; 16] {
            // Nobody may open it who doesn't know what this is.
            return Ok(Err(FORM));
        }
    }
    let region = |wanted: [u8; 16]| {
        let mut all = regions[16..].as_chunks::<32>().0.iter();
        let found = all.find(|entry| entry[..16] == wanted);
        let found = found.ok_or_else(damaged)?;
        io::Result::Ok((u64_at(found, 16), u64::from(u32_at(found, 24))))
    };
    let (about, _) = region(guid::ABOUT)?;
    let items = bytes(disk, about, 64 << 10, &meter)?;
    if !items.starts_with(b"metadata") {
        return Err(damaged());
    }
    let item = |wanted: [u8; 16]| {
        let mut all = items[32..].as_chunks::<32>().0.iter();
        let found = all.find(|entry| entry[..16] == wanted);
        let at = u64::from(u32_at(found.ok_or_else(damaged)?, 16));
        array::<8>(disk, about.checked_add(at).ok_or_else(damaged)?)
    };
    let piece = item(guid::PIECE)?;
    let sector = u32_at(&item(guid::SECTOR)?, 0);
    let size = u64::from_le_bytes(item(guid::SIZE)?);
    if u32_at(&piece, 4) & 2 != 0 {
        return Ok(Err(BASED));
    }
    let piece = u64::from(u32_at(&piece, 0));
    if !matches!(sector, 512 | 4096) || !piece.is_power_of_two() || piece < 1 << 20 {
        return Err(damaged());
    }
    // Between them the table has places for what an image that is based on another
    // would say of them.
    let ratio = (u64::from(sector) << 23) / piece;
    let (table, length) = region(guid::TABLE)?;
    if length > MAX_TABLE || ratio == 0 {
        return Err(damaged());
    }
    out.hold(length)?;
    let table = bytes(disk, table, length, &meter)?;
    let find = move |_: &Pieces, index: u64| {
        let at = usize::try_from(index + index / ratio).map_err(|_| damaged())?;
        let entry = u64_at(table.get(8 * at..).ok_or_else(damaged)?, 0);
        match entry & 7 {
            0..=3 => Ok(Place::Nowhere(1)),
            6 => Ok(Place::Plain(entry >> 20 << 20)),
            _ => Err(damaged()),
        }
    };
    Pieces::new(disk, out, (size, piece), Box::new(find)).map(Ok)
}
