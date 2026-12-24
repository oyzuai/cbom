//! The disks of virtual machines, in the forms of QEMU (qcow2), VMware (vmdk),
//! VirtualBox (vdi) and Microsoft (vhd, vhdx). Each keeps only the pieces that were ever written.

use super::{
    damaged,
    disk::{array, bytes, has, u16_at, u32_at, u64_at, Disk, Part},
    dmg, Meter, Out,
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

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Qemu,
    Vmware,
    VirtualBox,
    Fixed,
    Dynamic,
    New,
    Mac,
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
    } else if dmg::is_dmg(disk) {
        Some(Kind::Mac)
    } else {
        None
    }
}

pub fn read(kind: Kind, disk: &dyn Disk, out: &mut dyn Out) -> io::Result<()> {
    let done = show(kind, disk, out);
    if let Some(start) = zip_behind(disk, &out.meter())? {
        super::behind(disk, start, out)?;
    }
    done
}

fn show(kind: Kind, disk: &dyn Disk, out: &mut dyn Out) -> io::Result<()> {
    let opened = match kind {
        Kind::Fixed => {
            out.disk("", &Part::new(disk, 0, disk.size() - 512));
            return Ok(());
        }
        Kind::Mac => return dmg::read(disk, out),
        Kind::Qemu => qemu(disk, out)?,
        Kind::Vmware => vmware(disk, out)?,
        Kind::VirtualBox => virtual_box(disk, out)?,
        Kind::New => new(disk, out)?,
        Kind::Dynamic => dynamic(disk, out)?,
    };
    match opened {
        Ok(pieces) => out.disk("", &pieces),
        Err(reason) => out.missed("(disk)", reason),
    }
    Ok(())
}

/// What nothing in the image points to is not looked at, but a zip that ends with the
/// file can be opened as it is, by those who look for one from its end.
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
const FORM: &str = "is a form of disk image that is not read yet";

enum Place {
    /// Never written, so zeros.
    Nowhere,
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
                Place::Nowhere => now.fill(0),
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
            Place::Nowhere => self.piece - at % self.piece,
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

fn qemu<'a>(disk: &'a dyn Disk, out: &mut dyn Out) -> Opened<'a> {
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
    let (size, piece) = (big64(&head, 24), 1 << bits);
    let (count, first) = (u64::from(big32(&head, 36)), big64(&head, 40));
    if count * 8 > MAX_TABLE {
        return Err(damaged());
    }
    out.hold(count * 8 + KEPT as u64 * 2 * piece)?;
    let first = bytes(disk, first, count * 8, &out.meter())?;
    let each = piece / 8;
    let find = move |pieces: &Pieces, index: u64| {
        let at = usize::try_from(index / each).map_err(|_| damaged())?;
        let table = big64(first.get(8 * at..).ok_or_else(damaged)?, 0) & 0x00ff_ffff_ffff_fe00;
        if table == 0 {
            return Ok(Place::Nowhere);
        }
        let table = pieces.table(table, piece)?;
        let entry = big64(&table, 8 * (index % each) as usize);
        if entry >> 62 & 1 == 0 {
            let at = entry & 0x00ff_ffff_ffff_fe00;
            // The last bit says that it reads as zeros.
            return Ok(match at == 0 || version == 3 && entry & 1 == 1 {
                true => Place::Nowhere,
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

fn vmware<'a>(disk: &'a dyn Disk, out: &mut dyn Out) -> Opened<'a> {
    let mut head: [u8; 512] = array(disk, 0)?;
    // One that was written in one go has its table at the end, and says so there.
    if u64_at(&head, 56) == u64::MAX {
        let at = disk.size().checked_sub(1024).ok_or_else(damaged)?;
        head = array(disk, at)?;
        if !head.starts_with(b"KDMV") {
            return Err(damaged());
        }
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
    if text.0 != 0 && text.1 <= 256 {
        let at = text.0.checked_mul(512).ok_or_else(damaged)?;
        let about = bytes(disk, at, text.1 * 512, &out.meter())?;
        let about = String::from_utf8_lossy(&about);
        let parent = about.split("parentCID=").nth(1);
        if parent.is_some_and(|parent| !parent.starts_with("ffffffff")) {
            return Ok(Err(BASED));
        }
    }
    let size = sectors.checked_mul(512).ok_or_else(damaged)?;
    let tables = sectors.div_ceil(grain * each) * 4;
    if size > MAX_SIZE || tables > MAX_TABLE {
        return Err(damaged());
    }
    out.hold(tables + KEPT as u64 * (4 * each + 512 * grain))?;
    let first = u64_at(&head, 56).checked_mul(512).ok_or_else(damaged)?;
    let first = bytes(disk, first, tables, &out.meter())?;
    let find = move |pieces: &Pieces, index: u64| {
        let table = u64::from(u32_at(&first, 4 * (index / each) as usize));
        if table == 0 {
            return Ok(Place::Nowhere);
        }
        let table = pieces.table(table * 512, 4 * each)?;
        let at = u64::from(u32_at(&table, 4 * (index % each) as usize)) * 512;
        Ok(match at {
            // The second one stands for zeros that were written.
            0 | 512 => Place::Nowhere,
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

fn virtual_box<'a>(disk: &'a dyn Disk, out: &mut dyn Out) -> Opened<'a> {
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
    let table = bytes(disk, table, count, &out.meter())?;
    let find = move |_: &Pieces, index: u64| {
        let entry = usize::try_from(index)
            .ok()
            .and_then(|at| table.get(4 * at..));
        let entry = u32_at(entry.ok_or_else(damaged)?, 0);
        Ok(match entry {
            // Never written, and thrown away.
            u32::MAX | 0xffff_fffe => Place::Nowhere,
            _ => Place::Plain(start + u64::from(entry) * piece),
        })
    };
    Pieces::new(disk, out, (size, piece), Box::new(find)).map(Ok)
}

fn dynamic<'a>(disk: &'a dyn Disk, out: &mut dyn Out) -> Opened<'a> {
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
    let table = bytes(disk, big64(&head, 16), count, &out.meter())?;
    // Which of its sectors were written stands before each. The others are zeros.
    let written = (piece / 512 / 8).next_multiple_of(512);
    let find = move |_: &Pieces, index: u64| {
        let entry = usize::try_from(index)
            .ok()
            .and_then(|at| table.get(4 * at..));
        Ok(match entry.map(|entry| big32(entry, 0)) {
            None | Some(u32::MAX) => Place::Nowhere,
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

fn new<'a>(disk: &'a dyn Disk, out: &mut dyn Out) -> Opened<'a> {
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
            0..=3 => Ok(Place::Nowhere),
            6 => Ok(Place::Plain(entry >> 20 << 20)),
            _ => Err(damaged()),
        }
    };
    Pieces::new(disk, out, (size, piece), Box::new(find)).map(Ok)
}
