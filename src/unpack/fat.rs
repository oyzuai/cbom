//! FAT, in its forms with 12, 16 and 32 bits: what machines start from.

use super::{
    damaged,
    disk::{array, bytes, u16_at, u32_at, Disk, Pieces, Runs},
    tree::{self, Node, Tree},
    Meter, Out,
};
use std::io::{self, Read};

/// A folder has no size, and Windows allows 2 MiB.
const MAX_FOLDER: u64 = 64 << 20;

struct Fat<'a> {
    disk: &'a dyn Disk,
    meter: Meter,
    /// Which cluster follows on which.
    table: Vec<u8>,
    bits: u32,
    cluster: u64,
    clusters: u32,
    data: u64,
    root: (u64, u64),
}

/// What is known of a folder or file: its first cluster, and the size of a file.
/// The first folder of the two older forms has a place of its own, and no cluster.
#[derive(Clone, Copy)]
pub struct Place {
    first: u32,
    size: u64,
}

struct Shape {
    sector: u64,
    cluster: u64,
    reserved: u64,
    tables: u64,
    root: u64,
    sectors: u64,
    table: u64,
}

fn shape(disk: &dyn Disk) -> Option<Shape> {
    let head: [u8; 512] = array(disk, 0).ok()?;
    let sector = u64::from(u16_at(&head, 11));
    let cluster = u64::from(head[13]);
    let either = |short: u16, long: u32| match short {
        0 => u64::from(long),
        short => short.into(),
    };
    let shape = Shape {
        sector,
        cluster,
        reserved: u16_at(&head, 14).into(),
        tables: head[16].into(),
        root: u16_at(&head, 17).into(),
        sectors: either(u16_at(&head, 19), u32_at(&head, 32)),
        table: either(u16_at(&head, 22), u32_at(&head, 36)),
    };
    let is_right = head[510..] == [0x55, 0xaa]
        && matches!(head[0], 0xeb | 0xe9)
        && matches!(sector, 512 | 1024 | 2048 | 4096)
        && cluster.is_power_of_two()
        && (1..=2).contains(&shape.tables)
        && head[21] >= 0xf0
        && shape.reserved > 0
        && shape.table > 0
        && shape.sectors > 0;
    is_right.then_some(shape)
}

pub fn is_fat(disk: &dyn Disk) -> bool {
    shape(disk).is_some()
}

pub fn read(disk: &dyn Disk, out: &mut dyn Out) -> io::Result<()> {
    let shape = shape(disk).ok_or_else(damaged)?;
    let start = (shape.reserved + shape.tables * shape.table) * shape.sector;
    let root = shape.root * 32;
    let data = start + root.next_multiple_of(shape.sector);
    let all = shape.sectors * shape.sector;
    let cluster = shape.cluster * shape.sector;
    let clusters = all.checked_sub(data).ok_or_else(damaged)? / cluster;
    let clusters = u32::try_from(clusters).map_err(|_| damaged())?;
    let bits = match clusters {
        0..4085 => 12,
        4085..65525 => 16,
        _ => 32,
    };
    let meter = out.meter();
    let size = (u64::from(clusters) + 2) * u64::from(bits);
    let size = size.div_ceil(8).min(shape.table * shape.sector);
    out.hold(size + Runs::MEMORY + MAX_FOLDER)?;
    let table = bytes(disk, shape.reserved * shape.sector, size, &meter)?;
    // It can say that it is larger than the disk it is on.
    let there = disk.size().saturating_sub(data).div_ceil(cluster);
    let clusters = u32::try_from(there).map_or(clusters, |there| there.min(clusters));
    let first = match bits {
        32 => u32_at(&array::<512>(disk, 0)?, 44),
        _ => 0,
    };
    let mut fat = Fat {
        disk,
        meter,
        table,
        bits,
        cluster,
        clusters,
        data,
        root: (start, root),
    };
    tree::walk(&mut fat, first.into(), Place { first, size: 0 }, out)?;
    super::behind(disk, all, out)
}

impl Fat<'_> {
    fn next(&self, cluster: u32) -> u32 {
        let at = cluster as usize;
        match self.bits {
            12 => {
                let pair = u16_at(&self.table, at + at / 2);
                u32::from(if at.is_multiple_of(2) {
                    pair & 0xfff
                } else {
                    pair >> 4
                })
            }
            16 => u16_at(&self.table, 2 * at).into(),
            _ => u32_at(&self.table, 4 * at) & 0x0fff_ffff,
        }
    }

    /// Everything from this cluster on, or as much as is needed.
    fn pieces(&self, first: u32, size: Option<u64>) -> io::Result<Runs> {
        let mut pieces = Runs::default();
        let (mut cluster, mut count) = (first, 0_u32);
        while size.is_none_or(|size| u64::from(count) * self.cluster < size) {
            // One that ends too early, or that leads back into itself.
            if !(2..self.clusters + 2).contains(&cluster) || count > self.clusters {
                return Err(damaged());
            }
            self.meter.pay(16)?;
            count += 1;
            let at = self.data + u64::from(cluster - 2) * self.cluster;
            pieces.add(Some(at), self.cluster)?;
            cluster = self.next(cluster);
            let last = match self.bits {
                12 => 0xff8,
                16 => 0xfff8,
                _ => 0x0fff_fff8,
            };
            if size.is_none() && cluster >= last {
                break;
            }
        }
        Ok(pieces)
    }
}

/// The name in eight and three letters, or the long one that stands before it.
fn name(entry: &[u8], long: &[u16]) -> String {
    if !long.is_empty() {
        let end = long.iter().position(|unit| *unit == 0);
        return String::from_utf16_lossy(&long[..end.unwrap_or(long.len())]);
    }
    let part = |bytes: &[u8]| {
        let text: String = bytes.iter().map(|byte| char::from(*byte)).collect();
        text.trim_end().to_owned()
    };
    let (start, end) = (part(&entry[..8]), part(&entry[8..11]));
    let lower = |text: String, bit: u8| match entry[12] & bit {
        0 => text,
        _ => text.to_ascii_lowercase(),
    };
    let (start, end) = (lower(start, 8), lower(end, 16));
    match end.is_empty() {
        true => start,
        false => format!("{start}.{end}"),
    }
}

impl Tree for Fat<'_> {
    type Place = Place;

    fn list(&mut self, folder: &Place) -> io::Result<Vec<(String, Node<Place>)>> {
        let content = match folder.first {
            0 => bytes(self.disk, self.root.0, self.root.1, &self.meter)?,
            first => {
                let pieces = self.pieces(first, None)?;
                let size = pieces.size();
                if size > MAX_FOLDER {
                    return Err(damaged());
                }
                self.meter.pay(size as usize)?;
                let mut content = Vec::new();
                Pieces::new(self.disk, pieces, size).read_to_end(&mut content)?;
                content
            }
        };
        let mut entries = Vec::new();
        let mut long: Vec<u16> = Vec::new();
        for entry in content.as_chunks::<32>().0 {
            match entry[0] {
                0 => break,
                0xe5 => {
                    long.clear();
                    continue;
                }
                _ => {}
            }
            self.meter.pay(tree::LISTED)?;
            if entry[11] & 0x3f == 0x0f {
                // The parts of a long name stand in front, the last one first.
                if entry[0] & 0x40 != 0 {
                    long.clear();
                }
                let units = [1..11, 14..26, 28..32].map(|part| &entry[part]).concat();
                let units = units.as_chunks().0.iter().map(|b| u16::from_le_bytes(*b));
                long.splice(..0, units);
                if long.len() > 20 * 13 {
                    long.clear();
                }
                continue;
            }
            let name = name(entry, &std::mem::take(&mut long));
            let first = u32::from(u16_at(entry, 26))
                | match self.bits {
                    32 => u32::from(u16_at(entry, 20)) << 16,
                    _ => 0,
                };
            let size = u32_at(entry, 28).into();
            // The name of the disk, this folder, and the one it is in.
            if entry[11] & 8 != 0 || matches!(&entry[..8], b".       " | b"..      ") {
                continue;
            }
            let place = Place { first, size };
            let node = match entry[11] & 0x10 {
                0 => Node::File(place),
                _ if first == 0 => Node::Unread(tree::BROKEN),
                _ => Node::Folder(first.into(), place),
            };
            tree::add(&mut entries, name, node)?;
        }
        Ok(entries)
    }

    fn open<'a>(&'a mut self, file: &Place) -> io::Result<Box<dyn Read + 'a>> {
        let pieces = self.pieces(file.first, Some(file.size))?;
        Ok(Box::new(Pieces::new(self.disk, pieces, file.size)))
    }
}
