//! ISO 9660, the file system of CDs and of what installs an operating system, with
//! the longer names of Rock Ridge (Linux) and Joliet (Windows).

use super::{
    damaged,
    disk::{array, bytes, has, u16_at, u32_at, Disk, Part, Pieces, Runs},
    tree::{self, Node, Tree},
    Meter, Out,
};
use std::{
    collections::HashSet,
    io::{self, Read},
};

const SECTOR: u64 = 2048;
const FIRST: u64 = 16;
/// Volume descriptors, of which there are a handful.
const MAX_VOLUMES: u64 = 64;
/// Continued attributes of one file.
const MAX_MORE: usize = 32;

pub fn is_iso(disk: &dyn Disk) -> bool {
    has(disk, FIRST * SECTOR + 1, b"CD001")
}

struct Iso<'a> {
    disk: &'a dyn Disk,
    meter: Meter,
    block: u64,
    joliet: bool,
    /// How many bytes stand before the attributes of Rock Ridge.
    skipped: Option<usize>,
    /// Files that this list names, and those that one before it did, by place and size.
    here: HashSet<Extents>,
    before: Option<HashSet<Extents>>,
}

type Extents = Vec<(u64, u64)>;

/// It returns where it ends.
pub fn read(disk: &dyn Disk, out: &mut dyn Out) -> io::Result<u64> {
    let mut iso = Iso {
        disk,
        meter: out.meter(),
        block: SECTOR,
        joliet: false,
        skipped: None,
        here: HashSet::new(),
        before: None,
    };
    let mut volumes = Vec::new();
    let mut starts = None;
    for index in 0..MAX_VOLUMES {
        let head: [u8; 2048] = array(disk, (FIRST + index) * SECTOR)?;
        if &head[1..6] != b"CD001" {
            break;
        }
        match head[0] {
            0 => starts = Some(u32_at(&head, 71)),
            1 => volumes.push((false, head)),
            2 => {
                let joliet = matches!(&head[88..91], b"%/@" | b"%/C" | b"%/E");
                volumes.push((joliet, head));
            }
            255 => break,
            _ => {}
        }
    }
    if volumes.is_empty() {
        return Err(damaged());
    }
    // All are read, because a file can be in only one of them. The first gives a file
    // its name, so that is the one with the long names.
    if let Some((false, head)) = volumes.first() {
        iso.find_rock_ridge(u32_at(head, 156 + 2).into())?;
        if iso.skipped.is_none() {
            volumes.sort_by_key(|(joliet, _)| !joliet);
        }
    }
    let mut end = 0;
    for (joliet, head) in volumes {
        iso.joliet = joliet;
        iso.skipped = None;
        iso.block = u16_at(&head, 128).into();
        if !iso.block.is_power_of_two() || !(512..=2048).contains(&iso.block) {
            return Err(damaged());
        }
        end = end.max(u64::from(u32_at(&head, 80)) * iso.block);
        let root = u64::from(u32_at(&head, 156 + 2));
        let size = u64::from(u32_at(&head, 156 + 10));
        if !joliet {
            iso.find_rock_ridge(root)?;
        }
        let place = vec![(root * iso.block, size)];
        tree::walk(&mut iso, root, place, out)?;
        let here = std::mem::take(&mut iso.here);
        iso.before.get_or_insert_default().extend(here);
    }
    if let Some(at) = starts {
        iso.starters(at.into(), out)?;
    }
    for index in 0..MAX_VOLUMES {
        let at = (FIRST + index) * SECTOR + 1;
        if has(disk, at, b"NSR02") || has(disk, at, b"NSR03") {
            out.missed(
                "(UDF)",
                "is a second list of files in a form that is not read yet",
            );
            break;
        }
    }
    super::before(disk, FIRST * SECTOR, out)?;
    Ok(end)
}

/// One attribute of Rock Ridge.
struct Field<'a> {
    name: [u8; 2],
    data: &'a [u8],
}

fn fields(mut area: &[u8]) -> Vec<Field<'_>> {
    let mut fields = Vec::new();
    while let Some(head) = area.first_chunk::<4>() {
        let length = usize::from(head[2]);
        let Some(data) = area.get(4..length) else {
            break;
        };
        fields.push(Field {
            name: [head[0], head[1]],
            data,
        });
        area = &area[length..];
    }
    fields
}

/// The steps of a link, each with a mark and a length. One can go on in the next.
fn leads(mut steps: &[u8], to: &mut Vec<u8>) {
    while let [mark, length, rest @ ..] = steps {
        let (step, rest) = rest
            .split_at_checked((*length).into())
            .unwrap_or((rest, &[]));
        steps = rest;
        match mark & 0x0e {
            2 => to.push(b'.'),
            4 => to.extend(b".."),
            8 => {}
            _ => to.extend(step),
        }
        if mark & 1 == 0 {
            to.push(b'/');
        }
    }
}

#[derive(Default)]
struct Ridge {
    name: Vec<u8>,
    mode: Option<u32>,
    /// A folder that was moved up because it was too deep.
    moved: Option<u32>,
    is_moved: bool,
    has_attributes: bool,
    packed: bool,
    link: Vec<u8>,
}

impl Iso<'_> {
    /// The first entry of the first folder says whether there are any.
    fn find_rock_ridge(&mut self, root: u64) -> io::Result<()> {
        let head: [u8; 256] = array(self.disk, root * self.block)?;
        let length = usize::from(head[0]);
        let area = head.get(34..length).unwrap_or_default();
        let area = area.strip_prefix(b"SP\x07\x01\xbe\xef");
        self.skipped = area
            .and_then(|area| area.first())
            .map(|skip| (*skip).into());
        Ok(())
    }

    fn ridge(&self, area: &[u8]) -> io::Result<Ridge> {
        let mut ridge = Ridge::default();
        let mut areas = vec![area.to_vec()];
        let mut index = 0;
        while let Some(area) = areas.get(index).cloned() {
            index += 1;
            for Field { name, data } in fields(&area) {
                match &name {
                    b"NM" => ridge.name.extend(data.get(1..).unwrap_or_default()),
                    b"PX" => ridge.mode = Some(u32_at(data, 0)),
                    b"CL" => ridge.moved = Some(u32_at(data, 0)),
                    b"RE" => ridge.is_moved = true,
                    b"SL" => leads(data.get(1..).unwrap_or_default(), &mut ridge.link),
                    b"AL" => ridge.has_attributes = true,
                    b"ZF" => ridge.packed = true,
                    b"CE" if areas.len() < MAX_MORE => {
                        let at = u64::from(u32_at(data, 0)) * self.block;
                        let at = at + u64::from(u32_at(data, 8));
                        let size = u64::from(u32_at(data, 16)).min(SECTOR);
                        areas.push(bytes(self.disk, at, size, &self.meter)?);
                    }
                    _ => {}
                }
            }
        }
        Ok(ridge)
    }

    /// Images that a machine can start from. Mostly they are files as well.
    fn starters(&mut self, at: u64, out: &mut dyn Out) -> io::Result<()> {
        let list: [u8; 2048] = array(self.disk, at * SECTOR)?;
        for (index, entry) in list.as_chunks::<32>().0.iter().enumerate().skip(1) {
            // Those that start something, and not the heads of their lists.
            if entry[0] != 0x88 {
                continue;
            }
            let start = u64::from(u32_at(entry, 8)) * SECTOR;
            let is_known = |file: &Vec<(u64, u64)>| file.first().is_some_and(|f| f.0 == start);
            if self.before.iter().flatten().any(is_known) {
                continue;
            }
            // The size is only that of what is loaded first.
            let size = u64::from(u16_at(entry, 6)) * 512;
            let shown = Part::new(self.disk, start, size.max(SECTOR));
            out.disk(&format!("(start {index})"), &shown);
        }
        Ok(())
    }
}

impl Tree for Iso<'_> {
    type Place = Extents;

    fn list(&mut self, folder: &Extents) -> io::Result<Vec<(String, Node<Extents>)>> {
        let mut entries = Vec::new();
        let mut parts: Extents = Vec::new();
        for (at, size) in folder {
            if *size > 64 << 20 {
                return Err(damaged());
            }
            let content = bytes(self.disk, *at, *size, &self.meter)?;
            for sector in content.chunks(SECTOR as usize) {
                let mut rest = sector;
                while let Some(length) = rest.first().filter(|length| **length != 0) {
                    let entry = rest.get(..usize::from(*length)).ok_or_else(damaged)?;
                    rest = &rest[entry.len()..];
                    let named = entry
                        .get(33..)
                        .and_then(|e| e.get(..usize::from(entry[32])));
                    let named = named.ok_or_else(damaged)?;
                    self.meter.pay(tree::LISTED)?;
                    // This folder and the one it is in.
                    if matches!(named, [0] | [1]) {
                        continue;
                    }
                    let block = u64::from(u32_at(entry, 2)) + u64::from(entry[1]);
                    let size = u64::from(u32_at(entry, 10));
                    let flags = entry[25];
                    parts.push((block * self.block, size));
                    // A large file goes on in the next entry.
                    if flags & 0x80 != 0 {
                        continue;
                    }
                    let place = std::mem::take(&mut parts);
                    let area = 33 + named.len() + (named.len() + 1) % 2;
                    let ridge = match self.skipped {
                        Some(skipped) => {
                            self.ridge(entry.get(area + skipped..).unwrap_or_default())?
                        }
                        None => Ridge::default(),
                    };
                    let name = if !ridge.name.is_empty() {
                        String::from_utf8_lossy(&ridge.name).into_owned()
                    } else if self.joliet {
                        let units = named.as_chunks().0.iter().map(|b| u16::from_be_bytes(*b));
                        let units: Vec<_> = units.collect();
                        let name = String::from_utf16_lossy(&units);
                        name.split(';').next().unwrap_or_default().to_owned()
                    } else {
                        let name = String::from_utf8_lossy(named);
                        let name = name.split(';').next().unwrap_or_default();
                        name.trim_end_matches('.').to_owned()
                    };
                    if ridge.has_attributes {
                        let name = format!("{name} (attributes)");
                        tree::add(&mut entries, name, Node::Unread(super::ATTRIBUTES))?;
                    }
                    if let Some(block) = ridge.moved {
                        let at = u64::from(block) * self.block;
                        let size = u32_at(&array::<14>(self.disk, at)?, 10);
                        let node = Node::Folder(block.into(), vec![(at, size.into())]);
                        tree::add(&mut entries, name.clone(), node)?;
                        // It stands for a folder. One with contents is a file as well,
                        // for everyone who doesn't know this.
                        if flags & 2 == 0 && size == 0 {
                            continue;
                        }
                    }
                    let node = if flags & 2 != 0 && ridge.is_moved {
                        Node::Moved(block, place)
                    } else if flags & 2 != 0 {
                        Node::Folder(block, place)
                    } else if ridge.packed {
                        Node::Unread("is compressed in a way that is not read yet")
                    } else if entry[26] != 0 {
                        Node::Unread("is stored in turns with others, which is not read yet")
                    } else if size == 0 && !ridge.link.is_empty() {
                        Node::Link(ridge.link)
                    } else if size == 0 && ridge.mode.is_some_and(|m| m & 0xf000 != 0x8000) {
                        Node::Nothing
                    } else if let Some(before) = &self.before {
                        // Nothing says where one without content is.
                        match size == 0 || before.contains(&place) {
                            true => Node::Nothing,
                            false => Node::File(place),
                        }
                    } else {
                        self.here.insert(place.clone());
                        Node::File(place)
                    };
                    tree::add(&mut entries, name, node)?;
                }
            }
        }
        Ok(entries)
    }

    fn open<'a>(&'a mut self, file: &Extents) -> io::Result<Box<dyn Read + 'a>> {
        let mut pieces = Runs::default();
        for (at, size) in file {
            pieces.add(Some(*at), *size)?;
        }
        let size = pieces.size();
        Ok(Box::new(Pieces::new(self.disk, pieces, size)))
    }
}
