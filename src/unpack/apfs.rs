//! APFS, the file system of Macs since 2017. Nothing in it is written over, so the
//! newest of its heads says where all the rest is.

use super::{
    apple, damaged,
    disk::{bytes, has, u16_at, u32_at, u64_at, Disk, Pieces, Spread},
    link, Meter, Out,
};
use crate::shortened;
use std::{
    collections::{BTreeMap, HashMap},
    io,
};

const MAX_HEADS: u32 = 1 << 16;
const MAX_DEPTH: usize = 256;
const MAX_PATH: usize = 4 << 10;
/// What it costs to read one entry, and the memory one takes.
const ENTRY: usize = 256;
/// The folder on top of all.
const ROOT: u64 = 2;

pub fn is_apfs(disk: &dyn Disk) -> bool {
    has(disk, 32, b"NXSB")
}

/// Takes an entry of a tree: its key and its value.
type Each<'a> = dyn FnMut(&[u8], &[u8]) -> io::Result<()> + 'a;

struct Container<'a> {
    disk: &'a dyn Disk,
    meter: Meter,
    block: u64,
}

/// Where the blocks are that are named by a number, in their newest form.
type Map = HashMap<u64, (u64, u64)>;

impl<'a> Container<'a> {
    fn block(&self, number: u64) -> io::Result<Vec<u8>> {
        let at = number.checked_mul(self.block).ok_or_else(damaged)?;
        bytes(self.disk, at, self.block, &self.meter)
    }

    /// Every entry of a tree. With a map, its blocks are named by their numbers.
    fn tree(&self, root: u64, map: Option<&Map>, each: &mut Each) -> io::Result<()> {
        let mut waiting = vec![(root, None)];
        while let Some((number, below)) = waiting.pop() {
            let place = match map {
                Some(map) => map.get(&number).ok_or_else(damaged)?.1,
                None => number,
            };
            let node = self.block(place)?;
            let (flags, level) = (u16_at(&node, 32), u16_at(&node, 34));
            // It gets nearer to the leaves with each step, so there is no way back.
            if below.is_some_and(|below| level >= below) {
                return Err(damaged());
            }
            let is_leaf = flags & 2 != 0;
            let is_fixed = flags & 4 != 0;
            let count = u32_at(&node, 36) as usize;
            let table = 56 + usize::from(u16_at(&node, 40));
            let keys = table + usize::from(u16_at(&node, 42));
            // The root has something about all of the tree at its end.
            let end = node.len() - if flags & 1 != 0 { 40 } else { 0 };
            let each_row = if is_fixed { 4 } else { 8 };
            let rows = node.get(table..keys).ok_or_else(damaged)?;
            if count > rows.len() / each_row {
                return Err(damaged());
            }
            self.meter.pay(ENTRY * count)?;
            for row in rows.chunks_exact(each_row).take(count) {
                let (key, value, key_size, value_size) = match is_fixed {
                    true => (u16_at(row, 0), u16_at(row, 2), None, None),
                    false => (
                        u16_at(row, 0),
                        u16_at(row, 4),
                        Some(u16_at(row, 2)),
                        Some(u16_at(row, 6)),
                    ),
                };
                // An entry that has only a key.
                if value == u16::MAX {
                    continue;
                }
                let cut = |start: usize, size: Option<u16>, most: usize| {
                    let size = size.map_or(most, usize::from);
                    node.get(start..start.checked_add(size)?.min(end))
                };
                let key = cut(keys + usize::from(key), key_size, 16);
                let value = end.checked_sub(value.into());
                let value = value.and_then(|value| cut(value, value_size, 16));
                let (key, value) = key.zip(value).ok_or_else(damaged)?;
                match is_leaf {
                    true => each(key, value)?,
                    false if level == 0 || value.len() < 8 => return Err(damaged()),
                    false => waiting.push((u64_at(value, 0), Some(level))),
                }
            }
        }
        Ok(())
    }

    /// The map whose head is in this block.
    fn map(&self, at: u64, newest: u64, out: &mut dyn Out) -> io::Result<Map> {
        let head = self.block(at)?;
        let mut map = Map::new();
        self.tree(u64_at(&head, 48), None, &mut |key, value| {
            let (number, time) = (u64_at(key, 0), u64_at(key, 8));
            out.hold(64)?;
            let known = map.entry(number).or_insert((0, 0));
            if time <= newest && time >= known.0 {
                *known = (time, u64_at(value, 8));
            }
            Ok(())
        })?;
        Ok(map)
    }
}

/// The sum that each block has in front.
fn is_whole(block: &[u8]) -> bool {
    let (mut one, mut two) = (0_u64, 0_u64);
    for word in block[8..].as_chunks().0 {
        one = (one + u64::from(u32::from_le_bytes(*word))) % 0xffff_ffff;
        two = (two + one) % 0xffff_ffff;
    }
    let low = 0xffff_ffff - (one + two) % 0xffff_ffff;
    let high = 0xffff_ffff - (one + low) % 0xffff_ffff;
    u64_at(block, 0) == high << 32 | low
}

pub fn read(disk: &dyn Disk, out: &mut dyn Out) -> io::Result<()> {
    let meter = out.meter();
    let first = bytes(disk, 0, 4096, &meter)?;
    let block = u64::from(u32_at(&first, 36));
    if !block.is_power_of_two() || !(4096..=64 << 10).contains(&block) {
        return Err(damaged());
    }
    let container = Container { disk, meter, block };
    let mut head = container.block(0)?;
    // The first block can be older than those that were written since.
    let (count, start) = (u32_at(&head, 104), u64_at(&head, 112));
    if count > MAX_HEADS {
        return Err(damaged());
    }
    let mut found = is_whole(&head);
    for index in 0..u64::from(count) {
        let other = container.block(start.checked_add(index).ok_or_else(damaged)?)?;
        let is_newer = !found || u64_at(&other, 16) > u64_at(&head, 16);
        if other[32..36] == *b"NXSB" && is_newer && is_whole(&other) {
            head = other;
            found = true;
        }
    }
    if !found || u64::from(u32_at(&head, 36)) != block {
        return Err(damaged());
    }
    let newest = u64_at(&head, 16);
    let map = container.map(u64_at(&head, 160), newest, out)?;
    let volumes = head[184..184 + 800].as_chunks::<8>().0;
    let volumes = volumes.iter().map(|number| u64::from_le_bytes(*number));
    let volumes: Vec<u64> = volumes.filter(|number| *number != 0).collect();
    for number in &volumes {
        let place = map.get(number).ok_or_else(damaged)?.1;
        let about = container.block(place)?;
        if !about[32..].starts_with(b"APSB") {
            return Err(damaged());
        }
        let name = about[704..960].split(|byte| *byte == 0).next();
        let name = String::from_utf8_lossy(name.unwrap_or_default()).replace('/', ":");
        // Only if there are more of them, as with parts of a disk that have none.
        let top = match volumes.len() {
            1 => String::new(),
            _ => format!("(volume {name})/"),
        };
        if u64_at(&about, 264) & 1 == 0 {
            out.missed(&format!("{top}(files)"), "is behind a password");
            continue;
        }
        if u64_at(&about, 56) & 0x20 != 0 {
            out.missed(
                &format!("{top}(files)"),
                "is a sealed volume of macOS, which is not read yet",
            );
            continue;
        }
        if u64_at(&about, 216) != 0 {
            out.missed(
                &format!("{top}(snapshots)"),
                "have older files, which are not read yet",
            );
        }
        volume(&container, &about, newest, &top, out)?;
    }
    let end = u64_at(&head, 40).saturating_mul(block);
    super::behind(disk, end, out)
}

#[derive(Default)]
struct File {
    /// The number that its contents have.
    contents: u64,
    mode: u16,
    is_packed: bool,
    size: u64,
}

/// What a file has besides its contents.
enum More {
    Here(Vec<u8>),
    There(u64, u64),
}

/// Files of some size, by where each piece starts in them.
type Extents = HashMap<u64, BTreeMap<u64, (u64, u64)>>;

struct Volume<'a, 'b> {
    container: &'b Container<'a>,
    extents: Extents,
    files: HashMap<u64, File>,
    packed: HashMap<u64, More>,
    forks: HashMap<u64, More>,
    links: HashMap<u64, More>,
}

fn volume(
    container: &Container,
    about: &[u8],
    newest: u64,
    top: &str,
    out: &mut dyn Out,
) -> io::Result<()> {
    let map = container.map(u64_at(about, 128), newest, out)?;
    // Names that are the same but for how they are written are told by a sum.
    let has_sums = u64_at(about, 56) & 0b1001 != 0;
    let mut volume = Volume {
        container,
        extents: HashMap::new(),
        files: HashMap::new(),
        packed: HashMap::new(),
        forks: HashMap::new(),
        links: HashMap::new(),
    };
    let mut folders: HashMap<u64, (u64, String)> = HashMap::new();
    let mut names = Vec::new();
    container.tree(u64_at(about, 136), Some(&map), &mut |key, value| {
        let number = u64_at(key, 0) & ((1 << 60) - 1);
        let name = |from: usize, length: usize| {
            let name = key.get(from..).and_then(|name| name.get(..length));
            let name = name.ok_or_else(damaged)?;
            let end = name.iter().position(|byte| *byte == 0);
            let name = &name[..end.unwrap_or(length)];
            io::Result::Ok(String::from_utf8_lossy(name).replace('/', ":"))
        };
        out.hold((ENTRY + key.len()) as u64)?;
        match u64_at(key, 0) >> 60 {
            3 => {
                let file = File {
                    contents: u64_at(value, 8),
                    mode: u16_at(value, 80) & 0o170_000,
                    is_packed: u32_at(value, 68) & 0x20 != 0,
                    size: size(value)?,
                };
                volume.files.insert(number, file);
            }
            4 => {
                let to = match name(10, u16_at(key, 8).into())?.as_str() {
                    apple::PACKED => &mut volume.packed,
                    "com.apple.ResourceFork" => &mut volume.forks,
                    "com.apple.fs.symlink" => &mut volume.links,
                    _ => return Ok(()),
                };
                let content = match u16_at(value, 0) & 1 {
                    0 => {
                        let content = value.get(4..).unwrap_or_default();
                        let content = content.get(..u16_at(value, 2).into());
                        out.hold(value.len() as u64)?;
                        More::Here(content.ok_or_else(damaged)?.to_vec())
                    }
                    _ => More::There(u64_at(value, 4), u64_at(value, 12)),
                };
                to.insert(number, content);
            }
            8 => {
                let size = u64_at(value, 0) & ((1 << 56) - 1);
                let pieces = volume.extents.entry(number).or_default();
                pieces.insert(u64_at(key, 8), (u64_at(value, 8), size));
            }
            9 => {
                let name = match has_sums {
                    true => name(12, (u32_at(key, 8) & 0x3ff) as usize)?,
                    false => name(10, u16_at(key, 8).into())?,
                };
                match u16_at(value, 16) & 15 {
                    4 => _ = folders.insert(u64_at(value, 0), (number, name)),
                    _ => names.push((number, name, u64_at(value, 0))),
                }
            }
            _ => {}
        }
        Ok(())
    })?;
    for (above, name) in folders.values() {
        out.pay(ENTRY)?;
        let path = path(&folders, *above, name, out)?;
        out.empty(&format!("{top}{path}"));
    }
    let mut shown = std::collections::HashSet::new();
    for (folder, name, number) in names {
        out.pay(ENTRY)?;
        shown.insert(number);
        let path = format!("{top}{}", path(&folders, folder, &name, out)?);
        volume.show(number, &path, out)?;
    }
    // One that was deleted while it was still open has no name any more.
    let is_lost =
        |(number, file): &(&u64, &File)| file.mode == 0o100_000 && !shown.contains(number);
    let mut lost: Vec<u64> = volume
        .files
        .iter()
        .filter(is_lost)
        .map(|(n, _)| *n)
        .collect();
    lost.sort_unstable();
    for number in lost {
        volume.show(number, &format!("{top}(lost)/{number}"), out)?;
    }
    Ok(())
}

/// Of the contents, which is in the list of what an entry has besides the usual.
fn size(entry: &[u8]) -> io::Result<u64> {
    let count = usize::from(u16_at(entry, 92));
    let mut at = 96 + 4 * count;
    for index in 0..count {
        let about = entry.get(96 + 4 * index..).ok_or_else(damaged)?;
        if about.first() == Some(&8) {
            return Ok(u64_at(entry, at));
        }
        at += usize::from(u16_at(about, 2)).next_multiple_of(8);
    }
    Ok(0)
}

fn path(
    folders: &HashMap<u64, (u64, String)>,
    mut folder: u64,
    name: &str,
    out: &mut dyn Out,
) -> io::Result<String> {
    let mut names = vec![name];
    while folder != ROOT {
        let above = folders.get(&folder).filter(|_| names.len() < MAX_DEPTH);
        let Some((above, name)) = above else {
            // In no folder that can be reached. It is there all the same.
            names.push("(lost)");
            break;
        };
        out.pay(name.len() + 16)?;
        names.push(name);
        folder = *above;
    }
    names.reverse();
    Ok(shortened(&names.join("/"), MAX_PATH).into_owned())
}

impl<'a> Volume<'a, '_> {
    /// Where the contents with this number are. What is in no piece reads as zeros.
    fn places(&self, number: u64, size: u64) -> io::Result<Vec<(Option<u64>, u64)>> {
        let mut places = Vec::new();
        let mut done = 0;
        for (start, (block, length)) in self.extents.get(&number).into_iter().flatten() {
            self.container.meter.pay(64)?;
            if *start < done {
                return Err(damaged());
            }
            if *start > done {
                places.push((None, start - done));
            }
            let at = block.checked_mul(self.container.block);
            places.push(match block {
                0 => (None, *length),
                _ => (Some(at.ok_or_else(damaged)?), *length),
            });
            done = start.checked_add(*length).ok_or_else(damaged)?;
        }
        if done < size {
            places.push((None, size - done));
        }
        Ok(places)
    }

    fn pieces(&self, number: u64, size: u64) -> io::Result<Pieces<'a>> {
        Ok(Pieces::new(
            self.container.disk,
            self.places(number, size)?,
            size,
        ))
    }

    fn show(&self, number: u64, path: &str, out: &mut dyn Out) -> io::Result<()> {
        const BROKEN: &str = super::tree::BROKEN;
        let Some(file) = self.files.get(&number) else {
            out.missed(path, BROKEN);
            return Ok(());
        };
        let mut done = false;
        let packed = self.packed.get(&number).filter(|_| file.is_packed);
        if let Some(packed) = packed {
            done = true;
            match self.unpacked(number, packed) {
                Ok(Ok(mut content)) => out.file(path, &mut content),
                Ok(Err(reason)) => out.missed(path, reason),
                Err(_) => out.missed(path, BROKEN),
            }
        }
        if file.mode == 0o120_000 {
            done = true;
            match self.links.get(&number) {
                Some(More::Here(to)) => {
                    link(path, &mut to.strip_suffix(b"\0").unwrap_or(to), out)?;
                }
                Some(More::There(number, size)) => match self.pieces(*number, *size) {
                    Ok(mut to) => link(path, &mut to, out)?,
                    Err(_) => out.missed(path, BROKEN),
                },
                None => out.missed(path, BROKEN),
            }
        }
        if !done || file.size > 0 {
            match (self.pieces(file.contents, file.size), file.mode) {
                (Ok(mut content), 0o100_000) => out.file(path, &mut content),
                (Ok(mut content), _) if file.size > 0 => out.file(path, &mut content),
                (Ok(_), _) => out.empty(path),
                (Err(_), _) => out.missed(path, BROKEN),
            }
        }
        // Most of the time what it packs is all that is in this.
        if let Some(fork) = self.forks.get(&number).filter(|_| !done) {
            let path = format!("{path}/{}", apple::FORK);
            match fork {
                More::Here(bytes) => out.file(&path, &mut &bytes[..]),
                More::There(number, size) => match self.pieces(*number, *size) {
                    Ok(mut content) => out.file(&path, &mut content),
                    Err(_) => out.missed(&path, BROKEN),
                },
            }
        }
        Ok(())
    }

    fn unpacked(
        &self,
        number: u64,
        about: &More,
    ) -> io::Result<Result<Box<dyn io::Read + 'a>, &'static str>> {
        let spread = |number: u64, size: u64| -> io::Result<Spread<'a>> {
            let places = self.places(number, size)?.into_iter();
            // There are no holes in what is packed.
            let places = places.map(|(at, size)| Some((at?, size)));
            let places: Option<Vec<_>> = places.collect();
            let disk = self.container.disk;
            Ok(Spread::new(disk, places.ok_or_else(damaged)?, size))
        };
        let meter = &self.container.meter;
        let about = match about {
            More::Here(bytes) => bytes.clone(),
            More::There(number, size) => {
                bytes(&spread(*number, *size)?, 0, (*size).min(1 << 20), meter)?
            }
        };
        let fork = match self.forks.get(&number) {
            Some(More::There(number, size)) => spread(*number, *size)?,
            Some(More::Here(_)) => return Err(damaged()),
            None => Spread::new(self.container.disk, Vec::new(), 0),
        };
        apple::open(&about, fork, meter)
    }
}
