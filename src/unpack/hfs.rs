//! HFS+ and HFSX, the file systems of Macs before APFS, and still those of most of
//! their disk images. All files are in one tree, in the order of their folders.

use super::{
    apple, damaged,
    disk::{array, bytes, has, Disk, Part, Pieces, Spread},
    link, Meter, Out,
};
use crate::shortened;
use std::{
    collections::{HashMap, HashSet},
    io,
};

const HEAD: u64 = 1024;
const MAX_DEPTH: usize = 256;
const MAX_PATH: usize = 4 << 10;
/// What it costs to read one entry, and the memory one takes.
const ENTRY: usize = 256;
/// The folder on top of all.
const ROOT: u32 = 2;
/// The numbers of the files that the system has for itself.
const EXTENTS: u32 = 3;
const CATALOG: u32 = 4;
const ATTRIBUTES: u32 = 8;
/// Where files are that have more than one name.
const LINKED: &str = "HFS+ Private Data";

pub fn is_hfs(disk: &dyn Disk) -> bool {
    has(disk, HEAD, b"H+\0\x04") || has(disk, HEAD, b"HX\0\x05") || wrapped(disk).is_some()
}

/// One in the file system that came before it, so that old Macs could tell why they
/// couldn't read it: where it starts, and its size.
fn wrapped(disk: &dyn Disk) -> Option<(u64, u64)> {
    let head: [u8; 162] = array(disk, HEAD).ok()?;
    if !head.starts_with(b"BD") || head[124..126] != *b"H+" {
        return None;
    }
    let (block, first) = (big32(&head, 20), big16(&head, 28));
    let (start, count) = (big16(&head, 126), big16(&head, 128));
    let place = |blocks: u16| u64::from(blocks) * u64::from(block);
    Some((u64::from(first) * 512 + place(start), place(count)))
}

fn big16(bytes: &[u8], at: usize) -> u16 {
    let field = bytes.get(at..at + 2).and_then(|field| field.first_chunk());
    field.map_or(0, |field| u16::from_be_bytes(*field))
}

fn big32(bytes: &[u8], at: usize) -> u32 {
    let field = bytes.get(at..at + 4).and_then(|field| field.first_chunk());
    field.map_or(0, |field| u32::from_be_bytes(*field))
}

fn big64(bytes: &[u8], at: usize) -> u64 {
    u64::from(big32(bytes, at)) << 32 | u64::from(big32(bytes, at + 4))
}

/// The contents of a file or of its second fork.
#[derive(Clone, Default)]
struct Fork {
    size: u64,
    blocks: u32,
    /// The first blocks of its pieces, and how many each has.
    pieces: Vec<(u32, u32)>,
}

impl Fork {
    fn new(bytes: &[u8]) -> Self {
        Self {
            size: big64(bytes, 0),
            blocks: big32(bytes, 12),
            pieces: pieces(&bytes[16..80]),
        }
    }
}

fn pieces(bytes: &[u8]) -> Vec<(u32, u32)> {
    let pieces = bytes.as_chunks::<8>().0.iter();
    let pieces = pieces.map(|piece| (big32(piece, 0), big32(piece, 4)));
    pieces.take_while(|(_, count)| *count > 0).collect()
}

/// Whose pieces, of which fork.
type More = HashMap<(u32, u8), Vec<(u32, Vec<(u32, u32)>)>>;

struct Volume<'a> {
    disk: &'a dyn Disk,
    meter: Meter,
    block: u64,
    more: More,
}

struct File {
    folder: u32,
    name: String,
    number: u32,
    mode: u16,
    is_packed: bool,
    /// The number of the file that this is another name of.
    linked: Option<u32>,
    data: Fork,
    second: Fork,
}

enum Packed {
    Here(Vec<u8>),
    There(Fork),
}

impl<'a> Volume<'a> {
    /// Where the pieces of a fork are, and those that the head has no room for.
    fn places(&self, number: u32, kind: u8, fork: &Fork) -> io::Result<Vec<(u64, u64)>> {
        let mut all = Vec::new();
        let mut count = 0_u32;
        let mut add = |pieces: &[(u32, u32)]| -> io::Result<u32> {
            for (start, blocks) in pieces {
                count = count.checked_add(*blocks).ok_or_else(damaged)?;
                let place = |blocks: u32| u64::from(blocks) * self.block;
                all.push((place(*start), place(*blocks)));
            }
            Ok(count)
        };
        let mut done = add(&fork.pieces)?;
        if done < fork.blocks {
            let more = self.more.get(&(number, kind)).ok_or_else(damaged)?;
            for (first, pieces) in more {
                self.meter.pay(ENTRY)?;
                if *first != done {
                    return Err(damaged());
                }
                done = add(pieces)?;
            }
        }
        if u64::from(done) * self.block < fork.size {
            return Err(damaged());
        }
        Ok(all)
    }

    fn fork(&self, number: u32, kind: u8, fork: &Fork) -> io::Result<Spread<'a>> {
        let places = self.places(number, kind, fork)?;
        Ok(Spread::new(self.disk, places, fork.size))
    }

    /// Every entry of a tree, in its order.
    fn tree(
        &self,
        number: u32,
        fork: &Fork,
        each: &mut dyn FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        if fork.size == 0 {
            return Ok(());
        }
        let tree = self.fork(number, 0, fork)?;
        let head: [u8; 36] = array(&tree, 0)?;
        let (mut next, size) = (big32(&head, 24), u64::from(big16(&head, 32)));
        if !size.is_power_of_two() || !(512..=32 << 10).contains(&size) {
            return Err(damaged());
        }
        let mut left = tree.size() / size;
        while next != 0 {
            // A chain that is longer than all there are goes round.
            left = left.checked_sub(1).ok_or_else(damaged)?;
            let node = bytes(&tree, u64::from(next) * size, size, &self.meter)?;
            if node[8] != 0xff {
                return Err(damaged());
            }
            let count = usize::from(big16(&node, 10));
            // Where each entry starts is written from the end on.
            let table = node.len().checked_sub(2 * count + 2).filter(|at| *at >= 14);
            let table = table.ok_or_else(damaged)?;
            let place = |index: usize| usize::from(big16(&node, node.len() - 2 * index - 2));
            for index in 0..count {
                self.meter.pay(ENTRY)?;
                let entry = node[..table].get(place(index)..place(index + 1));
                each(entry.ok_or_else(damaged)?)?;
            }
            next = big32(&node, 0);
        }
        Ok(())
    }
}

/// A name in a tree, and what is behind it.
fn name(bytes: &[u8]) -> Option<String> {
    let units = bytes.get(2..2 + 2 * usize::from(big16(bytes, 0)))?;
    let units = units.as_chunks().0.iter();
    let units: Vec<u16> = units.map(|unit| u16::from_be_bytes(*unit)).collect();
    // A slash can be in a name here, and is written like this in a path.
    Some(
        String::from_utf16_lossy(&units)
            .replace('/', ":")
            .replace('\0', ""),
    )
}

pub fn read(disk: &dyn Disk, out: &mut dyn Out) -> io::Result<()> {
    if let Some((start, size)) = wrapped(disk) {
        out.disk("", &Part::new(disk, start, size));
        super::before(disk, HEAD, out)?;
        return super::behind(disk, start.saturating_add(size), out);
    }
    let head: [u8; 512] = array(disk, HEAD)?;
    let block = u64::from(big32(&head, 40));
    if !block.is_power_of_two() || !(512..=1 << 26).contains(&block) {
        return Err(damaged());
    }
    super::before(disk, HEAD, out)?;
    let end = block * u64::from(big32(&head, 44));
    // It has a journal, and nobody has put it away.
    let about = big32(&head, 4);
    if about & (1 << 13) != 0 && about & (1 << 8) == 0 {
        out.missed(
            "(journal)",
            "can have newer files, because the disk was not put away",
        );
    }
    let mut volume = Volume {
        disk,
        meter: out.meter(),
        block,
        more: More::new(),
    };
    let mut more = More::new();
    volume.tree(EXTENTS, &Fork::new(&head[192..]), &mut |entry| {
        let about = entry.get(..76).ok_or_else(damaged)?;
        out.hold(ENTRY as u64)?;
        more.entry((big32(about, 4), about[2]))
            .or_default()
            .push((big32(about, 8), pieces(&about[12..76])));
        Ok(())
    })?;
    volume.more = more;
    let packed = packed(&volume, &Fork::new(&head[352..]), out)?;

    let mut folders: HashMap<u32, (u32, String)> = HashMap::new();
    let mut files = Vec::new();
    volume.tree(CATALOG, &Fork::new(&head[272..]), &mut |entry| {
        let length = usize::from(big16(entry, 0)) + 2;
        let about = entry
            .get(length.next_multiple_of(2)..)
            .ok_or_else(damaged)?;
        let known = entry.get(6..length).and_then(name).ok_or_else(damaged)?;
        out.hold((2 * ENTRY + known.len()) as u64)?;
        let folder = big32(entry, 2);
        match big16(about, 0) {
            1 => {
                folders.insert(big32(about, 8), (folder, known));
            }
            2 => {
                let about = about.get(..248).ok_or_else(damaged)?;
                files.push(File {
                    folder,
                    name: known,
                    number: big32(about, 8),
                    mode: big16(about, 42),
                    is_packed: about[41] & 0x20 != 0,
                    linked: (about[48..56] == *b"hlnkhfs+").then(|| big32(about, 44)),
                    data: Fork::new(&about[88..]),
                    second: Fork::new(&about[168..]),
                });
            }
            // The way back from a number to its name.
            3 | 4 => {}
            _ => return Err(damaged()),
        }
        Ok(())
    })?;

    let mut linked = HashMap::new();
    for (index, file) in files.iter().enumerate() {
        if folders
            .get(&file.folder)
            .is_some_and(|(_, name)| name == LINKED)
        {
            let number = file.name.strip_prefix("iNode");
            if let Some(number) = number.and_then(|number| number.parse::<u32>().ok()) {
                linked.insert(number, index);
            }
        }
    }
    let named = files.iter().filter_map(|file| linked.get(&file.linked?));
    let named: HashSet<usize> = named.copied().collect();
    for (above, name) in folders
        .iter()
        .filter(|(number, _)| **number != ROOT)
        .map(|(_, f)| f)
    {
        out.pay(ENTRY)?;
        let path = path(&folders, *above, name, out)?;
        out.empty(&path);
    }
    for (index, file) in files.iter().enumerate() {
        out.pay(ENTRY)?;
        // It is shown under each of its names.
        if named.contains(&index) {
            continue;
        }
        let path = path(&folders, file.folder, &file.name, out)?;
        let content = file.linked.and_then(|number| linked.get(&number));
        let content = content.map_or(file, |index| &files[*index]);
        show(&volume, content, packed.get(&content.number), &path, out)?;
    }
    super::behind(disk, end, out)
}

fn path(
    folders: &HashMap<u32, (u32, String)>,
    mut folder: u32,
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

/// What is said of each file that is compressed.
fn packed(volume: &Volume, fork: &Fork, out: &mut dyn Out) -> io::Result<HashMap<u32, Packed>> {
    let mut all = HashMap::new();
    volume.tree(ATTRIBUTES, fork, &mut |entry| {
        let length = usize::from(big16(entry, 0)) + 2;
        let known = entry.get(12..length).and_then(name).ok_or_else(damaged)?;
        if known != apple::PACKED {
            return Ok(());
        }
        let about = entry
            .get(length.next_multiple_of(2)..)
            .ok_or_else(damaged)?;
        let content = match big32(about, 0) {
            0x10 => {
                let size = big32(about, 12) as usize;
                let bytes = about.get(16..).and_then(|bytes| bytes.get(..size));
                Packed::Here(bytes.ok_or_else(damaged)?.to_vec())
            }
            0x20 => Packed::There(Fork::new(about.get(8..88).ok_or_else(damaged)?)),
            _ => return Ok(()),
        };
        out.hold((ENTRY + entry.len()) as u64)?;
        all.insert(big32(entry, 4), content);
        Ok(())
    })?;
    Ok(all)
}

fn show(
    volume: &Volume,
    file: &File,
    packed: Option<&Packed>,
    path: &str,
    out: &mut dyn Out,
) -> io::Result<()> {
    const BROKEN: &str = super::tree::BROKEN;
    let mut done = false;
    if let Some(packed) = packed.filter(|_| file.is_packed) {
        done = true;
        let opened = (|| {
            let about = match packed {
                Packed::Here(bytes) => bytes.clone(),
                Packed::There(fork) => {
                    let about = volume.fork(ATTRIBUTES, 0, fork)?;
                    bytes(&about, 0, about.size().min(1 << 20), &volume.meter)?
                }
            };
            let second = volume.fork(file.number, 0xff, &file.second)?;
            apple::open(&about, second, &volume.meter)
        })();
        match opened {
            Ok(Ok(mut content)) => out.file(path, &mut content),
            Ok(Err(reason)) => out.missed(path, reason),
            Err(_) => out.missed(path, BROKEN),
        }
    }
    let forks = [
        (&file.data, 0, !done, String::new()),
        // Most of the time what it packs is all that is in this.
        (&file.second, 0xff, false, format!("/{}", apple::FORK)),
    ];
    for (fork, kind, is_file, more) in forks {
        if fork.size == 0 && !is_file || kind == 0xff && done {
            continue;
        }
        let path = format!("{path}{more}");
        match volume.places(file.number, kind, fork) {
            Ok(places) => {
                let places = places.into_iter().map(|(at, size)| (Some(at), size));
                let mut content = Pieces::new(volume.disk, places.collect(), fork.size);
                match file.mode & 0o170_000 {
                    0o120_000 if kind == 0 => link(&path, &mut content, out)?,
                    _ => out.file(&path, &mut content),
                }
            }
            Err(_) => out.missed(&path, BROKEN),
        }
    }
    Ok(())
}
