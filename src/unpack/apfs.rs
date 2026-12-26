//! APFS, the file system of Macs since 2017. Nothing in it is written over, so the
//! newest of its heads says where all the rest is.

use super::{
    apple, attribute_name,
    compress::Aside,
    damaged,
    disk::{bytes, has, u16_at, u32_at, u64_at, Disk, Pieces, Runs, Spread},
    is_empty, link, parts, show_attribute,
    tree::BROKEN,
    used::Rest,
    Meter, Out,
};
use crate::shortened;
use std::{
    cell::RefCell,
    collections::{BTreeMap, HashMap, HashSet},
    io,
};

const MAX_HEADS: u32 = 1 << 16;
const MAX_DEPTH: usize = 256;
const MAX_PATH: usize = 4 << 10;
/// What it costs to read one entry, and the memory one takes.
const ENTRY: usize = 256;
/// The folder on top of all.
const ROOT: u64 = 2;
/// Two attributes that are something else.
const RESOURCES: &str = "com.apple.ResourceFork";
const LINK: &str = "com.apple.fs.symlink";

pub fn is_apfs(disk: &dyn Disk) -> bool {
    has(disk, 32, b"NXSB")
}

/// Takes an entry of a tree: its key and its value.
type Each<'a> = dyn FnMut(&[u8], &[u8]) -> io::Result<()> + 'a;

struct Container<'a> {
    disk: &'a dyn Disk,
    meter: Meter,
    block: u64,
    /// What stands where nothing is read, and the places of more of that in the trees.
    aside: RefCell<Aside>,
    rest: RefCell<Rest>,
}

/// Where the blocks are that are named by a number, in their newest form.
#[derive(Default)]
struct Map {
    places: HashMap<u64, (u64, u64)>,
    /// Those that something leads to.
    seen: RefCell<HashSet<u64>>,
    /// Where they were before that.
    old: Vec<u64>,
}

impl Map {
    fn place(&self, number: u64) -> io::Result<u64> {
        self.seen.borrow_mut().insert(number);
        let place = self.places.get(&number).ok_or_else(damaged)?;
        Ok(place.1)
    }
}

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
                Some(map) => map.place(number)?,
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
            // From where to where something was understood, or will be.
            let mut used = vec![
                (0, 56),
                (table, table + count * each_row),
                (end, node.len()),
            ];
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
                let cut = |start: usize, size: Option<u16>, most: usize| {
                    let size = size.map_or(most, usize::from);
                    let place = start..start.checked_add(size)?.min(end);
                    node.get(place.clone()).map(|bytes| (place, bytes))
                };
                let key = cut(keys + usize::from(key), key_size, 16);
                // An entry that has only a key.
                if value == u16::MAX {
                    continue;
                }
                let value = end.checked_sub(value.into());
                let value = value.and_then(|value| cut(value, value_size, 16));
                let ((key_at, key), (value_at, value)) = key.zip(value).ok_or_else(damaged)?;
                used.extend([(key_at.start, key_at.end), (value_at.start, value_at.end)]);
                match is_leaf {
                    true => each(key, value)?,
                    false if level == 0 || value.len() < 8 => return Err(damaged()),
                    false => {
                        self.aside.borrow_mut().add(&value[8..]);
                        waiting.push((u64_at(value, 0), Some(level)));
                    }
                }
            }
            used.sort_unstable();
            let mut at = 0;
            for (from, to) in used {
                let gap = node.get(at..from).unwrap_or_default();
                let start = place * self.block + at as u64;
                self.rest.borrow_mut().add(start, gap)?;
                at = at.max(to);
            }
        }
        Ok(())
    }

    /// The map whose head is in this block.
    fn map(&self, at: u64, newest: u64, out: &mut dyn Out) -> io::Result<Map> {
        let head = self.block(at)?;
        self.aside.borrow_mut().add(&head[88..]);
        let mut map = Map::default();
        self.tree(u64_at(&head, 48), None, &mut |key, value| {
            let (number, time) = (u64_at(key, 0), u64_at(key, 8));
            out.hold(128)?;
            let known = map.places.entry(number).or_insert((0, 0));
            if time <= newest && time >= known.0 {
                if known.1 != 0 {
                    map.old.push(known.1);
                }
                *known = (time, u64_at(value, 8));
            } else {
                map.old.push(u64_at(value, 8));
            }
            Ok(())
        })?;
        Ok(map)
    }

    /// The blocks that have a number, and that nothing led to.
    fn lost(&self, map: &Map) -> io::Result<()> {
        let seen = map.seen.borrow();
        let lost = map
            .places
            .iter()
            .filter(|(number, _)| !seen.contains(number));
        let lost = lost.map(|(_, (_, place))| place).chain(&map.old);
        for place in lost {
            let block = self.block(*place)?;
            self.rest.borrow_mut().add(place * self.block, &block)?;
        }
        Ok(())
    }
}

impl Container<'_> {
    /// A name in a place that can be larger.
    fn word(&self, bytes: &[u8]) -> String {
        let end = bytes.iter().position(|byte| *byte == 0);
        let (word, rest) = bytes.split_at(end.unwrap_or(bytes.len()));
        self.aside.borrow_mut().add(rest);
        String::from_utf8_lossy(word).into_owned()
    }

    /// What an entry has besides the usual: first a list, then what is in it, each with
    /// its kind. A kind that is there twice is none.
    fn fields<'v>(&self, entry: &'v [u8], start: usize) -> io::Result<Vec<(u8, &'v [u8])>> {
        let Some(list) = entry.get(start..).filter(|list| !list.is_empty()) else {
            return Ok(Vec::new());
        };
        let count = usize::from(u16_at(list, 0));
        let Some(mut rest) = list.get(4 + 4 * count..) else {
            self.aside.borrow_mut().add(list);
            return Ok(Vec::new());
        };
        let mut fields: Vec<(u8, &[u8])> = Vec::new();
        self.meter.pay(count * count + 16)?;
        for about in list[4..4 + 4 * count].as_chunks::<4>().0 {
            let Some(field) = rest.get(..u16_at(about, 2).into()) else {
                self.aside.borrow_mut().add(list);
                break;
            };
            let end = field.len().next_multiple_of(8).min(rest.len());
            self.aside.borrow_mut().add(&rest[field.len()..end]);
            rest = &rest[end..];
            let is_twice = fields.iter().any(|(kind, _)| *kind == about[0]);
            fields.push((if is_twice { 0 } else { about[0] }, field));
        }
        self.aside.borrow_mut().add(rest);
        Ok(fields)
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
    // For the one that is read, and the second fork of it, and what is left.
    out.hold(3 * Runs::MEMORY + Rest::MEMORY)?;
    let container = Container {
        disk,
        meter,
        block,
        aside: RefCell::default(),
        rest: RefCell::default(),
    };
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
    // Numbers of the system, and room for more of them.
    for part in [1000..1240, 1408..head.len()] {
        container.aside.borrow_mut().add(&head[part]);
    }
    starter(&container, u64_at(&head, 1272), out)?;
    let map = container.map(u64_at(&head, 160), newest, out)?;
    let volumes = head[184..184 + 800].as_chunks::<8>().0;
    let volumes = volumes.iter().map(|number| u64::from_le_bytes(*number));
    let volumes: Vec<u64> = volumes.filter(|number| *number != 0).collect();
    for number in &volumes {
        let place = map.place(*number)?;
        let about = container.block(place)?;
        if !about[32..].starts_with(b"APSB") {
            return Err(damaged());
        }
        let name = container.word(&about[704..960]).replace('/', ":");
        // Numbers of blocks and of changes, which are never that large.
        let is_number = |number: &[u8; 8]| is_empty(&number[5..]);
        let start = match about[1056..1176].as_chunks().0.iter().all(is_number) {
            true => 1176,
            false => 1056,
        };
        container.aside.borrow_mut().add(&about[start..]);
        // The programs that wrote to it, each with two numbers. What is left of a longer
        // name is behind the end of it.
        for program in about[272..704].as_chunks::<48>().0 {
            let is_text = |byte: &u8| matches!(byte, 0 | b' '..=b'~');
            if !program[..32].iter().all(is_text) {
                container.aside.borrow_mut().add(program);
            }
        }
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
    container.lost(&map)?;
    parts(&container.aside.borrow(), "(records)", out);
    let rest = container.rest.take();
    rest.show(disk, "(records) (unused)", out);
    let end = u64_at(&head, 40).saturating_mul(block);
    super::behind(disk, end, out)
}

/// The program with which a computer that doesn't know this file system starts from it.
fn starter(container: &Container, at: u64, out: &mut dyn Out) -> io::Result<()> {
    if at == 0 {
        return Ok(());
    }
    let about = container.block(at)?;
    let rows = about[176..].as_chunks::<16>().0;
    let rows = rows.get(..u32_at(&about, 44) as usize);
    let rows = rows.filter(|_| about[32..].starts_with(b"JSDR"));
    let rows = rows.ok_or_else(damaged)?;
    container.aside.borrow_mut().add(&about[48..176]);
    container
        .aside
        .borrow_mut()
        .add(&about[176 + 16 * rows.len()..]);
    let mut places = Runs::default();
    for row in rows {
        let place = |at| u64_at(row, at).checked_mul(container.block);
        let (at, size) = place(0).zip(place(8)).ok_or_else(damaged)?;
        places.add(Some(at), size)?;
    }
    let size = u32_at(&about, 40).into();
    super::slack(container.disk, &places, size, "(start)", out)?;
    out.file("(start)", &mut Pieces::new(container.disk, places, size));
    Ok(())
}

#[derive(Default)]
struct File {
    /// The number that its contents have.
    contents: u64,
    mode: u16,
    is_packed: bool,
    size: u64,
}

/// The value of an extended attribute.
enum Value {
    Here(Vec<u8>),
    There(u64, u64),
}

/// Files of some size, by where each piece starts in them.
type Extents = HashMap<u64, BTreeMap<u64, (u64, u64)>>;

struct Volume<'a, 'b> {
    container: &'b Container<'a>,
    extents: Extents,
    files: HashMap<u64, File>,
    /// By the number of whose they are.
    attributes: HashMap<u64, Vec<(String, Value)>>,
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
        attributes: HashMap::new(),
    };
    let mut folders: HashMap<u64, (u64, String)> = HashMap::new();
    let mut names = Vec::new();
    // Names that are there once more: of what, and in which folder if that is said.
    let mut again: Vec<(u64, Option<u64>, String)> = Vec::new();
    let aside = |bytes: Option<&[u8]>| {
        container.aside.borrow_mut().add(bytes.unwrap_or_default());
    };
    // Something that is longer than it should be is shown as a whole too, since what is
    // hidden could begin in front of that.
    let behind = |bytes: &[u8], known: usize| {
        let rest = bytes.get(known..).unwrap_or_default();
        if !is_empty(rest) {
            aside(Some(rest));
            aside(Some(bytes));
        }
    };
    container.tree(u64_at(about, 136), Some(&map), &mut |key, value| {
        let number = u64_at(key, 0) & ((1 << 60) - 1);
        // A name in a key ends it, and one in a value does too.
        let named = |bytes: &[u8], from: usize, length: usize| {
            behind(bytes, from + length);
            let name = bytes.get(from..).and_then(|name| name.get(..length));
            let name = container.word(name.ok_or_else(damaged)?);
            io::Result::Ok(name.replace('/', ":"))
        };
        let name = |from: usize, length: usize| named(key, from, length);
        out.hold((ENTRY + key.len()) as u64)?;
        match u64_at(key, 0) >> 60 {
            3 => {
                behind(key, 8);
                aside(value.get(82..84));
                for (kind, field) in container.fields(value, 92)? {
                    let is_known = match (kind, field.len()) {
                        (4, length) => {
                            again.push((number, None, named(field, 0, length)?));
                            true
                        }
                        (3 | 14, 4) | (7, 32) | (8, 40) | (11, 16) => true,
                        (1 | 2 | 5 | 10 | 13 | 15 | 16, 8) => true,
                        _ => false,
                    };
                    if !is_known {
                        aside(Some(field));
                    }
                }
                let file = File {
                    contents: u64_at(value, 8),
                    mode: u16_at(value, 80) & 0o170_000,
                    is_packed: u32_at(value, 68) & 0x20 != 0,
                    size: size(value)?,
                };
                volume.files.insert(number, file);
            }
            4 => {
                let name = name(10, u16_at(key, 8).into())?;
                let content = match u16_at(value, 0) & 1 {
                    0 => {
                        let length = usize::from(u16_at(value, 2));
                        let content = value.get(4..).unwrap_or_default();
                        let content = content.get(..length);
                        behind(value, 4 + length);
                        out.hold(value.len() as u64)?;
                        Value::Here(content.ok_or_else(damaged)?.to_vec())
                    }
                    _ => {
                        behind(value, 52);
                        Value::There(u64_at(value, 4), u64_at(value, 12))
                    }
                };
                let list = volume.attributes.entry(number).or_default();
                list.push((name, content));
            }
            // One of the names of a file that has more of them.
            5 => {
                behind(key, 16);
                let name = named(value, 10, u16_at(value, 8).into())?;
                again.push((number, Some(u64_at(value, 0)), name));
            }
            // How many files have these contents.
            6 => {
                behind(key, 8);
                behind(value, 4);
            }
            // How they are encrypted. Without a password they aren't.
            7 => {
                behind(key, 8);
                behind(value, 24);
            }
            8 => {
                behind(key, 16);
                behind(value, 24);
                // The key that they are encrypted with has the same number.
                let encrypted = u64_at(value, 16);
                if encrypted != number {
                    aside(value.get(16..24));
                }
                let size = u64_at(value, 0) & ((1 << 56) - 1);
                let pieces = volume.extents.entry(number).or_default();
                let piece = pieces.insert(u64_at(key, 8), (u64_at(value, 8), size));
                if piece.is_some() {
                    return Err(damaged());
                }
            }
            9 => {
                let name = match has_sums {
                    true => name(12, (u32_at(key, 8) & 0x3ff) as usize)?,
                    false => name(10, u16_at(key, 8).into())?,
                };
                for (kind, field) in container.fields(value, 18)? {
                    if (kind, field.len()) != (1, 8) {
                        aside(Some(field));
                    }
                }
                match u16_at(value, 16) & 15 {
                    4 => _ = folders.insert(u64_at(value, 0), (number, name)),
                    _ => names.push((number, name, u64_at(value, 0))),
                }
            }
            // How much is in a folder.
            10 => {
                behind(key, 8);
                behind(value, 32);
            }
            // To which file one of its names belongs.
            12 => {
                behind(key, 8);
                behind(value, 8);
            }
            _ => {
                behind(key, 8);
                aside(Some(value));
            }
        }
        Ok(())
    })?;
    container.lost(&map)?;
    {
        // The folder on top of all has a name that is in no folder.
        let known = folders
            .iter()
            .map(|(number, (above, name))| (*number, *above, &name[..]));
        let known = known.chain(
            names
                .iter()
                .map(|(above, name, number)| (*number, *above, &name[..])),
        );
        let known: HashSet<(u64, u64, &str)> = known.collect();
        let without: HashSet<(u64, &str)> = known.iter().map(|(n, _, name)| (*n, *name)).collect();
        for (number, above, name) in &again {
            let is_known = match above {
                Some(above) => known.contains(&(*number, *above, name)),
                None => without.contains(&(*number, name)) || *number == ROOT && name == "root",
            };
            if !is_known {
                aside(Some(name.as_bytes()));
            }
        }
    }
    let mut shown = HashSet::from([ROOT]);
    volume.show_attributes(ROOT, top.trim_end_matches('/'), out)?;
    for (number, (above, name)) in &folders {
        out.pay(ENTRY)?;
        shown.insert(*number);
        let path = format!("{top}{}", path(&folders, *above, name, out)?);
        out.empty(&path);
        volume.show_attributes(*number, &path, out)?;
    }
    for (folder, name, number) in names {
        out.pay(ENTRY)?;
        shown.insert(number);
        let path = format!("{top}{}", path(&folders, folder, &name, out)?);
        volume.show(number, &path, out)?;
    }
    // One that was deleted while it was still open has no name any more.
    let is_lost =
        |(number, file): &(&u64, &File)| file.mode != 0o040_000 && !shown.contains(number);
    let mut lost: Vec<u64> = volume
        .files
        .iter()
        .filter(is_lost)
        .map(|(n, _)| *n)
        .collect();
    lost.sort_unstable();
    for number in lost {
        shown.insert(number);
        volume.show(number, &format!("{top}(lost)/{number}"), out)?;
    }
    for number in volume.attributes.keys() {
        if !shown.contains(number) {
            volume.show_attributes(*number, &format!("{top}(lost)/{number}"), out)?;
        }
    }
    // Contents that are of nothing.
    let mut known: HashSet<u64> = volume.files.values().map(|file| file.contents).collect();
    known.extend(
        volume
            .attributes
            .values()
            .flatten()
            .filter_map(|(_, value)| match value {
                Value::There(number, _) => Some(*number),
                Value::Here(_) => None,
            }),
    );
    for (number, pieces) in &volume.extents {
        if !known.contains(number) {
            let end = pieces.last_key_value();
            let end = end.map_or(0, |(start, (_, length))| start.saturating_add(*length));
            volume.give(*number, end, &format!("{top}(lost)/contents {number}"), out);
        }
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
    fn places(&self, number: u64, size: u64) -> io::Result<Runs> {
        let mut places = Runs::default();
        let mut done = 0;
        for (start, (block, length)) in self.extents.get(&number).into_iter().flatten() {
            self.container.meter.pay(64)?;
            places.add(None, start.checked_sub(done).ok_or_else(damaged)?)?;
            let at = block.checked_mul(self.container.block);
            let at = match block {
                0 => None,
                _ => Some(at.ok_or_else(damaged)?),
            };
            places.add(at, *length)?;
            done = start.checked_add(*length).ok_or_else(damaged)?;
        }
        places.add(None, size.saturating_sub(done))?;
        Ok(places)
    }

    fn give(&self, number: u64, size: u64, path: &str, out: &mut dyn Out) {
        match self.places(number, size) {
            Ok(places) => {
                self.slack(&places, size, path, out);
                out.file(path, &mut Pieces::new(self.container.disk, places, size));
            }
            Err(_) => out.missed(path, BROKEN),
        }
    }

    fn slack(&self, places: &Runs, size: u64, path: &str, out: &mut dyn Out) {
        if super::slack(self.container.disk, places, size, path, out).is_err() {
            out.missed(path, BROKEN);
        }
    }

    fn show_attributes(&self, number: u64, path: &str, out: &mut dyn Out) -> io::Result<()> {
        for (name, value) in self.attributes.get(&number).into_iter().flatten() {
            self.show_value(path, name, value, out)?;
        }
        Ok(())
    }

    fn show_value(
        &self,
        path: &str,
        name: &str,
        value: &Value,
        out: &mut dyn Out,
    ) -> io::Result<()> {
        out.pay(ENTRY)?;
        match value {
            Value::Here(bytes) => {
                out.pay(bytes.len())?;
                show_attribute(path, name, bytes.clone(), out);
            }
            Value::There(number, size) => {
                self.give(*number, *size, &attribute_name(path, name), out);
            }
        }
        Ok(())
    }

    fn show(&self, number: u64, path: &str, out: &mut dyn Out) -> io::Result<()> {
        let Some(file) = self.files.get(&number) else {
            out.missed(path, BROKEN);
            return Ok(());
        };
        let attributes = self.attributes.get(&number).map_or(&[][..], |a| a);
        let fork = attributes.iter().find(|(name, _)| name == RESOURCES);
        let fork = fork.map(|(_, fork)| fork);
        let is_link = file.mode == 0o120_000;
        let (mut is_packed, mut is_done) = (false, false);
        for (name, value) in attributes {
            match &name[..] {
                apple::PACKED if file.is_packed && !is_packed => {
                    is_packed = true;
                    if self.unpacked(value, fork, path, out).is_err() {
                        out.missed(path, BROKEN);
                    }
                }
                LINK if is_link && !is_done => {
                    is_done = true;
                    match value {
                        Value::Here(to) => link(path, &mut &to[..], out)?,
                        Value::There(number, size) => match self.places(*number, *size) {
                            Ok(places) => {
                                let disk = self.container.disk;
                                self.slack(&places, *size, path, out);
                                link(path, &mut Pieces::new(disk, places, *size), out)?;
                            }
                            Err(_) => out.missed(path, BROKEN),
                        },
                    }
                }
                // Below, or above if it is what the file is packed in.
                RESOURCES => {}
                _ => self.show_value(path, name, value, out)?,
            }
        }
        if is_link && !is_done {
            out.missed(path, BROKEN);
        }
        if file.size > 0 || file.mode == 0o100_000 && !is_packed {
            self.give(file.contents, file.size, path, out);
        } else if !is_link && !is_packed {
            out.empty(path);
        }
        if let Some(fork) = fork.filter(|_| !is_packed) {
            let path = format!("{path}/{}", apple::FORK);
            match fork {
                Value::Here(bytes) => out.file(&path, &mut &bytes[..]),
                Value::There(number, size) => self.give(*number, *size, &path, out),
            }
        }
        Ok(())
    }

    /// The contents of a file that is compressed, and what its second fork has besides.
    fn unpacked(
        &self,
        about: &Value,
        fork: Option<&Value>,
        path: &str,
        out: &mut dyn Out,
    ) -> io::Result<()> {
        let disk = self.container.disk;
        let spread = |number: u64, size: u64, out: &mut dyn Out| -> io::Result<Spread> {
            let places = self.places(number, size)?;
            self.slack(&places, size, &format!("{path} (packed)"), out);
            Ok(Spread::new(disk, places, size))
        };
        let meter = &self.container.meter;
        let about = match about {
            Value::Here(bytes) => bytes.clone(),
            Value::There(number, size) => bytes(
                &spread(*number, *size, out)?,
                0,
                (*size).min(1 << 20),
                meter,
            )?,
        };
        let fork = match fork {
            Some(Value::There(number, size)) => spread(*number, *size, out)?,
            // One that is this small has nothing of the file.
            Some(Value::Here(bytes)) => {
                out.file(&format!("{path}/{}", apple::FORK), &mut &bytes[..]);
                Spread::new(disk, Runs::default(), 0)
            }
            None => Spread::new(disk, Runs::default(), 0),
        };
        let used = match apple::open(&about, fork.clone(), meter)? {
            Ok(mut opened) => {
                out.file(path, &mut opened.content);
                if !is_empty(opened.about) {
                    out.file(&attribute_name(path, apple::PACKED), &mut opened.about);
                }
                opened.used
            }
            Err(reason) => {
                out.missed(path, reason);
                Vec::new()
            }
        };
        apple::rest(&fork, used, path, out)
    }
}
