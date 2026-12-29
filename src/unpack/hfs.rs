//! HFS+ and HFSX, the file systems of Macs before APFS, and still those of most of
//! their disk images. All files are in one tree, in the order of their folders.

use super::{
    apple, attribute_name,
    compress::Aside,
    damaged,
    disk::{array, bytes, has, Disk, Part, Pieces, Runs, Spread},
    has_content, is_empty, link, parts, show_attribute,
    tree::BROKEN,
    used::{Rest, Used},
    Meter, Out,
};
use crate::shortened;
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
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
const ALLOCATION: u32 = 6;
const STARTUP: u32 = 7;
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
    fn new(bytes: &[u8], aside: &mut Aside) -> Self {
        Self {
            size: big64(bytes, 0),
            blocks: big32(bytes, 12),
            pieces: pieces(&bytes[16..80], aside),
        }
    }
}

/// The first that has no blocks ends them. What stands behind it goes to `aside`.
fn pieces(bytes: &[u8], aside: &mut Aside) -> Vec<(u32, u32)> {
    let pieces = bytes.as_chunks::<8>().0.iter();
    let pieces = pieces.map(|piece| (big32(piece, 0), big32(piece, 4)));
    let pieces: Vec<_> = pieces.take_while(|(_, count)| *count > 0).collect();
    aside.add(&bytes[8 * pieces.len()..]);
    pieces
}

/// Whose pieces, of which fork.
type More = BTreeMap<(u32, u8), Vec<(u32, Vec<(u32, u32)>)>>;

struct Volume<'a> {
    disk: &'a dyn Disk,
    meter: Meter,
    block: u64,
    more: More,
    /// Those of them that something asked for.
    asked: RefCell<HashSet<(u32, u8)>>,
    /// The blocks that something is in.
    used: RefCell<Used>,
}

/// Takes an entry of a tree, and says how much of it was understood.
type Each<'a> = dyn FnMut(&[u8], &mut dyn Out) -> io::Result<usize> + 'a;

/// One piece of a tree. All are of the same size.
struct Node {
    bytes: Vec<u8>,
    /// Where each entry starts, and where the last one ends.
    places: Vec<usize>,
}

/// What each has in front.
const NODE: usize = 14;
/// What the first one says of the tree, what others may write there, and which are used.
const ABOUT: std::ops::Range<usize> = 14..120;
const NOTES: std::ops::Range<usize> = 120..248;

impl Node {
    fn new(bytes: Vec<u8>) -> Option<Self> {
        let count = usize::from(big16(&bytes, 10));
        // Where each entry starts is written from the end on.
        let table = bytes.len().checked_sub(2 * count + 2);
        let table = table.filter(|at| *at >= NODE)?;
        let place = |index: usize| usize::from(big16(&bytes, bytes.len() - 2 * index - 2));
        let places: Vec<usize> = (0..=count).map(place).collect();
        let is_ordered = places.is_sorted() && places.first() == Some(&NODE);
        (is_ordered && places[count] <= table).then_some(Self { bytes, places })
    }

    /// Whether what is in front says what it is, and where it is among the others.
    fn is_head(&self, before: u32, level: u16) -> bool {
        let kind = match level {
            // The first one of all, and those that go on with the map in it.
            0 if before == 0 && self.places.len() == 4 => 1,
            0 => 2,
            1 => 0xff,
            _ => 0,
        };
        big32(&self.bytes, 4) == before
            && self.bytes[8..10] == [kind, level as u8]
            && self.bytes[12..NODE] == [0; 2]
    }

    fn kind(&self) -> u8 {
        self.bytes[8]
    }

    fn next(&self) -> u32 {
        big32(&self.bytes, 0)
    }

    fn entries(&self) -> impl Iterator<Item = (usize, &[u8])> {
        let places = self.places.windows(2);
        places.map(|pair| (pair[0], &self.bytes[pair[0]..pair[1]]))
    }

    /// Between the last entry and the places.
    fn free(&self) -> std::ops::Range<usize> {
        let end = self.bytes.len() - 2 * self.places.len();
        self.places[self.places.len() - 1]..end
    }
}

/// What of a node nobody understood.
struct Left(Rest);

impl Left {
    fn add(&mut self, node: &[u8], number: u64, place: std::ops::Range<usize>) -> io::Result<()> {
        let bytes = node.get(place.clone()).unwrap_or_default();
        let at = number * node.len() as u64 + place.start as u64;
        self.0.add(at, bytes)
    }

    fn free(&mut self, node: &Node, number: u64) -> io::Result<()> {
        let place = node.free();
        let at = number * node.bytes.len() as u64 + place.start as u64;
        self.0.free(at, node.bytes.get(place).unwrap_or_default())
    }

    fn add_head(&mut self, node: &[u8], number: u64, is_known: bool) -> io::Result<()> {
        match is_known {
            true => Ok(()),
            false => self.add(node, number, 0..NODE),
        }
    }

    /// What stands behind the part of an entry that is known, and then all of the entry,
    /// since what is hidden could begin in front of that.
    fn add_behind(
        &mut self,
        node: &[u8],
        number: u64,
        entry: std::ops::Range<usize>,
        known: usize,
    ) -> io::Result<()> {
        let start = entry.start + known;
        if is_empty(node.get(start..entry.end).unwrap_or_default()) {
            return Ok(());
        }
        self.add(node, number, start..entry.end)?;
        self.add(node, number, entry)
    }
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

/// The value of an extended attribute.
enum Value {
    Here(Vec<u8>),
    There(Fork),
}

/// By the number of whose they are, in the order of their names.
type Attributes = BTreeMap<u32, Vec<(String, Value)>>;

impl<'a> Volume<'a> {
    /// Where the pieces of a fork are, and those that the head has no room for.
    fn places(&self, number: u32, kind: u8, fork: &Fork) -> io::Result<Runs> {
        let mut all = Runs::default();
        let mut count = 0_u32;
        let mut add = |pieces: &[(u32, u32)]| -> io::Result<u32> {
            for (start, blocks) in pieces {
                count = count.checked_add(*blocks).ok_or_else(damaged)?;
                let place = |blocks: u32| u64::from(blocks) * self.block;
                all.add(Some(place(*start)), place(*blocks))?;
            }
            Ok(count)
        };
        if self.more.contains_key(&(number, kind)) {
            self.asked.borrow_mut().insert((number, kind));
        }
        let mut done = add(&fork.pieces)?;
        if done >= fork.blocks && self.more.contains_key(&(number, kind)) {
            // Nobody would see those.
            return Err(damaged());
        }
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
        all.each(&mut |at, size| self.used.borrow_mut().mark(at, size, &self.meter))?;
        Ok(all)
    }

    /// What stands behind the end of a fork, in the last of its blocks or in more of them.
    fn slack(
        &self,
        number: u32,
        kind: u8,
        fork: &Fork,
        path: &str,
        out: &mut dyn Out,
    ) -> io::Result<()> {
        // Whoever reads the fork says if it has no place.
        let Ok(places) = self.places(number, kind, fork) else {
            out.missed(path, BROKEN);
            return Ok(());
        };
        super::slack(self.disk, &places, fork.size, path, out)
    }

    fn fork(&self, number: u32, kind: u8, fork: &Fork) -> io::Result<Spread<'a>> {
        let places = self.places(number, kind, fork)?;
        Ok(Spread::new(self.disk, places, fork.size))
    }

    /// Every entry of a tree, in its order. `name` is what the tree is called.
    fn tree(
        &self,
        number: u32,
        fork: &Fork,
        name: &str,
        out: &mut dyn Out,
        each: &mut Each,
    ) -> io::Result<()> {
        self.slack(number, 0, fork, name, out)?;
        if fork.size == 0 {
            return Ok(());
        }
        let tree = self.fork(number, 0, fork)?;
        let head: [u8; 36] = array(&tree, 0)?;
        let (first, size) = (big32(&head, 24), u64::from(big16(&head, 32)));
        if !size.is_power_of_two() || !(512..=32 << 10).contains(&size) {
            return Err(damaged());
        }
        let all = tree.size() / size;
        let read = |number: u32| bytes(&tree, u64::from(number) * size, size, &self.meter);
        let node = |number: u32| Node::new(read(number)?).ok_or_else(damaged);
        let first_of_all = read(0)?;
        let mut seen = Used::new(all, 1, out)?;
        // For where the rest is.
        out.hold(Rest::MEMORY)?;
        let mut rest = Left(Rest::default());
        if all * size < tree.size() {
            let end = bytes(&tree, all * size, tree.size() - all * size, &self.meter)?;
            rest.0.add(all * size, &end)?;
        }

        let (mut next, mut before) = (first, 0);
        let mut entries = 0;
        while next != 0 {
            let leaf = node(next)?;
            // A chain that comes back goes round.
            if leaf.kind() != 0xff || !seen.mark_one(next.into()) {
                return Err(damaged());
            }
            for (at, entry) in leaf.entries() {
                self.meter.pay(ENTRY)?;
                let known = each(entry, out)?;
                rest.add_behind(&leaf.bytes, next.into(), at..at + entry.len(), known)?;
            }
            rest.free(&leaf, next.into())?;
            rest.add_head(&leaf.bytes, next.into(), leaf.is_head(before, 1))?;
            entries += leaf.places.len() as u32 - 1;
            (before, next) = (next, leaf.next());
        }

        // Those above the leaves say with which entry each of those below begins. They are
        // read one level after the other, each from its first to its last.
        let (root, depth) = (big32(&head, 16), big16(&head, 14));
        let mut waiting = VecDeque::from([(root, depth)]);
        let mut above_it = (0, 0, 0);
        while let Some((number, level)) = waiting.pop_front() {
            if number == 0 || u64::from(number) >= all || !seen.mark_one(number.into()) {
                continue;
            }
            // Nothing is read by these, so one that is damaged is only shown.
            let bytes = read(number)?;
            let Some(above) = Node::new(bytes.clone()) else {
                rest.add(&bytes, number.into(), 0..bytes.len())?;
                continue;
            };
            for (at, entry) in above.entries() {
                self.meter.pay(ENTRY)?;
                let length = (usize::from(big16(entry, 0)) + 2).next_multiple_of(2);
                let below = u64::from(big32(entry, length));
                let is_key = entry.len() >= length + 4
                    && has(&tree, below * size + NODE as u64, &entry[..length]);
                let known = if is_key { length + 4 } else { 0 };
                rest.add_behind(&above.bytes, number.into(), at..at + entry.len(), known)?;
                waiting.push_back((below as u32, level.saturating_sub(1)));
            }
            rest.free(&above, number.into())?;
            let (before, height, next) = above_it;
            let before = if height == level { before } else { 0 };
            // The one before it names this one as the next, and the last of a level none.
            let is_next = next == if before == 0 { 0 } else { number };
            let is_head = above.is_head(before, level) && level <= 255 && is_next;
            rest.add_head(&above.bytes, number.into(), is_head)?;
            above_it = (number, level, above.next());
        }

        // The first one, and those that go on with which are used.
        let mut map = Vec::new();
        let (mut next, mut last) = (0, 0);
        while seen.mark_one(next.into()) {
            let bytes = read(next)?;
            let Some(about) = Node::new(bytes.clone()) else {
                rest.add(&bytes, next.into(), 0..bytes.len())?;
                break;
            };
            let end = about.free().start;
            let start = if next == 0 { NOTES.end } else { NODE };
            map.push((
                next,
                about.bytes.get(start..end).unwrap_or_default().to_vec(),
            ));
            if next == 0 {
                rest.add(&about.bytes, 0, ABOUT.end - 64..ABOUT.end)?;
                rest.add(&about.bytes, 0, NOTES)?;
            }
            rest.free(&about, next.into())?;
            rest.add_head(&about.bytes, next.into(), about.is_head(last, 0))?;
            (last, next) = (next, about.next());
            if u64::from(next) >= all {
                break;
            }
        }
        // What the first one says of the tree. Just above the leaves is the second level.
        let levels = match (first, root) {
            (0, 0) => 0,
            (0, _) => u16::MAX,
            (first, root) if first == root => 1,
            _ if above_it.1 == 2 => depth,
            _ => u16::MAX,
        };
        // The longest key, and whether keys and those above the leaves differ in length.
        let (key, how) = match number {
            EXTENTS => (10, 2),
            CATALOG => (516, 6),
            _ => (266, 6),
        };
        // Names are compared with or without their case.
        let is_order = match first_of_all[51] {
            0 => true,
            0xbc | 0xcf => number == CATALOG,
            _ => false,
        };
        let is_kind = depth == levels
            && is_order
            && big16(&first_of_all, 34) == key
            && first_of_all[50] == 0
            && big32(&first_of_all, 52) == how;
        let free = (0..all).filter(|number| !seen.is_marked(*number)).count() as u32;
        let says = [(20, entries), (28, before), (36, all as u32), (40, free)];
        if !is_kind || says.iter().any(|(at, is)| big32(&first_of_all, *at) != *is) {
            rest.add(&first_of_all, 0, ABOUT)?;
        }
        rest.add(&first_of_all, 0, 44..46)?;
        for number in 0..all {
            if !seen.is_marked(number) {
                self.meter.pay(64)?;
                let node = read(number as u32)?;
                rest.add(&node, number, 0..node.len())?;
            }
        }
        let bits: Vec<u8> = map.iter().flat_map(|(_, bits)| bits).copied().collect();
        let is_map = seen.is_map(&bits, &self.meter)?;
        if !is_map {
            out.file(&format!("{name} (map)"), &mut &bits[..]);
        }
        rest.0.show(&tree, &format!("{name} (unused)"), out);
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
        between(disk, HEAD + 162, start, "(around it)", out)?;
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
    // What stands where nothing is read.
    let mut aside = Aside::default();
    let mut volume = Volume {
        disk,
        meter: out.meter(),
        block,
        more: More::new(),
        asked: RefCell::default(),
        used: RefCell::new(Used::new(end, block, out)?),
    };
    around(&volume, &head, end, out)?;
    let mut more = More::new();
    let fork = Fork::new(&head[192..], &mut aside);
    volume.tree(EXTENTS, &fork, "(extents)", out, &mut |entry, out| {
        let about = entry.get(..76).ok_or_else(damaged)?;
        out.hold(ENTRY as u64)?;
        if big16(about, 0) != 10 {
            aside.add(&about[..2]);
        }
        aside.add(&about[3..4]);
        let pieces = pieces(&about[12..76], &mut aside);
        let known = more.entry((big32(about, 4), about[2])).or_default();
        known.push((big32(about, 8), pieces));
        Ok(76)
    })?;
    volume.more = more;
    // For the one that is read, and the second fork of it.
    out.hold(3 * Runs::MEMORY)?;
    let fork = Fork::new(&head[352..], &mut aside);
    let mut attributes = attributes(&volume, &fork, &mut aside, out)?;
    // For computers that know nothing else of this.
    let startup = Fork::new(&head[432..], &mut aside);
    if startup.size > 0 {
        give(&volume, STARTUP, 0, &startup, "(startup)", out);
    }
    volume.slack(STARTUP, 0, &startup, "(startup)", out)?;

    let mut folders: BTreeMap<u32, (u32, String)> = BTreeMap::new();
    let mut files = Vec::new();
    let mut threads: Vec<(bool, u32, u32, String)> = Vec::new();
    let mut ways = HashSet::new();
    // How many entries each folder has, and how many of them are folders.
    let mut counts: Vec<(u32, u32, u32)> = Vec::new();
    let fork = Fork::new(&head[272..], &mut aside);
    volume.tree(CATALOG, &fork, "(catalog)", out, &mut |entry, out| {
        let length = usize::from(big16(entry, 0)) + 2;
        let start = length.next_multiple_of(2);
        let about = entry.get(start..).ok_or_else(damaged)?;
        let known = entry.get(6..length).and_then(name).ok_or_else(damaged)?;
        aside.add(&entry[8 + 2 * usize::from(big16(entry, 6))..length]);
        out.hold((2 * ENTRY + known.len()) as u64)?;
        let folder = big32(entry, 2);
        let size = match big16(about, 0) {
            1 => {
                let about = about.get(..88).ok_or_else(damaged)?;
                aside.add(&about[2..3]);
                aside.add(&about[80..83]);
                counts.push((big32(about, 8), big32(about, 4), big32(about, 84)));
                let before = folders.insert(big32(about, 8), (folder, known));
                if let Some((_, name)) = before {
                    aside.add(name.as_bytes());
                }
                88
            }
            2 => {
                let about = about.get(..248).ok_or_else(damaged)?;
                aside.add(&about[2..3]);
                aside.add(&about[4..8]);
                aside.add(&about[80..83]);
                aside.add(&about[84..88]);
                files.push(File {
                    folder,
                    name: known,
                    number: big32(about, 8),
                    mode: big16(about, 42),
                    is_packed: about[41] & 0x20 != 0,
                    linked: (about[48..56] == *b"hlnkhfs+").then(|| big32(about, 44)),
                    data: Fork::new(&about[88..], &mut aside),
                    second: Fork::new(&about[168..], &mut aside),
                });
                248
            }
            // The way back from a number to its name.
            3 | 4 => {
                aside.add(known.as_bytes());
                let to = about.get(8..).and_then(name).ok_or_else(damaged)?;
                aside.add(&about[2..4]);
                let size = 10 + 2 * usize::from(big16(about, 8));
                // There is one for each number.
                if !ways.insert(folder) {
                    aside.add(&about[..size]);
                }
                out.hold(to.len() as u64)?;
                threads.push((big16(about, 0) == 3, folder, big32(about, 4), to));
                size
            }
            _ => return Err(damaged()),
        };
        Ok(start + size)
    })?;
    {
        let named = files
            .iter()
            .map(|file| (file.number, (file.folder, &file.name)));
        let named: HashMap<u32, (u32, &String)> = named.collect();
        out.hold(64 * files.len() as u64)?;
        for (is_folder, number, above, name) in &threads {
            let folder = folders.get(number).map(|(above, name)| (*above, name));
            let known = match is_folder {
                true => folder,
                false => named.get(number).copied(),
            };
            if known != Some((*above, name)) {
                aside.add(name.as_bytes());
            }
        }
    }

    let (mut all, mut above) = (HashMap::new(), HashMap::new());
    for (folder, _) in folders.values() {
        *all.entry(*folder).or_insert(0) += 1;
        *above.entry(*folder).or_insert(0) += 1;
    }
    for file in &files {
        *all.entry(file.folder).or_insert(0) += 1;
    }
    for (number, entries, inner) in counts {
        let is = |known: &HashMap<u32, u32>| known.get(&number).copied().unwrap_or(0);
        if entries != is(&all) {
            aside.add(&entries.to_be_bytes());
        }
        // Not every disk counts these.
        if inner != 0 && inner != is(&above) {
            aside.add(&inner.to_be_bytes());
        }
    }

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
    for (number, (above, name)) in &folders {
        out.pay(ENTRY)?;
        let path = match *number {
            ROOT => String::new(),
            _ => path(&folders, *above, name, out)?,
        };
        if !path.is_empty() {
            out.empty(&path);
        }
        for (name, value) in attributes.remove(number).unwrap_or_default() {
            show_value(&volume, &path, &name, &value, out)?;
        }
    }
    let mut shown = HashSet::new();
    for (index, file) in files.iter().enumerate() {
        out.pay(ENTRY)?;
        // It is shown under each of its names.
        if named.contains(&index) {
            continue;
        }
        let path = path(&folders, file.folder, &file.name, out)?;
        let content = file.linked.and_then(|number| linked.get(&number));
        let content = content.map_or(file, |index| &files[*index]);
        out.hold(32)?;
        shown.insert(content.number);
        let known = attributes.get(&content.number).map_or(&[][..], |a| a);
        show(&volume, content, known, &path, out)?;
    }
    attributes.retain(|number, _| !shown.contains(number));
    for (number, known) in attributes {
        for (name, value) in known {
            show_value(&volume, &format!("(lost)/{number}"), &name, &value, out)?;
        }
    }
    // Pieces that nothing asked for.
    let asked = volume.asked.take();
    let lost = volume.more.keys().filter(|which| !asked.contains(which));
    let lost = lost.map(|(number, _)| *number);
    let lost: BTreeSet<u32> = lost.collect();
    for number in lost {
        out.missed(
            &format!("(lost)/{number}"),
            "has a place on the disk, and is in no folder",
        );
    }
    parts(&aside, "(records)", out);
    map(
        &volume,
        &Fork::new(&head[112..], &mut Aside::default()),
        out,
    )?;
    super::behind(disk, end, out)
}

/// Show what is between these two places, if there is anything.
fn between(disk: &dyn Disk, from: u64, to: u64, name: &str, out: &mut dyn Out) -> io::Result<()> {
    let part = Part::new(disk, from, to.saturating_sub(from));
    if has_content(&part, 0, &out.meter())? {
        out.file(name, &mut Pieces::whole(&part));
    }
    Ok(())
}

/// The first and the last blocks, which have the head and a copy of it.
fn around(volume: &Volume, head: &[u8; 512], end: u64, out: &mut dyn Out) -> io::Result<()> {
    let (disk, block, meter) = (volume.disk, volume.block, &volume.meter);
    let (first, last) = (
        (HEAD + 512).next_multiple_of(block),
        end.saturating_sub(HEAD),
    );
    volume.used.borrow_mut().mark(0, first, meter)?;
    volume.used.borrow_mut().mark(last, HEAD, meter)?;
    between(disk, HEAD + 512, first, "(head)", out)?;
    between(disk, last - last % block, last, "(end)", out)?;
    between(disk, last + 512, end, "(end)", out)?;
    // What it was when it was made, and where everything is.
    let is_copy = |copy: &[u8; 512]| {
        [0..4, 40..48, 80..512]
            .iter()
            .all(|part| copy[part.clone()] == head[part.clone()])
    };
    match array::<512>(disk, last) {
        Ok(copy) if !is_copy(&copy) && !is_empty(&copy) => {
            out.file("(end)/head", &mut &copy[..]);
        }
        _ => {}
    }
    Ok(())
}

/// Which blocks are used, if that isn't what was found.
fn map(volume: &Volume, fork: &Fork, out: &mut dyn Out) -> io::Result<()> {
    volume.slack(ALLOCATION, 0, fork, "(map)", out)?;
    let map = volume.fork(ALLOCATION, 0, fork)?;
    let bits = bytes(&map, 0, map.size(), &volume.meter)?;
    if !volume.used.borrow().is_map(&bits, &volume.meter)? {
        out.file("(map)", &mut &bits[..]);
    }
    Ok(())
}

fn path(
    folders: &BTreeMap<u32, (u32, String)>,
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

fn attributes(
    volume: &Volume,
    fork: &Fork,
    aside: &mut Aside,
    out: &mut dyn Out,
) -> io::Result<Attributes> {
    let (mut all, mut has_more) = (Attributes::new(), false);
    volume.tree(ATTRIBUTES, fork, "(attributes)", out, &mut |entry, out| {
        let length = usize::from(big16(entry, 0)) + 2;
        let known = entry.get(12..length).and_then(name).ok_or_else(damaged)?;
        aside.add(&entry[2..4]);
        aside.add(&entry[14 + 2 * usize::from(big16(entry, 12))..length]);
        let start = length.next_multiple_of(2);
        let about = entry.get(start..).ok_or_else(damaged)?;
        aside.add(about.get(4..8).unwrap_or_default());
        let (value, size) = match big32(about, 0) {
            0x10 => {
                aside.add(about.get(8..12).unwrap_or_default());
                let size = big32(about, 12) as usize;
                let bytes = about.get(16..).and_then(|bytes| bytes.get(..size));
                (Value::Here(bytes.ok_or_else(damaged)?.to_vec()), 16 + size)
            }
            0x20 => {
                let fork = about.get(8..88).ok_or_else(damaged)?;
                (Value::There(Fork::new(fork, aside)), 88)
            }
            // More pieces of one that came before, which is damaged without them.
            0x30 => {
                has_more = true;
                return Ok(start + 72);
            }
            _ => return Err(damaged()),
        };
        out.hold((ENTRY + entry.len()) as u64)?;
        let list = all.entry(big32(entry, 4)).or_default();
        list.push((known, value));
        Ok(start + size)
    })?;
    if has_more {
        out.missed("(attributes)", "are in many pieces, which are not read yet");
    }
    Ok(all)
}

fn show_value(
    volume: &Volume,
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
        Value::There(fork) => {
            let path = attribute_name(path, name);
            give(volume, ATTRIBUTES, 0, fork, &path, out);
            volume.slack(ATTRIBUTES, 0, fork, &path, out)?;
        }
    }
    Ok(())
}

fn give(volume: &Volume, number: u32, kind: u8, fork: &Fork, path: &str, out: &mut dyn Out) {
    match volume.places(number, kind, fork) {
        Ok(places) => out.file(path, &mut Pieces::new(volume.disk, places, fork.size)),
        Err(_) => out.missed(path, BROKEN),
    }
}

/// The contents of a file that is compressed, and what its second fork has besides.
fn unpacked(
    volume: &Volume,
    file: &File,
    value: &Value,
    path: &str,
    out: &mut dyn Out,
) -> io::Result<()> {
    let about = match value {
        Value::Here(bytes) => bytes.clone(),
        Value::There(fork) => {
            let about = volume.fork(ATTRIBUTES, 0, fork)?;
            bytes(&about, 0, about.size().min(1 << 20), &volume.meter)?
        }
    };
    let second = volume.fork(file.number, 0xff, &file.second)?;
    let used = match apple::open(&about, second.clone(), &volume.meter)? {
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
    apple::rest(&second, used, path, out)
}

fn show(
    volume: &Volume,
    file: &File,
    attributes: &[(String, Value)],
    path: &str,
    out: &mut dyn Out,
) -> io::Result<()> {
    let mut is_done = false;
    for (name, value) in attributes {
        if name != apple::PACKED || !file.is_packed || is_done {
            show_value(volume, path, name, value, out)?;
            continue;
        }
        is_done = true;
        if unpacked(volume, file, value, path, out).is_err() {
            out.missed(path, BROKEN);
        }
    }
    if file.data.size > 0 || !is_done {
        match file.mode & 0o170_000 {
            0o120_000 => match volume.places(file.number, 0, &file.data) {
                Ok(places) => {
                    let mut content = Pieces::new(volume.disk, places, file.data.size);
                    link(path, &mut content, out)?;
                }
                Err(_) => out.missed(path, BROKEN),
            },
            _ => give(volume, file.number, 0, &file.data, path, out),
        }
    }
    volume.slack(file.number, 0, &file.data, path, out)?;
    let fork = format!("{path}/{}", apple::FORK);
    volume.slack(file.number, 0xff, &file.second, &fork, out)?;
    // Of one that is compressed it was looked at above.
    if file.second.size > 0 && !is_done {
        give(volume, file.number, 0xff, &file.second, &fork, out);
    }
    Ok(())
}
