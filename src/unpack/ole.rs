//! Compound files, in which Windows keeps installers, old Office documents and more:
//! a small file system of its own, with chains of sectors like FAT.

use super::{
    damaged,
    disk::{array, bytes, has, u16_at, u32_at, u64_at, Disk, Pieces, Runs},
    used::Used,
    Meter, Out,
};
use std::{collections::HashSet, io, rc::Rc};

const MARK: &[u8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1";
/// The highest number of a sector. Those above it have a meaning.
const LAST: u32 = 0xffff_fffa;
const NOTHING: u32 = u32::MAX;
const MAX_DEPTH: usize = 64;
/// What it costs to list a stream.
const LISTED: usize = 512;

pub fn is_ole(disk: &dyn Disk) -> bool {
    has(disk, 0, MARK)
}

/// Whether this can be the header of one, for those who come upon the mark somewhere.
pub fn is_header(head: &[u8]) -> bool {
    let sizes = (u16_at(head, 26), u16_at(head, 30), u16_at(head, 32));
    u16_at(head, 28) == 0xfffe && matches!(sizes, (3, 9, 6) | (4, 12, 6))
}

/// One of the files, with its folders if it is in some.
pub struct Stream {
    name: Vec<u16>,
    folder: usize,
    pub size: u64,
    start: u32,
}

pub struct Ole<'a> {
    pub disk: &'a dyn Disk,
    meter: Meter,
    sector: u64,
    next: Rc<Vec<u32>>,
    /// Small streams are together in one, in pieces of this size.
    small: u64,
    next_small: Vec<u32>,
    /// Where each piece of that one starts in it, and in the file.
    together: Vec<(u64, u64)>,
    below: u64,
    /// The name of each folder, and which it is in. The first is the top.
    folders: Vec<(Vec<u16>, usize)>,
    pub streams: Vec<Stream>,
    /// Where the lists are that all of this is made of.
    lists: Vec<(u64, u64)>,
    /// All small streams together.
    all_small: Stream,
}

impl<'a> Ole<'a> {
    pub fn new(disk: &'a dyn Disk, meter: &Meter) -> io::Result<Self> {
        let head: [u8; 512] = array(disk, 0)?;
        let (version, shift, small) = (u16_at(&head, 26), head[30], head[32]);
        if !matches!((version, shift), (3, 9) | (4, 12)) || small != 6 {
            return Err(damaged());
        }
        let mut ole = Self {
            disk,
            meter: meter.clone(),
            sector: 1 << shift,
            next: Rc::default(),
            small: 1 << small,
            next_small: Vec::new(),
            together: Vec::new(),
            below: u32_at(&head, 56).into(),
            folders: vec![(Vec::new(), 0)],
            streams: Vec::new(),
            lists: vec![(0, 1 << shift)],
            all_small: Stream {
                name: Vec::new(),
                folder: 0,
                size: u64::MAX,
                start: LAST,
            },
        };
        ole.next = Rc::new(ole.table(&head)?);
        let runs = ole.chain(u32_at(&head, 60))?;
        ole.next_small = numbers(&ole.content(&runs)?);
        let folder = ole.chain(u32_at(&head, 48))?;
        ole.lists.extend(runs.into_iter().chain(folder.clone()));
        let folder = ole.content(&folder)?;
        let entries = folder.as_chunks::<128>().0;
        let root = entries.first().filter(|root| root[66] == 5);
        let root = root.ok_or_else(damaged)?;
        let mut at = 0;
        for (place, size) in ole.chain(u32_at(root, 116))? {
            ole.together.push((at, place));
            at += size;
        }
        ole.together.push((at, disk.size()));
        ole.all_small.start = u32_at(root, 116);
        ole.list(entries, u32_at(root, 76))?;
        Ok(ole)
    }

    /// Which sector comes after which. The sectors of this table are named in the
    /// header, and those for which that has no room in a chain.
    fn table(&mut self, head: &[u8]) -> io::Result<Vec<u32>> {
        let sectors = self.disk.size() / self.sector;
        let mut places = numbers(&head[76..]);
        let mut more = u32_at(head, 68);
        let mut left = sectors / (self.sector / 4) + 2;
        while more < LAST {
            left = left.checked_sub(1).ok_or_else(damaged)?;
            let mut names = numbers(&self.sector(more)?);
            self.lists.push((self.at(more), self.sector));
            more = names.pop().ok_or_else(damaged)?;
            places.extend(names);
        }
        places.retain(|place| *place < LAST);
        if places.len() as u64 > sectors {
            return Err(damaged());
        }
        let mut next = Vec::new();
        for place in places {
            next.extend(numbers(&self.sector(place)?));
            self.lists.push((self.at(place), self.sector));
        }
        Ok(next)
    }

    fn at(&self, sector: u32) -> u64 {
        (u64::from(sector) + 1) * self.sector
    }

    fn sector(&self, number: u32) -> io::Result<Vec<u8>> {
        bytes(self.disk, self.at(number), self.sector, &self.meter)
    }

    /// The sectors from this one on, as places and sizes.
    fn chain(&self, start: u32) -> io::Result<Vec<(u64, u64)>> {
        self.follow(start, &self.next, self.sector, |number| self.at(number))
    }

    fn follow(
        &self,
        mut number: u32,
        next: &[u32],
        size: u64,
        at: impl Fn(u32) -> u64,
    ) -> io::Result<Vec<(u64, u64)>> {
        let mut runs: Vec<(u64, u64)> = Vec::new();
        let mut left = next.len();
        while number < LAST {
            // One that is longer than all there are goes round.
            left = left.checked_sub(1).ok_or_else(damaged)?;
            self.meter.pay(8)?;
            let place = at(number);
            match runs.last_mut() {
                Some((start, length)) if *start + *length == place => *length += size,
                _ => runs.push((place, size)),
            }
            number = *next.get(number as usize).ok_or_else(damaged)?;
        }
        Ok(runs)
    }

    fn content(&self, runs: &[(u64, u64)]) -> io::Result<Vec<u8>> {
        let mut content = Vec::new();
        for (at, size) in runs {
            // The file can end in the middle of the last one.
            let size = (*size).min(self.disk.size().saturating_sub(*at));
            content.extend(bytes(self.disk, *at, size, &self.meter)?);
        }
        Ok(content)
    }

    fn list(&mut self, entries: &[[u8; 128]], first: u32) -> io::Result<()> {
        let mut seen = HashSet::new();
        let mut waiting = vec![(first, 0, 0)];
        while let Some((number, folder, depth)) = waiting.pop() {
            if number == NOTHING {
                continue;
            }
            self.meter.pay(LISTED)?;
            let entry = entries.get(number as usize).ok_or_else(damaged)?;
            if !seen.insert(number) || depth > MAX_DEPTH {
                return Err(damaged());
            }
            let length = usize::from(u16_at(entry, 64)).min(64);
            let name = entry[..length].as_chunks().0.iter();
            let name = name.map(|unit| u16::from_le_bytes(*unit));
            let name = name.take_while(|unit| *unit != 0).collect();
            waiting.push((u32_at(entry, 68), folder, depth));
            waiting.push((u32_at(entry, 72), folder, depth));
            match entry[66] {
                1 => {
                    waiting.push((u32_at(entry, 76), self.folders.len(), depth + 1));
                    self.folders.push((name, folder));
                }
                2 => self.streams.push(Stream {
                    name,
                    folder,
                    start: u32_at(entry, 116),
                    // The first form only has half of it, and the rest can be anything.
                    size: match self.sector {
                        512 => u32_at(entry, 120).into(),
                        _ => u64_at(entry, 120),
                    },
                }),
                _ => return Err(damaged()),
            }
        }
        Ok(())
    }

    /// Its name, behind those of the folders that it is in.
    pub fn path<'b>(&'b self, stream: &'b Stream) -> Vec<&'b [u16]> {
        let mut path = vec![&stream.name[..]];
        let mut folder = stream.folder;
        while folder != 0 {
            let (name, above) = &self.folders[folder];
            path.push(name);
            folder = *above;
        }
        path.reverse();
        path
    }

    /// Show what is in none of the streams: it was deleted, or somebody hid it.
    pub fn rest(&self, out: &mut dyn Out) -> io::Result<()> {
        let mut used = Used::new(self.disk.size(), self.sector, out)?;
        let small = Spread::new(self, &self.all_small)?;
        let mut used_small = Used::new(small.size(), self.small, out)?;
        for (at, size) in &self.lists {
            used.mark(*at, *size, &self.meter)?;
        }
        for (at, size) in self.chain(self.all_small.start)? {
            used.mark(at, size, &self.meter)?;
        }
        for stream in &self.streams {
            let is_small = stream.size < self.below;
            let (used, runs) = match is_small {
                true => {
                    let at = |number| u64::from(number) * self.small;
                    let runs = match stream.size {
                        0 => Vec::new(),
                        _ => self.follow(stream.start, &self.next_small, self.small, at)?,
                    };
                    (&mut used_small, runs)
                }
                false => (&mut used, self.chain(stream.start)?),
            };
            // A chain can go on behind the end of its stream.
            let mut left = stream.size;
            for (at, size) in runs {
                if left == 0 {
                    break;
                }
                used.mark(at, size.min(left), &self.meter)?;
                left = left.saturating_sub(size);
            }
        }
        used_small.rest(&small, out)?;
        used.rest(self.disk, out)
    }

    pub fn open(&self, stream: &Stream) -> io::Result<Pieces<'a>> {
        let runs = self.runs(stream)?;
        let mut pieces = Runs::default();
        for (at, size) in runs {
            pieces.add(Some(at), size)?;
        }
        Ok(Pieces::new(self.disk, pieces, stream.size))
    }

    pub fn runs(&self, stream: &Stream) -> io::Result<Vec<(u64, u64)>> {
        if stream.size >= self.below {
            return self.chain(stream.start);
        }
        if stream.size == 0 {
            return Ok(Vec::new());
        }
        self.follow(stream.start, &self.next_small, self.small, |number| {
            let at = u64::from(number) * self.small;
            let run = self.together.partition_point(|(start, _)| *start <= at) - 1;
            // Behind the last is the end of the file, where nothing can be read.
            let (start, place) = self.together[run];
            place + at - start
        })
    }
}

/// A stream, to be read here and there.
pub struct Spread<'a> {
    disk: &'a dyn Disk,
    /// Where each run starts in the stream, and where it is.
    runs: Vec<(u64, u64)>,
    size: u64,
}

impl<'a> Spread<'a> {
    pub fn new(ole: &Ole<'a>, stream: &Stream) -> io::Result<Self> {
        let mut at = 0;
        let mut runs = Vec::new();
        for (place, size) in ole.runs(stream)? {
            runs.push((at, place));
            at += size;
        }
        Ok(Self {
            disk: ole.disk,
            runs,
            size: stream.size.min(at),
        })
    }
}

impl Disk for Spread<'_> {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_at(&self, mut at: u64, mut into: &mut [u8]) -> io::Result<()> {
        let end = at.checked_add(into.len() as u64);
        if end.is_none_or(|end| end > self.size) {
            return Err(damaged());
        }
        while !into.is_empty() {
            let run = self.runs.partition_point(|(start, _)| *start <= at) - 1;
            let (start, place) = self.runs[run];
            let next = self.runs.get(run + 1).map_or(self.size, |next| next.0);
            let count = (next - at).min(into.len() as u64);
            let (now, rest) = into.split_at_mut(count as usize);
            self.disk.read_at(place + at - start, now)?;
            at += count;
            into = rest;
        }
        Ok(())
    }
}

fn numbers(bytes: &[u8]) -> Vec<u32> {
    let numbers = bytes.as_chunks().0.iter();
    numbers.map(|number| u32::from_le_bytes(*number)).collect()
}
