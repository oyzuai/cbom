//! 7z archives, which are also behind the programs that unpack themselves with it.
//! Each folder is one stream with files behind each other, made by a few steps.

use super::{
    cab::Exactly,
    compress::{self, Input, TOO_MUCH},
    damaged,
    disk::{bytes, has, u32_at, u64_at, Disk, Pieces, Runs},
    layers::{self, Content, Paid, Plain},
    used::outside,
    Meter, Out, Room,
};
use lzma_rust2::filter::{bcj::BcjReader, bcj2::Bcj2Reader, delta::DeltaReader};
use std::cell::{Cell, RefCell};
use std::io::{self, Read};

const MARK: &[u8] = b"7z\xbc\xaf\x27\x1c\0";
const START: u64 = 32;
/// Of the lists of what is in it, packed or not.
const MAX_LIST: u64 = 256 << 20;
/// What it costs to list one file or one step.
const LISTED: usize = 256;
const MAX_STEPS: usize = 32;

pub fn is_sevenz(disk: &dyn Disk) -> bool {
    has(disk, 0, MARK)
}

/// Where it ends, if what starts here can be one.
pub fn end(disk: &dyn Disk) -> Option<u64> {
    let mut head = [0; START as usize];
    disk.read_at(0, &mut head).ok()?;
    let list = START.checked_add(u64_at(&head, 12))?;
    let end = list.checked_add(u64_at(&head, 20))?;
    (head.starts_with(MARK) && end <= disk.size()).then_some(end)
}

struct Step {
    how: Vec<u8>,
    settings: Vec<u8>,
    inputs: usize,
}

struct Folder {
    steps: Vec<Step>,
    /// Which input is made by which step.
    joined: Vec<(usize, usize)>,
    /// Which inputs are in the file.
    packed: Vec<usize>,
    /// How much comes out of each step.
    sizes: Vec<u64>,
    crc: Option<u32>,
}

#[derive(Default)]
struct Streams {
    /// Where each is in the file, and its size.
    packed: Vec<(u64, u64)>,
    folders: Vec<Folder>,
    /// The sizes and optional checksums of the files in each folder.
    files: Vec<Vec<(u64, Option<u32>)>>,
}

impl Streams {
    fn mark(&self, used: &mut Vec<(u64, u64)>) {
        let packed = self.packed.iter();
        used.extend(packed.map(|(at, size)| (*at, at.saturating_add(*size))));
    }
}

struct List<'a> {
    rest: &'a [u8],
    meter: Meter,
}

impl<'a> List<'a> {
    fn take(&mut self, count: usize) -> io::Result<&'a [u8]> {
        let (taken, rest) = self.rest.split_at_checked(count).ok_or_else(damaged)?;
        self.rest = rest;
        Ok(taken)
    }

    fn byte(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }

    /// The first byte has a bit for each one that follows.
    fn number(&mut self) -> io::Result<u64> {
        let first = self.byte()?;
        let more = first.leading_ones() as usize;
        let mut value = [0; 8];
        value[..more].copy_from_slice(self.take(more)?);
        let high = match more {
            0..7 => u64::from(first & (0x7f >> more)) << (8 * more),
            _ => 0,
        };
        Ok(u64::from_le_bytes(value) | high)
    }

    /// How many of something there are, each of which takes some of what is left.
    fn count(&mut self) -> io::Result<usize> {
        let count = usize::try_from(self.number()?).map_err(|_| damaged())?;
        self.meter.pay(count.saturating_mul(LISTED))?;
        Ok(count)
    }

    fn bits(&mut self, count: usize) -> io::Result<Vec<bool>> {
        let bytes = self.take(count.div_ceil(8))?;
        let bit = |index: usize| bytes[index / 8] & (0x80 >> (index % 8)) != 0;
        Ok((0..count).map(bit).collect())
    }

    /// Which ones something is said of.
    fn known(&mut self, count: usize) -> io::Result<Vec<bool>> {
        match self.byte()? {
            0 => self.bits(count),
            _ => Ok(vec![true; count]),
        }
    }

    /// CRCs are stored only for the set bits, in order.
    fn sums(&mut self, count: usize) -> io::Result<impl Iterator<Item = Option<u32>> + 'a> {
        self.meter.pay(count)?;
        let known = self.known(count)?;
        let mut sums = self
            .take(4 * known.iter().filter(|yes| **yes).count())?
            .as_chunks::<4>()
            .0
            .iter()
            .copied();
        Ok(known.into_iter().map(move |yes| {
            if yes {
                sums.next().map(u32::from_le_bytes)
            } else {
                None
            }
        }))
    }

    fn streams(&mut self) -> io::Result<Streams> {
        let mut streams = Streams::default();
        let mut before = 0;
        loop {
            // Each comes once, and in this order.
            let kind = self.byte()?;
            if kind != 0 && kind <= before {
                return Err(damaged());
            }
            before = kind;
            match kind {
                0 => break,
                6 => {
                    let mut at = START.checked_add(self.number()?).ok_or_else(damaged)?;
                    let count = self.count()?;
                    loop {
                        match self.byte()? {
                            0 => break,
                            9 if streams.packed.is_empty() => {
                                for _ in 0..count {
                                    let size = self.number()?;
                                    streams.packed.push((at, size));
                                    at = at.checked_add(size).ok_or_else(damaged)?;
                                }
                            }
                            10 => _ = self.sums(count)?,
                            _ => return Err(damaged()),
                        }
                    }
                }
                7 => {
                    let (11, count, 0) = (self.byte()?, self.count()?, self.byte()?) else {
                        return Err(damaged());
                    };
                    for _ in 0..count {
                        streams.folders.push(self.folder()?);
                    }
                    if self.byte()? != 12 {
                        return Err(damaged());
                    }
                    for folder in &mut streams.folders {
                        let sizes = (0..folder.steps.len()).map(|_| self.number());
                        folder.sizes = sizes.collect::<io::Result<_>>()?;
                    }
                    loop {
                        match self.byte()? {
                            0 => break,
                            10 => {
                                for (folder, sum) in
                                    streams.folders.iter_mut().zip(self.sums(count)?)
                                {
                                    folder.crc = sum;
                                }
                            }
                            _ => return Err(damaged()),
                        }
                    }
                }
                8 => {
                    self.parts(&mut streams)?;
                }
                _ => return Err(damaged()),
            }
        }
        if streams.files.is_empty() {
            for folder in &streams.folders {
                streams.files.push(vec![(folder.size()?, None)]);
            }
        }
        // What no folder has would never be looked at.
        let packed: usize = streams
            .folders
            .iter()
            .map(|folder| folder.packed.len())
            .sum();
        if packed != streams.packed.len() || streams.files.len() != streams.folders.len() {
            return Err(damaged());
        }
        Ok(streams)
    }

    /// How many files each folder has, and how large they are.
    fn parts(&mut self, streams: &mut Streams) -> io::Result<()> {
        let mut counts = vec![1; streams.folders.len()];
        let mut kind = self.byte()?;
        if kind == 13 {
            for count in &mut counts {
                *count = self.count()?;
            }
            kind = self.byte()?;
        }
        let has_sizes = kind == 9;
        for (folder, count) in streams.folders.iter().zip(&counts) {
            let mut left = folder.size()?;
            let mut sizes = Vec::new();
            for _ in 1..*count {
                let size = match has_sizes {
                    true => self.number()?,
                    false => return Err(damaged()),
                };
                left = left.checked_sub(size).ok_or_else(damaged)?;
                sizes.push((size, None));
            }
            // The size of the last one is what is left.
            if *count > 0 {
                sizes.push((left, None));
            }
            streams.files.push(sizes);
        }
        if has_sizes {
            kind = self.byte()?;
        }
        while kind != 0 {
            if kind != 10 {
                return Err(damaged());
            }
            // A single file inherits the folder CRC and has no slot here.
            let files = streams
                .files
                .iter_mut()
                .zip(&streams.folders)
                .filter(|(files, folder)| files.len() != 1 || folder.crc.is_none())
                .flat_map(|(files, _)| files);
            let count = counts
                .iter()
                .zip(&streams.folders)
                .filter(|(count, folder)| **count != 1 || folder.crc.is_none())
                .map(|(count, _)| *count)
                .sum();
            for ((_, crc), sum) in files.zip(self.sums(count)?) {
                *crc = sum;
            }
            kind = self.byte()?;
        }
        Ok(())
    }

    fn folder(&mut self) -> io::Result<Folder> {
        let count = self.count()?;
        if count == 0 || count > MAX_STEPS {
            return Err(damaged());
        }
        let mut steps = Vec::new();
        for _ in 0..count {
            let form = self.byte()?;
            let how = self.take(usize::from(form & 0xf))?.to_vec();
            let (mut inputs, mut outputs) = (1, 1);
            if form & 0x10 != 0 {
                (inputs, outputs) = (self.count()?, self.count()?);
            }
            let settings = match form & 0x20 {
                0 => Vec::new(),
                _ => {
                    let size = self.count()?;
                    self.take(size)?.to_vec()
                }
            };
            if form & 0xc0 != 0 || outputs != 1 || !(1..=4).contains(&inputs) {
                return Err(damaged());
            }
            steps.push(Step {
                how,
                settings,
                inputs,
            });
        }
        let inputs: usize = steps.iter().map(|step| step.inputs).sum();
        let mut joined = Vec::new();
        for _ in 1..count {
            joined.push((self.count()?, self.count()?));
        }
        let free = inputs.checked_sub(count - 1).ok_or_else(damaged)?;
        let packed = match free {
            1 => {
                let is_free = |input: &usize| joined.iter().all(|(known, _)| known != input);
                vec![(0..inputs).find(is_free).ok_or_else(damaged)?]
            }
            _ => (0..free).map(|_| self.count()).collect::<io::Result<_>>()?,
        };
        let folder = Folder {
            steps,
            joined,
            packed,
            sizes: Vec::new(),
            crc: None,
        };
        match folder.is_tree()? {
            true => Ok(folder),
            false => Err(damaged()),
        }
    }
}

/// Files, folders and what is empty, by their names.
struct Entry {
    name: String,
    has_content: bool,
    is_link: bool,
}

fn entries(list: &mut List, out: &mut dyn Out) -> io::Result<Vec<Entry>> {
    let count = list.count()?;
    out.hold(64 * count as u64)?;
    let mut entries: Vec<Entry> = Vec::new();
    let mut empty = vec![false; count];
    let mut links = vec![false; count];
    loop {
        let kind = list.byte()?;
        if kind == 0 {
            break;
        }
        let size = usize::try_from(list.number()?).map_err(|_| damaged())?;
        let mut about = List {
            rest: list.take(size)?,
            meter: list.meter.clone(),
        };
        match kind {
            14 => empty = about.bits(count)?,
            17 if entries.is_empty() => {
                if about.byte()? != 0 {
                    return Err(damaged());
                }
                let mut at = 0;
                let units = about.rest.as_chunks::<2>().0.iter();
                let units: Vec<u16> = units.map(|unit| u16::from_le_bytes(*unit)).collect();
                for name in units.split(|unit| *unit == 0).take(count) {
                    at += 2 * name.len() + 2;
                    let name = String::from_utf16_lossy(name).replace('\\', "/");
                    entries.push(Entry {
                        name,
                        has_content: true,
                        is_link: false,
                    });
                }
                unknown(about.rest.get(at..).unwrap_or_default(), "(list)", out);
            }
            // What it is in Windows, and in the upper half what it is in Unix.
            21 => {
                let known = about.known(count)?;
                if about.byte()? != 0 {
                    return Err(damaged());
                }
                for (is_link, _) in links.iter_mut().zip(known).filter(|(_, known)| *known) {
                    let about = u32_at(about.take(4)?, 0);
                    *is_link = about & 0x8000 != 0 && about >> 28 == 0xa;
                }
            }
            // Which ones are empty files, or take one away, and times.
            15 | 16 | 18 | 19 | 20 | 24 => {}
            _ => unknown(about.rest, "(list)", out),
        }
    }
    // Names can be missing. The files are there all the same.
    for number in entries.len()..count {
        entries.push(Entry {
            name: format!("(file {})", number + 1),
            has_content: true,
            is_link: false,
        });
    }
    for ((entry, empty), is_link) in entries.iter_mut().zip(empty).zip(links) {
        entry.has_content = !empty;
        entry.is_link = is_link;
    }
    Ok(entries)
}

/// Something in the list that nobody else would look at.
fn unknown(rest: &[u8], name: &str, out: &mut dyn Out) {
    if rest.iter().any(|byte| *byte != 0) {
        out.file(name, &mut &*rest);
    }
}

pub fn read(disk: &dyn Disk, out: &mut dyn Out) -> io::Result<()> {
    let meter = out.meter();
    end(disk).ok_or_else(damaged)?;
    let head = bytes(disk, 0, START, &meter)?;
    let (at, size) = (START + u64_at(&head, 12), u64_at(&head, 20));
    let mut used = vec![(0, START), (at, at + size)];
    let mut room = Room::default();
    if size > MAX_LIST {
        return Err(damaged());
    }
    out.hold(2 * size)?;
    let mut list = bytes(disk, at, size, &meter)?;
    // The list can be packed like the files, and more than once.
    for _ in 0..4 {
        let Some((23, rest)) = list.split_first() else {
            break;
        };
        let streams = List {
            rest,
            meter: meter.clone(),
        }
        .streams()?;
        streams.mark(&mut used);
        let [folder] = &streams.folders[..] else {
            return Err(damaged());
        };
        let size = folder.size()?;
        if size > MAX_LIST {
            return Err(damaged());
        }
        out.hold(2 * size)?;
        let mut content = match opened(disk, &streams, 0, 0, &mut room, out)? {
            Ok(content) => content,
            Err(reason) => {
                out.missed("(files)", reason);
                return Ok(());
            }
        };
        let mut unpacked = Vec::new();
        Exactly(&mut content, size).read_to_end(&mut unpacked)?;
        layers::rest(content, "(behind the end of the list)", out);
        list = unpacked;
    }
    if list.is_empty() {
        return outside(disk, used, "unused", out);
    }
    let mut list = List {
        rest: &list,
        meter: meter.clone(),
    };
    if list.byte()? != 1 {
        return Err(damaged());
    }
    let mut streams = Streams::default();
    let mut names = Vec::new();
    let mut before = 0;
    loop {
        let kind = list.byte()?;
        if kind != 0 && kind <= before {
            return Err(damaged());
        }
        before = kind;
        match kind {
            0 => break,
            4 => streams = list.streams()?,
            5 => names = entries(&mut list, out)?,
            _ => return Err(damaged()),
        }
    }
    unknown(list.rest, "(list)", out);
    streams.mark(&mut used);
    let size: usize = names.iter().map(|entry| entry.name.len() + 64).sum();
    out.hold(size as u64)?;
    for entry in names.iter().filter(|entry| !entry.has_content) {
        out.pay(entry.name.len() + 64)?;
        out.empty(&entry.name);
    }
    let mut names = names.into_iter().filter(|entry| entry.has_content);
    let mut first = 0;
    for (index, files) in streams.files.iter().enumerate() {
        // Each folder starts at its own packed offset. Keep consuming its names
        // after a failure so the next folder still gets the right files.
        let failed = |out: &mut dyn Out| -> io::Result<_> {
            out.pay(1)?; // An exhausted global budget still stops the archive.
            out.missed(&format!("(folder {})", index + 1), "is damaged");
            Ok("is in a damaged folder")
        };
        let mut content = match opened(disk, &streams, index, first, &mut room, out) {
            Ok(content) => content,
            Err(_) => Err(failed(out)?),
        };
        let start = first;
        first += streams.folders[index].packed.len();
        if files.is_empty() {
            match &mut content {
                Ok(content) => {
                    out.file("(file without a name)", content);
                    if layers::drain(content, &meter).is_err() {
                        failed(out)?;
                        continue;
                    }
                }
                Err(reason) => out.missed("(file without a name)", reason),
            }
        }
        // Share two rewinds between oversized archives in each solid stream.
        // Restarting separately for every sibling could cost quadratic work.
        let mut remaining = REWINDS;
        let mut offset = 0u64;
        let expected = streams.folders[index].crc;
        let mut total = flate2::Crc::new();
        let mut wrong = false;
        for (size, crc) in files {
            let prefix = offset;
            offset = offset.checked_add(*size).ok_or_else(damaged)?;
            let (name, is_link) = names.next().map_or_else(
                || ("(file without a name)".into(), false),
                |entry| (entry.name, entry.is_link),
            );
            let stream = match &mut content {
                Ok(stream) => stream,
                Err(reason) => {
                    out.missed(&name, reason);
                    continue;
                }
            };
            let mut file = Exactly(flate2::CrcReader::new(stream), *size);
            let read = if is_link {
                super::link(&name, &mut file, out)
            } else if remaining > 0 && *size >= START && *size > out.whole_limit() {
                let mut head = [0; START as usize];
                if let Err(error) = file.read_exact(&mut head) {
                    Err(error)
                } else if head.starts_with(MARK) {
                    let replay = Replay {
                        prefix,
                        head,
                        size: *size,
                        file: RefCell::new(&mut file),
                        rewinds: Cell::new(Some(remaining)),
                        make: Make {
                            disk,
                            folder: &streams.folders[index],
                            inputs: streams.packed[start..first].to_vec(),
                            meter: meter.clone(),
                        },
                    };
                    if !out.replay_seven(&name, &replay, prefix, remaining) {
                        // There is no budget to reach the following siblings.
                        // Still consume their names before the next folder.
                        content = Err("is after a file past the read limit");
                        continue;
                    }
                    // Even a malformed header that never seeks consumes a slot.
                    // Never start more than two replay readers per folder.
                    remaining = match replay.rewinds.get() {
                        Some(left) => left.min(remaining - 1),
                        None => {
                            out.missed(
                                &name,
                                "needs more rewinds than are allowed in a solid 7z folder",
                            );
                            0
                        }
                    };
                    Ok(())
                } else {
                    out.file(&name, &mut head.as_slice().chain(&mut file));
                    Ok(())
                }
            } else {
                out.file(&name, &mut file);
                Ok(())
            };
            // Whoever got it may have had enough.
            if read.is_err() || io::copy(&mut file, &mut io::sink()).is_err() {
                let reason = failed(out)?;
                out.missed(&name, reason);
                content = Err(reason);
            } else {
                let actual = file.0.crc();
                if expected.is_some() {
                    total.combine(actual);
                }
                if crc.is_some_and(|sum| sum != actual.sum()) {
                    wrong = true;
                    out.missed(&name, "has a wrong 7z file checksum");
                }
            }
        }
        if let Ok(content) = content {
            if wrong || !files.is_empty() && expected.is_some_and(|sum| sum != total.sum()) {
                out.missed(&format!("(folder {})", index + 1), "has a wrong checksum");
            }
            layers::rest(
                content,
                &format!("(behind the end of folder {})", index + 1),
                out,
            );
        }
    }
    for entry in names {
        out.missed(&entry.name, "is not in the archive that lists it");
    }
    outside(disk, used, "unused", out)
}

impl Folder {
    /// Whether each input has one place that it comes from, and each output one that it
    /// goes to. Otherwise a few steps could ask for the same thing again and again.
    fn is_tree(&self) -> io::Result<bool> {
        let mut inputs: Vec<_> = self.joined.iter().map(|(to, _)| *to).collect();
        inputs.extend(&self.packed);
        inputs.sort_unstable();
        let count = self.steps.iter().map(|step| step.inputs).sum();
        let mut outputs: Vec<_> = self.joined.iter().map(|(_, from)| *from).collect();
        outputs.push(self.last()?);
        outputs.sort_unstable();
        if !inputs.into_iter().eq(0..count) || !outputs.into_iter().eq(0..self.steps.len()) {
            return Ok(false);
        }
        // None of them goes round without ever getting to the last one.
        let mut starts = vec![0];
        for step in &self.steps {
            starts.push(starts[starts.len() - 1] + step.inputs);
        }
        let mut reached = vec![self.last()?];
        let mut at = 0;
        while let Some(step) = reached.get(at) {
            let own = starts[*step]..starts[*step + 1];
            let from = self.joined.iter().filter(|(to, _)| own.contains(to));
            let from: Vec<_> = from.map(|(_, from)| *from).collect();
            reached.extend(from);
            at += 1;
        }
        Ok(reached.len() == self.steps.len())
    }

    /// The step whose output nobody else takes.
    fn last(&self) -> io::Result<usize> {
        let is_last = |step: &usize| self.joined.iter().all(|(_, from)| from != step);
        (0..self.steps.len()).find(is_last).ok_or_else(damaged)
    }

    fn size(&self) -> io::Result<u64> {
        self.sizes.get(self.last()?).copied().ok_or_else(damaged)
    }
}

/// The files of a folder behind each other. `first` is the first of the packed
/// streams that belong to it.
fn opened<'a>(
    disk: &'a dyn Disk,
    streams: &Streams,
    folder: usize,
    first: usize,
    room: &mut Room,
    out: &mut dyn Out,
) -> io::Result<Result<Content<'a>, &'static str>> {
    let folder = &streams.folders[folder];
    for step in &folder.steps {
        if step.how == [6, 0xf1, 7, 1] {
            out.encryption("7z", &step.settings);
        }
    }
    let inputs = streams.packed.get(first..first + folder.packed.len());
    let inputs = inputs.ok_or_else(damaged)?.to_vec();
    // All of the steps work at the same time.
    let needs = folder.steps.iter().map(Step::needs).sum();
    if needs > out.memory().saturating_add(room.0) {
        return Ok(Err(TOO_MUCH));
    }
    room.take(needs, out)?;
    out.pay(needs as usize / 64)?;
    let make = Make {
        disk,
        folder,
        inputs,
        meter: out.meter(),
    };
    make.step(folder.last()?)
}

/// After the forward pass, two ordinary archives can each seek back once,
/// or one archive can seek twice for its packed directory and files.
const REWINDS: u64 = 2;

type CheckedFile<'a, 'b> = Exactly<flate2::CrcReader<&'b mut Content<'a>>>;

/// Rewind from the start of the solid folder, discarding earlier siblings
/// without keeping a second dictionary or exposing them to the inner reader.
struct Replay<'a, 'b, 'c> {
    prefix: u64,
    head: [u8; START as usize],
    size: u64,
    file: RefCell<&'c mut CheckedFile<'a, 'b>>,
    // None records an attempted seek beyond the folder budget.
    rewinds: Cell<Option<u64>>,
    make: Make<'a, 'c>,
}

impl Disk for Replay<'_, '_, '_> {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_at(&self, at: u64, into: &mut [u8]) -> io::Result<()> {
        let end = at.checked_add(into.len() as u64).ok_or_else(damaged)?;
        if end > self.size {
            return Err(damaged());
        }
        if end <= START {
            return self.head.as_slice().read_at(at, into);
        }
        let mut file = self.file.borrow_mut();
        if at < self.size - file.1 {
            let left = self.rewinds.get().and_then(|n| n.checked_sub(1));
            self.rewinds.set(left);
            left.ok_or_else(damaged)?;
            let last = self.make.folder.last()?;
            **file.0.get_mut() = Box::new(Plain(io::empty()));
            let mut stream = self.make.step(last)?.map_err(|_| damaged())?;
            self.make
                .meter
                .pay(usize::try_from(self.prefix).map_err(|_| damaged())?)?;
            io::copy(&mut Exactly(&mut stream, self.prefix), &mut io::sink())?;
            **file.0.get_mut() = stream;
            // Only the final pass contributes to the file's checksum.
            file.0.reset();
            file.1 = self.size;
        }
        let skip = at - (self.size - file.1);
        let work = usize::try_from(skip).map_err(|_| damaged())?;
        self.make.meter.pay(work)?;
        io::copy(&mut Exactly(&mut **file, skip), &mut io::sink())?;
        file.read_exact(into)
    }
}

struct Make<'a, 'b> {
    disk: &'a dyn Disk,
    folder: &'b Folder,
    inputs: Vec<(u64, u64)>,
    meter: Meter,
}

impl<'a> Make<'a, '_> {
    fn input(&self, number: usize) -> io::Result<Result<Content<'a>, &'static str>> {
        if let Some((_, from)) = self.folder.joined.iter().find(|(to, _)| *to == number) {
            return self.step(*from);
        }
        let packed = self.folder.packed.iter().position(|input| *input == number);
        let (at, size) = self.inputs[packed.ok_or_else(damaged)?];
        let input = Pieces::new(self.disk, Runs::one(at, size), size);
        Ok(Ok(Box::new(Plain(input))))
    }

    fn step(&self, number: usize) -> io::Result<Result<Content<'a>, &'static str>> {
        let step = self.folder.steps.get(number).ok_or_else(damaged)?;
        let size = *self.folder.sizes.get(number).ok_or_else(damaged)?;
        let first: usize = self.folder.steps[..number].iter().map(|s| s.inputs).sum();
        if step.how == [3, 3, 1, 0x1b] {
            let mut inputs = Vec::new();
            for index in 0..4 {
                match self.input(first + index)? {
                    Ok(input) => inputs.push(Input::new(input)),
                    Err(reason) => return Ok(Err(reason)),
                }
            }
            let output = Box::new(Bcj2Reader::new(inputs, size));
            return Ok(Ok(Box::new(Paid::new(output, self.meter.clone()))));
        }
        if step.inputs != 1 {
            return Err(damaged());
        }
        let input = match self.input(first)? {
            Ok(input) => input,
            Err(reason) => return Ok(Err(reason)),
        };
        let settings = &step.settings[..];
        let start = u32_at(settings, 0) as usize;
        // As it is.
        if step.how == [0] {
            return Ok(Ok(input));
        }
        // These read from it by themselves.
        if let [4, 2, 2] | [4, 0xf7, 0x11, 1] = step.how[..] {
            let kind = match step.how[..] {
                [4, 2, 2] => compress::Kind::Bzip2,
                _ => compress::Kind::Zstandard,
            };
            let streams = compress::open(kind, &[], input, u64::MAX, &self.meter);
            let output = Box::new(streams.ok_or_else(damaged)?);
            return Ok(Ok(Box::new(Paid::new(output, self.meter.clone()))));
        }
        let input = Input::new(input);
        let output: Content = match &step.how[..] {
            [3, 1, 1] => {
                let [props, _, _, _, _] = settings else {
                    return Err(damaged());
                };
                let dictionary = u32_at(settings, 1);
                let reader =
                    lzma_rust2::LzmaReader::new_with_props(input, size, *props, dictionary, None);
                let mut reader = reader.map_err(|_| damaged())?;
                // Otherwise the last of it can be left, as if it was something else.
                reader.set_relaxed_end_condition(false);
                Box::new(reader)
            }
            [0x21] => {
                let dictionary = lzma2_dictionary(settings).ok_or_else(damaged)?;
                Box::new(lzma_rust2::Lzma2Reader::new(input, dictionary, None))
            }
            [3] => {
                let distance = *settings.first().ok_or_else(damaged)?;
                Box::new(DeltaReader::new(input, usize::from(distance) + 1))
            }
            [4] | [3, 3, 1, 3] => Box::new(BcjReader::new_x86(input, start)),
            [5] | [3, 3, 2, 5] => Box::new(BcjReader::new_ppc(input, start)),
            [6] | [3, 3, 4, 1] => Box::new(BcjReader::new_ia64(input, start)),
            [7] | [3, 3, 5, 1] => Box::new(BcjReader::new_arm(input, start)),
            [8] | [3, 3, 7, 1] => Box::new(BcjReader::new_arm_thumb(input, start)),
            [9] | [3, 3, 8, 5] => Box::new(BcjReader::new_sparc(input, start)),
            [10] => Box::new(BcjReader::new_arm64(input, start)),
            [11] => Box::new(BcjReader::new_riscv(input, start)),
            [4, 1, 8] => Box::new(flate2::bufread::DeflateDecoder::new(input)),
            [6, 0xf1, 7, 1] => return Ok(Err("is behind a password")),
            _ => return Ok(Err("is compressed in a way that is not read yet")),
        };
        Ok(Ok(Box::new(Paid::new(output, self.meter.clone()))))
    }
}

fn lzma2_dictionary(settings: &[u8]) -> Option<u32> {
    match settings.first()? {
        40 => Some(u32::MAX),
        bits @ 0..40 => Some((2 | u32::from(bits & 1)) << (bits / 2 + 11)),
        _ => None,
    }
}

impl Step {
    /// How much memory it takes.
    fn needs(&self) -> u64 {
        let dictionary = match &self.how[..] {
            [3, 1, 1] => u32_at(&self.settings, 1).into(),
            [0x21] => lzma2_dictionary(&self.settings).unwrap_or(0).into(),
            [4, 2, 2] => 8 << 20,
            [4, 0xf7, 0x11, 1] => 128 << 20,
            _ => 0,
        };
        dictionary + (1 << 20)
    }
}
