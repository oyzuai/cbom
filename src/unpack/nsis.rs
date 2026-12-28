//! Installers made by NSIS: a program for Windows, and behind it a compiled script
//! with the files that it unpacks.

use super::{
    cab::Exactly,
    compress::{Input, TOO_MUCH},
    damaged,
    disk::{array, bytes, has, u16_at, u32_at, Disk, Pieces, Runs},
    layers::{self, Content, Paid, Plain},
    Out, Room,
};
use crate::shortened;
use std::{
    collections::BTreeMap,
    fmt::Write,
    io::{self, Read},
};

/// Behind four bytes of settings.
const MARK: &[u8] = b"\xef\xbe\xad\xdeNullsoftInst";
const HEAD: u64 = 28;
const MAX_SCRIPT: u64 = 100 << 20;
/// What a dictionary of its own size takes besides.
const BESIDES: u64 = 1 << 20;
/// What it costs to go to the next file.
const LISTED: usize = 1024;
const PACKED: u32 = 1 << 31;

pub fn is_nsis(disk: &dyn Disk) -> bool {
    has(disk, 4, MARK)
}

#[derive(Clone, Copy, PartialEq)]
enum How {
    Plain,
    Deflate,
    Bzip2,
    Lzma,
}

/// How this is compressed. There is only what comes out of it to tell by.
fn how(head: &[u8]) -> How {
    // The size of the dictionary is a round number, or as large as it can be.
    let is_lzma = |head: &[u8]| {
        let is_size = |size: &[u8]| size[..2] == [0, 0] || size == [0xff; 4];
        head.len() > 6 && head[0] == 0x5d && is_size(&head[1..5]) && head[5] == 0
    };
    if is_lzma(head) || head.first().is_some_and(|b| *b < 2) && is_lzma(&head[1..]) {
        How::Lzma
    } else if head.starts_with(b"1") && head.get(1).is_some_and(|byte| *byte < 14) {
        How::Bzip2
    } else {
        How::Deflate
    }
}

fn opened<'a>(
    disk: &'a dyn Disk,
    (at, size): (u64, u64),
    how: How,
    room: &mut Room,
    out: &mut dyn Out,
) -> io::Result<Result<Content<'a>, &'static str>> {
    out.pay(LISTED)?;
    let input: Content = Box::new(Plain(Pieces::new(disk, Runs::one(at, size), size)));
    if how == How::Plain {
        return Ok(Ok(input));
    }
    let mut input = Input::new(input);
    let output: Content = match how {
        How::Plain | How::Deflate => Box::new(flate2::bufread::DeflateDecoder::new(input)),
        How::Bzip2 => return Ok(Err(UNREAD)),
        How::Lzma => {
            let mut first = [0; 1];
            input.read_exact(&mut first)?;
            // Programs can have their jumps written in another way.
            let mut is_turned = false;
            if first[0] < 2 {
                is_turned = first[0] == 1;
                input.read_exact(&mut first)?;
            }
            let mut size = [0; 4];
            input.read_exact(&mut size)?;
            let size = u32::from_le_bytes(size);
            let needs = u64::from(size) + BESIDES;
            if needs > out.memory().saturating_add(room.0) {
                return Ok(Err(TOO_MUCH));
            }
            room.take(needs, out)?;
            out.pay(size as usize / 64)?;
            let reader =
                lzma_rust2::LzmaReader::new_with_props(input, u64::MAX, first[0], size, None);
            let reader = reader.map_err(|_| damaged())?;
            match is_turned {
                true => {
                    let reader = Input::new(Box::new(reader) as Content);
                    Box::new(lzma_rust2::filter::bcj::BcjReader::new_x86(reader, 0))
                }
                false => Box::new(reader),
            }
        }
    };
    Ok(Ok(Box::new(Paid::new(output, out.meter()))))
}

pub fn read(disk: &dyn Disk, out: &mut dyn Out) -> io::Result<u64> {
    let meter = out.meter();
    let head: [u8; HEAD as usize] = array(disk, 0)?;
    let (script, all) = (u64::from(u32_at(&head, 20)), u64::from(u32_at(&head, 24)));
    if script > MAX_SCRIPT || all > disk.size() {
        return Err(damaged());
    }
    // There can be a sum at the end.
    let has_sum = head[0] & 4 == 0 || head[0] & 8 != 0;
    let end = all.checked_sub(if has_sum { 4 } else { 0 });
    let end = end.filter(|end| *end >= HEAD).ok_or_else(damaged)?;
    let mut start = bytes(disk, HEAD, 16.min(end - HEAD), &meter)?;
    start.resize(16, 0);
    let first = u32_at(&start, 0);
    let mut room = Room::default();
    out.hold(8 * script)?;
    let size = u64::from(first & !PACKED);
    // Each file is packed alone, or all of it is one stream, which can begin with the
    // same bytes.
    let is_alone = match first & PACKED {
        0 => size == script,
        _ => size <= script + 1024 && HEAD + 4 + size <= end && how(&start) != How::Lzma,
    };
    if is_alone {
        let how_all = match first & PACKED {
            0 => How::Plain,
            _ => how(&start[4..]),
        };
        let mut content = match opened(disk, (HEAD + 4, size), how_all, &mut room, out)? {
            Ok(content) => content,
            Err(reason) => {
                out.missed("(files)", reason);
                return Ok(all);
            }
        };
        let mut names = names(&whole(&mut content, script, out)?, out)?;
        layers::rest(content, "(behind the end of the script)", out);
        let from = HEAD + 4 + size;
        let mut at = from;
        while end - at.min(end) >= 4 {
            let size = u32::from_le_bytes(array(disk, at)?);
            let length = u64::from(size & !PACKED);
            if at + 4 + length > end {
                return Err(damaged());
            }
            let name = named(&mut names, at - from);
            let mut head = [0; 8];
            let known = length.min(8) as usize;
            disk.read_at(at + 4, &mut head[..known])?;
            let how = if size & PACKED == 0 {
                How::Plain
            } else {
                how(&head)
            };
            for (index, name) in name.into_iter().enumerate() {
                match opened(disk, (at + 4, length), how, &mut room, out)? {
                    Ok(mut content) => {
                        out.file(&name, &mut *content);
                        // It is the same for all of its names.
                        if index == 0 {
                            layers::drain(&mut *content, &meter)?;
                            let place = at - from;
                            let name = format!("(behind the end of the file at {place})");
                            layers::rest(content, &name, out);
                        }
                    }
                    Err(reason) => out.missed(&name, reason),
                }
            }
            at += 4 + length;
        }
        missing(names, out);
        return Ok(all);
    }
    let how = how(&start);
    let mut content = match opened(disk, (HEAD, end - HEAD), how, &mut room, out)? {
        Ok(content) => content,
        Err(reason) => {
            out.missed("(files)", reason);
            return Ok(all);
        }
    };
    if u64::from(next(&mut content)?.ok_or_else(damaged)?) != script {
        return Err(damaged());
    }
    let mut names = names(&whole(&mut content, script, out)?, out)?;
    let mut at = 0;
    while let Some(size) = next(&mut content)? {
        out.pay(LISTED)?;
        let name = named(&mut names, at);
        let mut file = Exactly(&mut content, size.into());
        match &name[..] {
            [name] => {
                out.file(name, &mut file);
                // Whoever got it may have had enough.
                out.pay(usize::try_from(file.1).map_err(|_| damaged())?)?;
                io::copy(&mut file, &mut io::sink())?;
            }
            names if u64::from(size) > out.memory() / 2 => {
                for name in names {
                    out.missed(name, TOO_MUCH);
                }
                layers::drain(&mut file, &meter)?;
            }
            // Files that are the same are kept once.
            names => {
                let mut content = Vec::new();
                file.read_to_end(&mut content)?;
                for name in names {
                    out.file(name, &mut &content[..]);
                }
            }
        }
        at += 4 + u64::from(size);
    }
    layers::rest(content, "(behind the end of the files)", out);
    missing(names, out);
    Ok(all)
}

const UNREAD: &str = "is compressed in a way that is not read yet";

fn whole(content: impl Read, size: u64, out: &mut dyn Out) -> io::Result<Vec<u8>> {
    out.pay(size as usize)?;
    let mut script = Vec::new();
    Exactly(content, size).read_to_end(&mut script)?;
    Ok(script)
}

/// The size of the next file, if there is one.
fn next(content: &mut impl Read) -> io::Result<Option<u32>> {
    let mut size = [0; 4];
    let mut done = 0;
    while done < 4 {
        match content.read(&mut size[done..])? {
            0 if done == 0 => return Ok(None),
            0 => return Err(damaged()),
            count => done += count,
        }
    }
    Ok(Some(u32::from_le_bytes(size)))
}

type Names = BTreeMap<u64, Vec<String>>;

fn named(names: &mut Names, at: u64) -> Vec<String> {
    let names = names.remove(&at);
    names.unwrap_or_else(|| vec![format!("(file at {at})")])
}

fn missing(names: Names, out: &mut dyn Out) {
    for name in names.into_values().flatten() {
        out.missed(&name, "is not in this file");
    }
}

/// Where the script unpacks each file to, by its place behind the script. The script
/// is shown as a file, and so are the texts in it.
fn names(script: &[u8], out: &mut dyn Out) -> io::Result<Names> {
    // Blocks with their places and counts. Those for 64 bits have longer places.
    let block = |index: usize, wide: usize| {
        let at = 4 + index * (4 + wide);
        (
            u32_at(script, at) as usize,
            u32_at(script, at + wide) as usize,
        )
    };
    let is_wide = u32_at(script, 8) == 0 && u32_at(script, 4) != 0;
    let wide = if is_wide { 8 } else { 4 };
    let ((entries, count), (strings, _)) = (block(2, wide), block(3, wide));
    let (tables, _) = block(4, wide);
    let end = if tables > strings {
        tables
    } else {
        script.len()
    };
    let strings = script.get(strings..end).ok_or_else(damaged)?;
    let text = Text::new(strings);
    text.show(out)?;
    out.file("(script)", &mut &*script);

    let mut names = Names::new();
    let mut folder = String::from("$INSTDIR");
    // Where it was before all of a folder is unpacked, one below the other.
    let mut before = folder.clone();
    let entries = script.get(entries..).ok_or_else(damaged)?;
    if count > entries.len() / 28 {
        return Err(damaged());
    }
    for entry in entries.as_chunks::<28>().0.iter().take(count) {
        out.pay(64)?;
        let value = |index: usize| u32_at(entry, 4 * index);
        // A name with a folder in it twice would be twice as long at each step.
        let known = |text: String, out: &mut dyn Out| {
            let text = shortened(&text.replace("$_OUTDIR", &before), MAX_PATH).into_owned();
            out.pay(text.len())?;
            let text = text.replace("$OUTDIR", &folder);
            out.pay(text.len())?;
            io::Result::Ok(shortened(&text, MAX_PATH).into_owned())
        };
        match value(0) {
            // Which folder the next ones go to.
            11 if value(2) != 0 => {
                folder = known(text.at(value(1), out)?, out)?;
            }
            25 if value(1) == 31 => before = known(text.at(value(2), out)?, out)?,
            20 | 62 => {
                let (name, at) = match value(0) {
                    20 => (value(2), value(3)),
                    _ => (value(1), value(2)),
                };
                let name = known(text.at(name, out)?, out)?;
                let path = match name.starts_with('$') || name.contains(":/") {
                    true => name,
                    false => format!("{folder}/{name}"),
                };
                out.hold(path.len() as u64 + 64)?;
                let same = names.entry(at.into()).or_default();
                if !same.contains(&path) {
                    out.pay(64 * same.len())?;
                    same.push(path);
                }
            }
            _ => {}
        }
    }
    // One of an older version numbers its steps in another way, and names nothing.
    Ok(names)
}

struct Text<'a> {
    strings: &'a [u8],
    /// Two bytes for each letter.
    wide: bool,
}

/// Longer names are cut. Windows had the same limit.
const MAX_PATH: usize = 4 << 10;
const MAX_TEXT: usize = 1024;

impl<'a> Text<'a> {
    fn new(strings: &'a [u8]) -> Self {
        // It begins with an empty one.
        let wide = strings.starts_with(&[0, 0]);
        Self { strings, wide }
    }

    fn unit(&self, at: usize) -> Option<u16> {
        match self.wide {
            true => (2 * at + 1 < self.strings.len()).then(|| u16_at(self.strings, 2 * at)),
            false => self.strings.get(at).map(|byte| (*byte).into()),
        }
    }

    fn at(&self, at: u32, out: &mut dyn Out) -> io::Result<String> {
        let start = at as usize;
        let mut at = start;
        let (text, _) = self.next(&mut at, MAX_TEXT);
        out.pay(at - start)?;
        Ok(text.replace('\\', "/"))
    }

    /// The text that starts here, up to this many letters, and whether there was one.
    fn next(&self, at: &mut usize, most: usize) -> (String, bool) {
        let mut units = Vec::new();
        let start = *at;
        while units.len() < most {
            let Some(unit) = self.unit(*at) else {
                break;
            };
            *at += 1;
            if unit == 0 {
                break;
            }
            // What is only known when it runs is written as a number.
            let is_old = !self.wide && unit >= 252;
            let code = if is_old { 256 - unit } else { unit };
            if !(1..=4).contains(&code) {
                units.push(unit);
                continue;
            }
            let mut number = self.unit(*at).unwrap_or(0);
            *at += 1;
            if code == 4 && is_old || code == 4 && self.wide {
                units.push(number);
                continue;
            }
            if self.wide {
                number = number & 0x7f | (number >> 8 & 0x7f) << 7;
            } else {
                number = number & 0x7f | (self.unit(*at).unwrap_or(0) & 0x7f) << 7;
                *at += 1;
            }
            let name = match (code, number) {
                (3, 21) => "$INSTDIR",
                (3, 22) => "$OUTDIR",
                (3, 23) => "$EXEDIR",
                (3, 25) => "$TEMP",
                (3, 26) => "$PLUGINSDIR",
                (3, 31) => "$_OUTDIR",
                (2, _) => "$WINDOWS",
                _ => "$",
            };
            units.extend(name.encode_utf16());
        }
        (String::from_utf16_lossy(&units), *at > start)
    }

    fn show(&self, out: &mut dyn Out) -> io::Result<()> {
        out.pay(4 * self.strings.len())?;
        let (mut all, mut at) = (String::new(), 0);
        loop {
            let (text, is_there) = self.next(&mut at, usize::MAX);
            if !is_there {
                break;
            }
            if !text.is_empty() {
                writeln!(all, "{text}").expect("it is written to memory");
            }
        }
        out.file("(script).txt", &mut all.as_bytes());
        Ok(())
    }
}
