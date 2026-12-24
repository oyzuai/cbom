//! JavaScript apps in one file: the archive of an Electron app (`app.asar`), and
//! programs with their scripts in them, as Bun, Deno and Node make them. All of
//! them keep a list of what is in there, and the files as they are.
//!
//! The layouts are those of asar 4, Bun 1.5, Deno 2.2 to 2.9 and Node 22, and allow
//! for what other versions are known to leave out or add. One that is not understood
//! to its end is reported, since the program itself doesn't say what it runs.

use crate::{archive, shortened};
use aho_corasick::AhoCorasick;
use serde_json::{Map, Value};
use std::sync::LazyLock;

/// The longest list that is read. In memory one takes up to 16 times its size.
const MAX_LIST: usize = 32 << 20;
const IN_MEMORY: usize = 16;
/// Longer than the path of any real file.
const MAX_PATH: usize = 4 << 10;
/// What the names of the files in one program may take.
const MAX_NAMES: usize = 256 << 20;
/// A program has one or two of each mark. A list can be looked for this often.
const MAX_PLACES: usize = 16;

const OUTSIDE: &str = "is said to be in a place that its archive doesn't have";
const NO_PLACE: &str = "is in the list of an archive that doesn't say where it is";
const BESIDE: &str = "is kept beside its archive, and only the archive was read";
const MORE: &str = "is an archive with something in it that it does not list";
const BUN: &str = "is a program made by Bun whose scripts could not be taken out";
const DENO: &str = "is a program made by Deno whose scripts could not be taken out";
const OLD_DENO: &str =
    "is a program made by an old version of Deno, whose scripts are not taken out yet";
const NODE: &str = "is Node with a script in it that could not be taken out";
const SNAPSHOT: &str =
    "is Node with a script in it that was run before, and only its memory is left";
const SEVERAL: &str = "has more lists of files in it than a program has";

/// What takes the files: a name, and what is in it or why that isn't known.
pub type Each<'a> = dyn FnMut(&str, Result<&[u8], &'static str>) + 'a;

/// The list of an Electron archive.
pub struct Asar<'a> {
    files: Map<String, Value>,
    /// Where the files begin. They are given from here on.
    start: usize,
    bytes: &'a [u8],
    /// What the list takes in memory.
    pub size: u64,
}

impl<'a> Asar<'a> {
    pub fn new(bytes: &'a [u8]) -> Option<Self> {
        let mut rest = Rest(bytes);
        let (four, outer, inner, length) = (rest.int()?, rest.int()?, rest.int()?, rest.int()?);
        let fits = inner <= outer && length <= inner && length <= MAX_LIST;
        if four != 4 || !fits || bytes.get(16) != Some(&b'{') {
            return None;
        }
        let list = rest.take(length)?;
        let Ok(Value::Object(mut list)) = serde_json::from_slice(list) else {
            return None;
        };
        let Some(Value::Object(files)) = list.remove("files") else {
            return None;
        };
        Some(Self {
            files,
            start: outer.checked_add(8).filter(|start| *start <= bytes.len())?,
            bytes,
            size: (length * IN_MEMORY) as u64,
        })
    }

    /// `is_alone` if nothing that is beside it is read. Returns what is wrong with
    /// it.
    pub fn files(&self, is_alone: bool, each: &mut Each) -> Option<&'static str> {
        let mut known = Vec::new();
        self.folder(&self.files, "", is_alone, &mut known, each);
        archive::has_more(self.bytes, self.start, known).then_some(MORE)
    }

    fn folder(
        &self,
        files: &Map<String, Value>,
        folder: &str,
        is_alone: bool,
        known: &mut Vec<(usize, usize)>,
        each: &mut Each,
    ) {
        for (name, about) in files {
            let path = joined(folder, name);
            let inner = about.get("files").and_then(Value::as_object);
            if let Some(files) = inner {
                self.folder(files, &path, is_alone, known, each);
            }
            let place = about.get("offset").and_then(|offset| match offset {
                Value::String(offset) => offset.parse().ok(),
                offset => offset.as_u64(),
            });
            let size = about.get("size").and_then(Value::as_u64);
            let is_beside = about.get("unpacked") == Some(&Value::Bool(true));
            match (place, size) {
                (Some(place), Some(size)) => {
                    let range = usize::try_from(place).ok().and_then(|place| {
                        let start = self.start.checked_add(place)?;
                        Some((start, start.checked_add(usize::try_from(size).ok()?)?))
                    });
                    let found = range.and_then(|(start, end)| self.bytes.get(start..end));
                    if found.is_some() {
                        known.extend(range);
                    }
                    each(&path, found.ok_or(OUTSIDE));
                }
                // A link leads to a file that is in the list by itself.
                _ if inner.is_some() || about.get("link").is_some() => {}
                _ if is_beside => {
                    if is_alone {
                        each(&path, Err(BESIDE));
                    }
                }
                _ => each(&path, Err(NO_PLACE)),
            }
        }
    }
}

fn joined(folder: &str, name: &str) -> String {
    let path = match folder {
        "" => name.to_owned(),
        folder => format!("{folder}/{}", shortened(name, MAX_PATH)),
    };
    shortened(&path, MAX_PATH).into_owned()
}

const MARKS: [&[u8]; 3] = [
    b"\n---- Bun! ----\n",
    b"d3n0l4nd",
    // The end of it says whether anything was put into the program.
    b"NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2:1",
];
/// What Node begins the packed script with.
const NODE_MARK: [u8; 4] = [0x20, 0xda, 0x43, 0x01];

/// The scripts in a program, and the other files beside them. A list may
/// take as much memory as there is `room`. Returns what is wrong.
pub fn program(bytes: &[u8], room: u64, each: &mut Each) -> Vec<&'static str> {
    static SEARCH: LazyLock<AhoCorasick> =
        LazyLock::new(|| AhoCorasick::new(MARKS).expect("a few fixed marks"));
    let is_program = [&b"\x7fELF"[..], b"MZ", &[0xcf, 0xfa, 0xed, 0xfe]]
        .iter()
        .any(|start| bytes.starts_with(start));
    if !is_program {
        return Vec::new();
    }
    let mut wrong = Vec::new();
    let mut lists = 0;
    // Bun has its mark in its own code too, so a second one is there for a list.
    let (mut marks, mut is_read, mut is_node) = (0, false, false);
    for found in SEARCH.find_iter(bytes) {
        let result = match found.pattern().as_usize() {
            0 => {
                marks += 1;
                bun(bytes, found.start())
            }
            1 => deno(bytes, found.end(), room),
            _ => {
                is_node = true;
                continue;
            }
        };
        match result {
            Ok(None) => continue,
            Ok(Some(list)) => {
                is_read |= found.pattern().as_usize() == 0;
                list.files.iter().for_each(|file| file.give(each));
            }
            Err(reason) => wrong.push(reason),
        }
        lists += 1;
        if lists >= MAX_PLACES {
            wrong.push(SEVERAL);
            break;
        }
    }
    if marks > 1 && !is_read {
        wrong.push(BUN);
    }
    if is_node {
        wrong.extend(node(bytes, each));
    }
    wrong.sort_unstable();
    wrong.dedup();
    wrong
}

struct Packed<'a> {
    name: String,
    /// What a reader needs at the end of the name.
    end: &'static str,
    bytes: &'a [u8],
    letters: Letters,
}

/// How a text is kept. Bun takes what needs the least of its memory.
#[derive(Clone, Copy, PartialEq)]
enum Letters {
    AsWritten,
    /// Latin-1: one byte for each.
    Short,
    /// UTF-16.
    Wide,
}

impl Packed<'_> {
    fn give(&self, each: &mut Each) {
        let bytes = self.bytes;
        let text = match self.letters {
            Letters::Short if !bytes.is_ascii() => bytes.iter().map(|byte| *byte as char).collect(),
            Letters::Wide => {
                let pairs = bytes.as_chunks::<2>().0.iter();
                let wide = char::decode_utf16(pairs.map(|pair| u16::from_le_bytes(*pair)));
                wide.map(|letter| letter.unwrap_or(char::REPLACEMENT_CHARACTER))
                    .collect()
            }
            _ => String::new(),
        };
        let bytes = if text.is_empty() {
            bytes
        } else {
            text.as_bytes()
        };
        each(&format!("{}{}", self.name, self.end), Ok(bytes));
    }
}

/// Those of one list. One long name can be that of many files, so what the names
/// take together is limited.
#[derive(Default)]
struct List<'a> {
    files: Vec<Packed<'a>>,
    names: usize,
}

impl<'a> List<'a> {
    fn add(&mut self, name: String, end: &'static str, bytes: &'a [u8]) -> Option<()> {
        self.names += name.len() + size_of::<Packed>();
        self.files.push(Packed {
            name,
            end,
            bytes,
            letters: Letters::AsWritten,
        });
        (self.names <= MAX_NAMES).then_some(())
    }
}

type Found<'a> = Result<Option<List<'a>>, &'static str>;

/// The mark is behind the list. Before it stand how long everything is, where the
/// list is and some more, and before that the files.
fn bun(bytes: &[u8], mark: usize) -> Found<'_> {
    const ABOUT: usize = 32;
    let list = || {
        let end = mark.checked_sub(ABOUT)?;
        let mut about = Rest(&bytes[end..mark]);
        let size = about.long()?;
        let data = &bytes[end.checked_sub(size)?..end];
        let (at, length) = (about.int()?, about.int()?);
        let list = data.get(at..at.checked_add(length)?)?;
        (!list.is_empty()).then_some((data, list))
    };
    // The mark in the code of Bun.
    let Some((data, list)) = list() else {
        return Ok(None);
    };
    // Newer versions say more of each file. All begin with the place of its name
    // and that of its contents.
    let sizes = (16..=128).step_by(4);
    let mut sizes = sizes.filter(|size| list.len().is_multiple_of(*size));
    let read = |size: usize| {
        let mut files = List::default();
        for about in list.chunks_exact(size) {
            let letters = match about[size - 4] {
                1 => Letters::Short,
                2 => Letters::Wide,
                _ => Letters::AsWritten,
            };
            let mut about = Rest(about);
            let mut part = || {
                let (at, length) = (about.int()?, about.int()?);
                data.get(at..at.checked_add(length)?)
            };
            let name = std::str::from_utf8(part()?).ok()?;
            let bytes = part()?;
            let known = ["/$bunfs/", "B:/~BUN/", "B:\\~BUN\\"];
            let name = known.iter().find_map(|start| name.strip_prefix(start))?;
            let name = shortened(name.strip_prefix("root/").unwrap_or(name), MAX_PATH);
            // The program itself has no such end in the list.
            let starts: &[u8] = match letters {
                Letters::Wide => b"/\0/\0 \0@\0b\0u\0n\0",
                _ => b"// @bun",
            };
            let is_script = bytes.starts_with(starts) && !name.ends_with(".js");
            let end = if is_script { ".js" } else { "" };
            files.add(name.into_owned(), end, bytes)?;
            files.files.last_mut()?.letters = letters;
        }
        Some(files)
    };
    sizes.find_map(read).map(Some).ok_or(BUN)
}

/// The mark is before and behind it. In between are what the program was made
/// with, modules from other places, and a list of files with all their contents.
fn deno(bytes: &[u8], start: usize, room: u64) -> Found<'_> {
    let rest = &bytes[start..];
    let head = &rest[..rest.len().min(64)];
    if head.windows(6).any(|part| part == b"ESZIP2") {
        return Err(OLD_DENO);
    }
    let mut rest = Rest(rest);
    let about = rest.long().and_then(|length| rest.take(length));
    // The mark in the code of Deno.
    let Some(about) = about.filter(|about| about.starts_with(b"{")) else {
        return Ok(None);
    };
    if about.len() > MAX_LIST {
        return Err(DENO);
    }
    let mut files = List::default();
    let read = deno_modules(&mut rest, &mut files);
    let read = read.and_then(|()| deno_files(&mut rest, room, &mut files));
    let is_whole = read.is_some() && rest.0.starts_with(MARKS[1]);
    match is_whole {
        true => Ok(Some(files)),
        false => Err(DENO),
    }
}

/// Modules that the source asks for by their address.
fn deno_modules<'a>(rest: &mut Rest<'a>, files: &mut List<'a>) -> Option<()> {
    // The packages of npm by name. Their files are with the others.
    let packages = rest.long()?;
    rest.take(packages)?;
    let mut names = std::collections::HashMap::new();
    for _ in 0..rest.int()? {
        let length = rest.int()?;
        let name = std::str::from_utf8(rest.take(length)?).ok()?;
        names.insert(rest.int()?, name);
    }
    // Which of them stand for others.
    let others = rest.int()?;
    rest.take(others.checked_mul(8)?)?;
    for _ in 0..rest.int()? {
        let name = names.get(&rest.int()?)?;
        let name = shortened(name, MAX_PATH).into_owned();
        let kind = rest.take(1)?[0];
        let length = rest.int()?;
        let source = rest.take(length)?;
        // What follows: the script without its types, its source map, and what a
        // CommonJS module exports. The last bit is about the source.
        let has = rest.take(1)?[0];
        if has > 15 {
            return None;
        }
        let mut part = |bit: u8| match has & bit {
            0 => Some(None),
            _ => {
                let length = rest.int()?;
                rest.take(length).map(Some)
            }
        };
        let (script, map, _) = (part(1)?, part(2)?, part(4)?);
        // An address need not end with what is there.
        let end = match kind {
            0 | 2 | 3 if script.is_none() => ".js",
            _ => "",
        };
        let is_named = [".js", ".mjs", ".cjs"]
            .iter()
            .any(|end| name.ends_with(end));
        let end = if is_named { "" } else { end };
        given(files, name, end, source, script, map)?;
    }
    Some(())
}

fn deno_files<'a>(rest: &mut Rest<'a>, room: u64, files: &mut List<'a>) -> Option<()> {
    let length = rest.long()?;
    let list = rest.take(length)?;
    if length > MAX_LIST || (length * IN_MEMORY) as u64 > room {
        return None;
    }
    let list: Vec<Value> = serde_json::from_slice(list).ok()?;
    let length = rest.long()?;
    let data = rest.take(length)?;
    deno_folder(&list, "", data, files)
}

fn deno_folder<'a>(
    list: &[Value],
    folder: &str,
    data: &'a [u8],
    files: &mut List<'a>,
) -> Option<()> {
    for entry in list {
        let (kind, about) = entry.as_object()?.iter().next()?;
        let path = joined(folder, about["n"].as_str()?);
        let part = |key: &str| match &about[key] {
            Value::Null => Some(None),
            place => {
                let at = usize::try_from(place[0].as_u64()?).ok()?;
                let length = usize::try_from(place[1].as_u64()?).ok()?;
                data.get(at..at.checked_add(length)?).map(Some)
            }
        };
        match kind.as_str() {
            "Dir" => deno_folder(about["e"].as_array()?, &path, data, files)?,
            "File" => given(files, path, "", part("o")??, part("m")?, part("s")?)?,
            // It leads to another one of these.
            "Symlink" => {}
            _ => return None,
        }
    }
    Some(())
}

/// A file as it was written, or if there is one the script made from it, which is
/// what runs, and the map that leads back.
fn given<'a>(
    files: &mut List<'a>,
    name: String,
    end: &'static str,
    source: &'a [u8],
    script: Option<&'a [u8]>,
    map: Option<&'a [u8]>,
) -> Option<()> {
    if let Some(map) = map.filter(|_| script.is_some()) {
        files.add(name.clone(), ".js.map", map)?;
    }
    match script {
        Some(script) => files.add(name, ".js", script),
        None => files.add(name, end, source),
    }
}

/// Returns what is wrong.
fn node(bytes: &[u8], each: &mut Each) -> Option<&'static str> {
    let search = AhoCorasick::new([NODE_MARK]).expect("one fixed mark");
    let (mut wrong, mut lists) = (None, 0);
    // These four bytes can be anywhere, so a name has to follow them.
    for found in search.find_iter(bytes) {
        let behind = &bytes[found.end()..];
        // Newer versions have a byte or two more before the name.
        let Some((flags, name, rest)) = (0..4).find_map(|more| {
            let mut rest = Rest(behind);
            let flags = rest.int()?;
            rest.take(more)?;
            Some((flags, rest.name()?, rest))
        }) else {
            continue;
        };
        lists += 1;
        if lists > MAX_PLACES {
            return Some(SEVERAL);
        }
        match node_files(flags, name, rest) {
            Some(files) => files.iter().for_each(|file| file.give(each)),
            None => wrong = Some(NODE),
        }
        if flags & NODE_SNAPSHOT != 0 {
            wrong = Some(SNAPSHOT);
        }
    }
    if lists == 0 {
        wrong = Some(NODE);
    }
    wrong
}

const NODE_SNAPSHOT: usize = 2;
const NODE_COMPILED: usize = 4;
const NODE_FILES: usize = 8;

fn node_files(flags: usize, name: String, mut rest: Rest) -> Option<Vec<Packed>> {
    // The other two are about a warning and arguments.
    if flags > 31 {
        return None;
    }
    let mut files = Vec::new();
    let length = rest.long()?;
    let bytes = rest.take(length)?;
    if flags & NODE_SNAPSHOT == 0 {
        std::str::from_utf8(bytes).ok()?;
        let is_named = [".js", ".mjs", ".cjs"]
            .iter()
            .any(|end| name.ends_with(end));
        let end = if is_named { "" } else { ".js" };
        files.push(Packed {
            name,
            end,
            bytes,
            letters: Letters::AsWritten,
        });
    }
    if flags & NODE_COMPILED != 0 {
        let length = rest.long()?;
        rest.take(length)?;
    }
    if flags & NODE_FILES != 0 {
        for _ in 0..rest.long()? {
            let name = rest.name()?;
            let length = rest.long()?;
            let bytes = rest.take(length)?;
            files.push(Packed {
                name,
                end: "",
                bytes,
                letters: Letters::AsWritten,
            });
        }
    }
    Some(files)
}

/// What is left to be read, from the front on.
struct Rest<'a>(&'a [u8]);

impl<'a> Rest<'a> {
    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let (taken, after) = self.0.split_at_checked(count)?;
        self.0 = after;
        Some(taken)
    }

    fn int(&mut self) -> Option<usize> {
        let bytes = self.take(4)?.try_into().ok()?;
        usize::try_from(u32::from_le_bytes(bytes)).ok()
    }

    fn long(&mut self) -> Option<usize> {
        let bytes = self.take(8)?.try_into().ok()?;
        usize::try_from(u64::from_le_bytes(bytes)).ok()
    }

    fn name(&mut self) -> Option<String> {
        let length = self
            .long()
            .filter(|length| (1..=MAX_PATH).contains(length))?;
        let name = std::str::from_utf8(self.take(length)?).ok()?;
        (!name.contains(char::is_control)).then(|| name.to_owned())
    }
}
