//! JavaScript apps in one file: the archive of an Electron app (`app.asar`), and
//! programs with their scripts in them, as Bun, Deno and Node make them. All of
//! them keep a list of what is in there, and the files as they are.
//!
//! The layouts are those of asar 4, Bun 1.5, Deno 2.2 to 2.9 and Node 22, and allow
//! for what other versions are known to leave out or add. One that is not understood
//! to its end is reported, since the program itself doesn't say what it runs.
//!
//! A list is never kept. Its files are given on while it is read, so a long one
//! takes time and no memory.

use crate::{archive, mark, shortened, turned};
use aho_corasick::AhoCorasick;
use serde_core::{
    de::{DeserializeSeed, Error, IgnoredAny, MapAccess, SeqAccess, Visitor},
    Deserialize, Deserializer,
};
use std::{collections::HashMap, fmt, sync::LazyLock};

/// Longer than the path of any real file.
const MAX_PATH: usize = 4 << 10;
/// A program has one or two of each mark. A list can be looked for this often.
const MAX_PLACES: usize = 16;
/// More than any program has modules from other places.
const MAX_MODULES: usize = 1 << 20;
/// Deno keeps files that are the same once. All files together may still not be
/// much larger than what they are taken from.
const MAX_SHARED: usize = 4;

const OUTSIDE: &str = "is said to be in a place that its archive doesn't have";
const NO_PLACE: &str = "is in the list of an archive that doesn't say where it is";
const BESIDE: &str = "is kept beside its archive, and only the archive was read";
const MORE: &str = "has something packed into it that its list of files leaves out";
const SHARED: &str = "has the same bytes in it for more files than a real one";
const ASAR: &str = "is an archive of Electron whose list of files could not be read";
const BUN: &str = "is a program made by Bun whose scripts could not be taken out";
const DENO: &str = "is a program made by Deno whose scripts could not be taken out";
const OLD_DENO: &str =
    "is a program made by an old version of Deno, whose scripts are not taken out yet";
const NODE: &str = "is Node with a script in it that could not be taken out";
const SNAPSHOT: &str =
    "is Node with a script in it that was run before, and only its memory is left";
const SEVERAL: &str = "has more lists of files in it than a program has";

/// What takes the files: a name, and what is in it or why that isn't known. `false`
/// if it takes no more.
pub type Each<'a> = dyn FnMut(&str, Result<&[u8], &'static str>) -> bool + 'a;

/// Why a list is not read to its end.
#[derive(Clone, Copy)]
enum Stop {
    /// Whoever takes the files has had enough, and says so.
    Full,
    /// There is nothing left of what all files together may have in them.
    Shared,
    Broken,
    Wrong(&'static str),
}

impl Stop {
    /// What is wrong, if it is still to be said.
    fn reason(self, broken: &'static str) -> Option<&'static str> {
        match self {
            Self::Full => None,
            Self::Shared => Some(SHARED),
            Self::Broken => Some(broken),
            Self::Wrong(reason) => Some(reason),
        }
    }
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

struct Out<'o, 'e> {
    each: &'o mut Each<'e>,
    /// How much all files together may still have in them and in their names.
    left: usize,
}

impl<'o, 'e> Out<'o, 'e> {
    fn new(bytes: &[u8], each: &'o mut Each<'e>) -> Self {
        let left = bytes.len().saturating_mul(MAX_SHARED);
        Self { each, left }
    }

    fn give(&mut self, name: &str, bytes: &[u8], letters: Letters) -> Result<(), Stop> {
        // A list can give many files the same name, and whoever takes them reads it anew.
        let left = self.left.checked_sub(bytes.len() + name.len());
        self.left = left.ok_or(Stop::Shared)?;
        let text: Option<String> = match letters {
            Letters::Short if !bytes.is_ascii() => {
                Some(bytes.iter().map(|byte| *byte as char).collect())
            }
            Letters::Wide => {
                let pairs = bytes.as_chunks::<2>().0.iter();
                let wide = char::decode_utf16(pairs.map(|pair| u16::from_le_bytes(*pair)));
                let wide = wide.map(|letter| letter.unwrap_or(char::REPLACEMENT_CHARACTER));
                Some(wide.collect())
            }
            _ => None,
        };
        self.pass(name, Ok(text.as_ref().map_or(bytes, String::as_bytes)))
    }

    fn pass(&mut self, name: &str, file: Result<&[u8], &'static str>) -> Result<(), Stop> {
        match (self.each)(name, file) {
            true => Ok(()),
            false => Err(Stop::Full),
        }
    }
}

/// A part of these bytes, and where it is in them.
fn part(bytes: &[u8], at: usize, length: usize) -> Option<(&[u8], (usize, usize))> {
    let end = at.checked_add(length)?;
    Some((bytes.get(at..end)?, (at, end)))
}

fn joined(folder: &str, name: &str) -> String {
    let name = shortened(name, MAX_PATH);
    let path = match folder {
        "" => return name.into_owned(),
        folder => format!("{folder}/{name}"),
    };
    shortened(&path, MAX_PATH).into_owned()
}

/// A list in JSON while it is read.
struct Reading<'a, 'o, 'e> {
    /// The files are in here, one behind the other.
    data: &'a [u8],
    /// Nothing that is beside the archive is read.
    is_alone: bool,
    /// What the list says something about.
    known: Vec<(usize, usize)>,
    out: Out<'o, 'e>,
    /// Why it stopped. The errors of JSON can't have this in them.
    stop: Stop,
}

impl<'a> Reading<'a, '_, '_> {
    fn read<S>(&mut self, list: &[u8], seed: S) -> Result<(), Stop>
    where
        S: for<'r, 's> FnOnce(&'r mut Self, &mut Json<'s>) -> Result<(), serde_json::Error>,
    {
        let mut json = serde_json::Deserializer::from_slice(list);
        let read = seed(self, &mut json).and_then(|()| json.end());
        read.map_err(|_| self.stop)
    }

    fn stopped<E: Error>(&mut self, result: Result<(), Stop>) -> Result<(), E> {
        result.map_err(|stop| {
            self.stop = stop;
            E::custom("stopped")
        })
    }

    fn part(&mut self, place: (u64, u64)) -> Option<&'a [u8]> {
        let (at, length) = (
            usize::try_from(place.0).ok()?,
            usize::try_from(place.1).ok()?,
        );
        let (bytes, range) = part(self.data, at, length)?;
        self.known.push(range);
        Some(bytes)
    }

    fn has_more(self) -> bool {
        archive::has_more(self.data, 0, self.known)
    }
}

type Json<'s> = serde_json::Deserializer<serde_json::de::SliceRead<'s>>;

/// Any value of JSON, as far as one is needed here.
enum Plain {
    Number(u64),
    Text(String),
    Yes,
    Other,
}

impl<'de> Deserialize<'de> for Plain {
    fn deserialize<D: Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
        struct Any;
        impl<'de> Visitor<'de> for Any {
            type Value = Plain;

            fn expecting(&self, to: &mut fmt::Formatter) -> fmt::Result {
                to.write_str("anything")
            }

            fn visit_u64<E>(self, number: u64) -> Result<Plain, E> {
                Ok(Plain::Number(number))
            }

            fn visit_i64<E>(self, _: i64) -> Result<Plain, E> {
                Ok(Plain::Other)
            }

            fn visit_f64<E>(self, _: f64) -> Result<Plain, E> {
                Ok(Plain::Other)
            }

            fn visit_unit<E>(self) -> Result<Plain, E> {
                Ok(Plain::Other)
            }

            fn visit_bool<E>(self, is_true: bool) -> Result<Plain, E> {
                Ok(if is_true { Plain::Yes } else { Plain::Other })
            }

            fn visit_str<E>(self, text: &str) -> Result<Plain, E> {
                Ok(Plain::Text(shortened(text, MAX_PATH).into_owned()))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> Result<Plain, A::Error> {
                while list.next_element::<IgnoredAny>()?.is_some() {}
                Ok(Plain::Other)
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Plain, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(Plain::Other)
            }
        }
        from.deserialize_any(Any)
    }
}

/// The files of an Electron archive, and what is wrong with it. `None` if it isn't
/// one. `is_alone` if nothing that is beside it is read.
pub fn asar(bytes: &[u8], is_alone: bool, each: &mut Each) -> Option<Option<&'static str>> {
    let mut rest = Rest(bytes);
    let mut size = || rest.int().ok();
    let (four, outer, inner, length) = (size()?, size()?, size()?, size()?);
    let fits = length <= inner && inner <= outer && outer.checked_add(8)? <= bytes.len();
    if four != 4 || !fits || bytes.get(16) != Some(&b'{') {
        return None;
    }
    let list = rest.take(length).ok()?;
    let mut reading = Reading {
        data: &bytes[outer + 8..],
        is_alone,
        known: Vec::new(),
        out: Out::new(bytes, each),
        stop: Stop::Broken,
    };
    let read = reading.read(list, |reading, json| {
        let is_top = true;
        AsarEntry {
            reading,
            path: String::new(),
            is_top,
        }
        .deserialize(json)
    });
    Some(match read {
        Ok(()) => reading.has_more().then_some(MORE),
        Err(stop) => stop.reason(ASAR),
    })
}

/// The names in a folder of an Electron archive.
struct AsarFolder<'r, 'a, 'o, 'e> {
    reading: &'r mut Reading<'a, 'o, 'e>,
    path: &'r str,
}

impl<'de> DeserializeSeed<'de> for AsarFolder<'_, '_, '_, '_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, from: D) -> Result<(), D::Error> {
        from.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for AsarFolder<'_, '_, '_, '_> {
    type Value = ();

    fn expecting(&self, to: &mut fmt::Formatter) -> fmt::Result {
        to.write_str("the files of a folder")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut files: A) -> Result<(), A::Error> {
        while let Some(name) = files.next_key::<String>()? {
            files.next_value_seed(AsarEntry {
                reading: &mut *self.reading,
                path: joined(self.path, &name),
                is_top: false,
            })?;
        }
        Ok(())
    }
}

/// What is said of one file or folder.
struct AsarEntry<'r, 'a, 'o, 'e> {
    reading: &'r mut Reading<'a, 'o, 'e>,
    path: String,
    is_top: bool,
}

impl<'de> DeserializeSeed<'de> for AsarEntry<'_, '_, '_, '_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, from: D) -> Result<(), D::Error> {
        from.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for AsarEntry<'_, '_, '_, '_> {
    type Value = ();

    fn expecting(&self, to: &mut fmt::Formatter) -> fmt::Result {
        to.write_str("a file or folder")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut about: A) -> Result<(), A::Error> {
        let Self {
            reading,
            path,
            is_top,
        } = self;
        let (mut place, mut size) = (None, None);
        let (mut is_folder, mut is_link, mut is_beside) = (false, false, false);
        while let Some(key) = about.next_key::<String>()? {
            if key == "files" {
                is_folder = true;
                let (reading, path) = (&mut *reading, &*path);
                about.next_value_seed(AsarFolder { reading, path })?;
                continue;
            }
            match (&*key, about.next_value()?) {
                ("offset", Plain::Text(text)) => place = text.parse().ok(),
                ("offset", Plain::Number(number)) => place = Some(number),
                ("size", Plain::Number(number)) => size = Some(number),
                ("unpacked", Plain::Yes) => is_beside = true,
                ("link", _) => is_link = true,
                _ => {}
            }
        }
        if is_top {
            return match is_folder {
                true => Ok(()),
                false => Err(A::Error::missing_field("files")),
            };
        }
        let given = match (place.zip(size), is_folder || is_link) {
            (Some(place), _) => match reading.part(place) {
                Some(bytes) => reading.out.give(&path, bytes, Letters::AsWritten),
                None => reading.out.pass(&path, Err(OUTSIDE)),
            },
            // A link leads to a file that is in the list by itself.
            (None, true) => Ok(()),
            (None, false) if is_beside && !reading.is_alone => Ok(()),
            (None, false) => {
                let reason = if is_beside { BESIDE } else { NO_PLACE };
                reading.out.pass(&path, Err(reason))
            }
        };
        reading.stopped(given)
    }
}

static BUN_MARK: [u8; 16] = turned(b"\n---- Bun! ----\n");
static DENO_MARK: [u8; 8] = turned(b"d3n0l4nd");
/// The end of it says whether anything was put into the program.
static NODE_FUSE: [u8; 48] = turned(b"NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2:1");
/// What Node begins the packed script with.
static NODE_MARK: [u8; 4] = turned(&[0x20, 0xda, 0x43, 0x01]);

/// Whether it starts like a program for Linux, Windows or a Mac. One for several
/// kinds of Mac begins like a Java class, and has a small number where that has its
/// version.
fn is_program(bytes: &[u8]) -> bool {
    let starts = [
        &b"\x7fELF"[..],
        b"MZ",
        &[0xcf, 0xfa, 0xed, 0xfe],
        &[0xce, 0xfa, 0xed, 0xfe],
        &[0xca, 0xfe, 0xba, 0xbf],
    ];
    starts.iter().any(|start| bytes.starts_with(start))
        || matches!(bytes, [0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, ..=40, ..])
}

/// The scripts in a program, and the other files beside them. Returns what is
/// wrong.
pub fn program(bytes: &[u8], each: &mut Each) -> Vec<&'static str> {
    static SEARCH: LazyLock<AhoCorasick> = LazyLock::new(|| {
        let marks = [&mark(&BUN_MARK)[..], &mark(&DENO_MARK), &mark(&NODE_FUSE)];
        AhoCorasick::new(marks).expect("a few fixed marks")
    });
    if !is_program(bytes) {
        return Vec::new();
    }
    let mut out = Out::new(bytes, each);
    let mut wrong = Vec::new();
    let mut lists = 0;
    // Bun has its mark in its own code too, so a second one is there for a list.
    let (mut marks, mut is_read, mut is_node) = (0, false, false);
    // Where the last list of Deno ends. There is a mark behind it.
    let mut behind = 0;
    for found in SEARCH.find_iter(bytes) {
        let broken = if found.pattern().as_usize() == 0 {
            BUN
        } else {
            DENO
        };
        let result = match found.pattern().as_usize() {
            0 => {
                marks += 1;
                let read = bun(bytes, found.start(), &mut out);
                is_read |= !matches!(read, Ok(false));
                read
            }
            1 if found.start() < behind => continue,
            1 => match deno(bytes, found.end(), &mut out) {
                Ok((end, has_more)) => {
                    behind = end;
                    wrong.extend(has_more.then_some(MORE));
                    Ok(true)
                }
                Err(Stop::Broken) if is_of_deno(bytes, found.start()) => Ok(false),
                Err(stop) => Err(stop),
            },
            _ => {
                is_node = true;
                continue;
            }
        };
        match result {
            Ok(false) => continue,
            Ok(true) => {}
            Err(Stop::Shared) => return vec![SHARED],
            Err(Stop::Full) => return wrong,
            Err(stop) => wrong.extend(stop.reason(broken)),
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
        node(bytes, &mut out, &mut wrong);
    }
    wrong.sort_unstable();
    wrong.dedup();
    wrong
}

/// The mark is behind the list. Before it stand how long everything is, where the
/// list is and some more, and before that the files. Compiled code is there too, and
/// the list leaves some of it out, so nobody looks for more here. `false` if this is
/// the mark in the code of Bun.
fn bun(bytes: &[u8], mark: usize, out: &mut Out) -> Result<bool, Stop> {
    const ABOUT: usize = 32;
    let list = || {
        let end = mark.checked_sub(ABOUT)?;
        let mut about = Rest(&bytes[end..mark]);
        let size = about.long().ok()?;
        let data = &bytes[end.checked_sub(size)?..end];
        let (list, _) = part(data, about.int().ok()?, about.int().ok()?)?;
        (!list.is_empty()).then_some((data, list))
    };
    let Some((data, list)) = list() else {
        return Ok(false);
    };
    // Newer versions say more of each file. All begin with the place of its name
    // and that of its contents.
    let mut sizes = (16..=128)
        .step_by(4)
        .filter(|size| list.len().is_multiple_of(*size));
    let fits = |size: &usize| {
        let mut all = list.chunks_exact(*size);
        all.all(|about| bun_file(data, about).is_some())
    };
    let size = sizes.find(fits).ok_or(Stop::Broken)?;
    for about in list.chunks_exact(size) {
        let (name, bytes) = bun_file(data, about).ok_or(Stop::Broken)?;
        let name = std::str::from_utf8(name).map_err(|_| Stop::Broken)?;
        let (letters, start): (_, &[u8]) = match about[size - 4] {
            1 => (Letters::Short, b"// @bun"),
            2 => (Letters::Wide, b"/\0/\0 \0@\0b\0u\0n\0"),
            _ => (Letters::AsWritten, b"// @bun"),
        };
        // The program itself has no such end in the list.
        let is_script = bytes.starts_with(start) && !name.ends_with(".js");
        let end = if is_script { ".js" } else { "" };
        let name = name.strip_prefix("root/").unwrap_or(name);
        out.give(&format!("{name}{end}"), bytes, letters)?;
    }
    Ok(true)
}

/// The name and contents of one file.
fn bun_file<'a>(data: &'a [u8], about: &[u8]) -> Option<(&'a [u8], &'a [u8])> {
    let mut about = Rest(about);
    let mut place = || Some(part(data, about.int().ok()?, about.int().ok()?)?.0);
    let (name, bytes) = (place()?, place()?);
    let known: [&[u8]; 3] = [b"/$bunfs/", b"B:/~BUN/", b"B:\\~BUN\\"];
    let name = known.iter().find_map(|start| name.strip_prefix(*start))?;
    (name.len() <= MAX_PATH).then_some((name, bytes))
}

/// Whether this is the mark in the code of Deno: a number in an instruction, or one
/// of many texts that stand behind each other. The size of a list never looks like
/// one.
fn is_of_deno(bytes: &[u8], mark: usize) -> bool {
    let after = &bytes[mark + DENO_MARK.len()..];
    let is_text = |after: &[u8; 4]| after.iter().all(u8::is_ascii_graphic);
    matches!(bytes[..mark], [.., 0x48 | 0x49, 0xb8..=0xbf])
        || after.first_chunk().is_some_and(is_text)
}

/// The mark is before and behind it. In between are what the program was made
/// with, modules from other places, and a list of files with all their contents.
/// Returns where it ends, and whether there is more than the list says.
fn deno(bytes: &[u8], start: usize, out: &mut Out) -> Result<(usize, bool), Stop> {
    let mut rest = Rest(&bytes[start..]);
    let head = &rest.0[..rest.0.len().min(64)];
    if head.windows(6).any(|part| part == b"ESZIP2") {
        return Err(Stop::Wrong(OLD_DENO));
    }
    let settings = rest.sized()?;
    if !settings.starts_with(b"{") {
        return Err(Stop::Broken);
    }
    // The packages of npm by name. Their files are with the others.
    rest.sized()?;
    deno_modules(&mut rest, out)?;
    let list = rest.sized()?;
    let mut reading = Reading {
        data: rest.sized()?,
        is_alone: false,
        known: Vec::new(),
        out: Out {
            each: &mut *out.each,
            left: out.left,
        },
        stop: Stop::Broken,
    };
    reading.read(list, |reading, json| {
        DenoFolder { reading, path: "" }.deserialize(json)
    })?;
    let (left, has_more) = (reading.out.left, reading.has_more());
    out.left = left;
    if !rest.0.starts_with(&crate::mark(&DENO_MARK)) {
        return Err(Stop::Broken);
    }
    Ok((bytes.len() - rest.0.len() + DENO_MARK.len(), has_more))
}

/// Modules that the source asks for by their address.
fn deno_modules(rest: &mut Rest, out: &mut Out) -> Result<(), Stop> {
    let count = rest.int()?;
    if count > MAX_MODULES {
        return Err(Stop::Broken);
    }
    let mut names = HashMap::new();
    for _ in 0..count {
        let length = rest.int()?;
        let name = std::str::from_utf8(rest.take(length)?).map_err(|_| Stop::Broken)?;
        names.insert(rest.int()?, shortened(name, MAX_PATH));
    }
    // Which of them stand for others.
    let others = rest.int()?;
    rest.take(others.checked_mul(8).ok_or(Stop::Broken)?)?;
    for _ in 0..rest.int()? {
        let name = names.get(&rest.int()?).ok_or(Stop::Broken)?;
        let kind = rest.take(1)?[0];
        let length = rest.int()?;
        let source = rest.take(length)?;
        // What follows: the script without its types, its source map, and what a
        // CommonJS module exports. The last bit is about the source.
        let has = rest.take(1)?[0];
        if has > 15 {
            return Err(Stop::Broken);
        }
        let mut part = |bit: u8| match has & bit {
            0 => Ok(None),
            _ => {
                let length = rest.int()?;
                rest.take(length).map(Some)
            }
        };
        let (script, map, _) = (part(1)?, part(2)?, part(4)?);
        // An address need not end with what is there.
        let is_script = matches!(kind, 0 | 2 | 3) && script.is_none();
        match is_script && !is_named(name) {
            true => out.give(&format!("{name}.js"), source, Letters::AsWritten)?,
            false => given(out, name, source, script, map)?,
        }
    }
    Ok(())
}

fn is_named(name: &str) -> bool {
    [".js", ".mjs", ".cjs"]
        .iter()
        .any(|end| name.ends_with(end))
}

/// A file as it was written, or if there is one the script made from it, which is
/// what runs, and the map that leads back.
fn given(
    out: &mut Out,
    name: &str,
    source: &[u8],
    script: Option<&[u8]>,
    map: Option<&[u8]>,
) -> Result<(), Stop> {
    let Some(script) = script else {
        return out.give(name, source, Letters::AsWritten);
    };
    if let Some(map) = map {
        out.give(&format!("{name}.js.map"), map, Letters::AsWritten)?;
    }
    out.give(&format!("{name}.js"), script, Letters::AsWritten)
}

/// The list of a folder in a program of Deno.
struct DenoFolder<'r, 'a, 'o, 'e> {
    reading: &'r mut Reading<'a, 'o, 'e>,
    path: &'r str,
}

impl<'de> DeserializeSeed<'de> for DenoFolder<'_, '_, '_, '_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, from: D) -> Result<(), D::Error> {
        from.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for DenoFolder<'_, '_, '_, '_> {
    type Value = ();

    fn expecting(&self, to: &mut fmt::Formatter) -> fmt::Result {
        to.write_str("a list of files")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> Result<(), A::Error> {
        let (reading, path) = (self.reading, self.path);
        while list
            .next_element_seed(DenoEntry {
                reading: &mut *reading,
                path,
                kind: None,
            })?
            .is_some()
        {}
        Ok(())
    }
}

/// `{"File": {…}}`, and what is in there once the kind is known.
struct DenoEntry<'r, 'a, 'o, 'e> {
    reading: &'r mut Reading<'a, 'o, 'e>,
    /// Of the folder that it is in.
    path: &'r str,
    kind: Option<DenoKind>,
}

#[derive(Clone, Copy)]
enum DenoKind {
    Folder,
    File,
    Link,
}

impl<'de> DeserializeSeed<'de> for DenoEntry<'_, '_, '_, '_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, from: D) -> Result<(), D::Error> {
        from.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for DenoEntry<'_, '_, '_, '_> {
    type Value = ();

    fn expecting(&self, to: &mut fmt::Formatter) -> fmt::Result {
        to.write_str("a file, folder or link")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut about: A) -> Result<(), A::Error> {
        let Self {
            reading,
            path,
            kind,
        } = self;
        let Some(kind) = kind else {
            let kind = match about.next_key::<String>()?.as_deref() {
                Some("Dir") => DenoKind::Folder,
                Some("File") => DenoKind::File,
                Some("Symlink") => DenoKind::Link,
                _ => return Err(A::Error::custom("not known")),
            };
            about.next_value_seed(DenoEntry {
                reading,
                path,
                kind: Some(kind),
            })?;
            return match about.next_key::<IgnoredAny>()? {
                Some(_) => Err(A::Error::custom("more than one")),
                None => Ok(()),
            };
        };
        let mut name = None;
        let (mut source, mut script, mut map) = (None, None, None);
        while let Some(key) = about.next_key::<String>()? {
            let place = match (&*key, kind) {
                ("n", _) => {
                    name = Some(joined(path, &about.next_value::<String>()?));
                    continue;
                }
                ("e", DenoKind::Folder) => {
                    // The name always comes first.
                    let path = name
                        .as_deref()
                        .ok_or_else(|| A::Error::missing_field("n"))?;
                    about.next_value_seed(DenoFolder {
                        reading: &mut *reading,
                        path,
                    })?;
                    continue;
                }
                ("o", DenoKind::File) => &mut source,
                ("m", DenoKind::File) => &mut script,
                ("s", DenoKind::File) => &mut map,
                // What a CommonJS module exports.
                ("c", DenoKind::File) => &mut None,
                _ => {
                    about.next_value::<IgnoredAny>()?;
                    continue;
                }
            };
            if let Some(range) = about.next_value::<Option<(u64, u64)>>()? {
                let bytes = reading.part(range);
                *place = Some(bytes.ok_or_else(|| A::Error::custom("outside"))?);
            }
        }
        let name = name.ok_or_else(|| A::Error::missing_field("n"))?;
        match (kind, source) {
            (DenoKind::File, Some(source)) => {
                let given = given(&mut reading.out, &name, source, script, map);
                reading.stopped(given)
            }
            (DenoKind::File, None) => Err(A::Error::missing_field("o")),
            // A link leads to another one of these.
            _ => Ok(()),
        }
    }
}

const NODE_SNAPSHOT: usize = 2;
const NODE_COMPILED: usize = 4;
const NODE_FILES: usize = 8;
/// The other two are about a warning and arguments.
const NODE_KNOWN: usize = 31;

fn node(bytes: &[u8], out: &mut Out, wrong: &mut Vec<&'static str>) {
    let search = AhoCorasick::new([mark(&NODE_MARK)]).expect("one fixed mark");
    let mut lists = 0;
    // These four bytes can be anywhere, and are also in the code of Node.
    for found in search.find_iter(bytes) {
        let behind = &bytes[found.end()..];
        // Newer versions have a byte or two more before the name.
        let mut starts = (0..4).map(|more| {
            let mut rest = Rest(behind);
            let flags = rest.int()?;
            rest.take(more)?;
            Ok((flags, rest.name()?, rest))
        });
        let Some((flags, name, rest)) = starts.find_map(Result::<_, Stop>::ok) else {
            if is_of_node(&bytes[..found.start()], behind) {
                wrong.push(NODE);
            }
            continue;
        };
        lists += 1;
        if lists > MAX_PLACES {
            return wrong.push(SEVERAL);
        }
        if flags & NODE_SNAPSHOT != 0 {
            wrong.push(SNAPSHOT);
        }
        match node_files(flags, &name, rest, out) {
            Ok(()) => {}
            Err(Stop::Full) => return,
            Err(Stop::Shared) => return wrong.push(SHARED),
            Err(stop) => wrong.extend(stop.reason(NODE)),
        }
    }
    if lists == 0 {
        wrong.push(NODE);
    }
}

/// Whether Node would take a script from here, though it has no name that makes sense.
/// The same bytes are also in the tables of Node, where a number of eight bytes with
/// little in it is before and behind them.
fn is_of_node(before: &[u8], behind: &[u8]) -> bool {
    // On Linux the script is in a note with this name.
    if before.ends_with(b"NODE_SEA_BLOB\0\0\0") {
        return true;
    }
    let is_small = |number: &[u8; 8]| u64::from_le_bytes(*number) >> 32 == 0;
    let mut rest = Rest(behind);
    rest.int().is_ok_and(|flags| flags <= NODE_KNOWN)
        && rest.long().is_ok_and(|length| length >> 32 == 0)
        && !before.last_chunk().is_some_and(is_small)
}

fn node_files(flags: usize, name: &str, mut rest: Rest, out: &mut Out) -> Result<(), Stop> {
    if flags > NODE_KNOWN {
        return Err(Stop::Broken);
    }
    let script = rest.sized()?;
    if flags & NODE_SNAPSHOT == 0 {
        let end = if is_named(name) { "" } else { ".js" };
        out.give(&format!("{name}{end}"), script, Letters::AsWritten)?;
    }
    if flags & NODE_COMPILED != 0 {
        rest.sized()?;
    }
    if flags & NODE_FILES != 0 {
        for _ in 0..rest.long()? {
            let name = rest.name()?;
            out.give(&name, rest.sized()?, Letters::AsWritten)?;
        }
    }
    Ok(())
}

/// What is left to be read, from the front on.
struct Rest<'a>(&'a [u8]);

impl<'a> Rest<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8], Stop> {
        let (taken, after) = self.0.split_at_checked(count).ok_or(Stop::Broken)?;
        self.0 = after;
        Ok(taken)
    }

    fn int(&mut self) -> Result<usize, Stop> {
        let bytes = self.take(4)?.try_into().map_err(|_| Stop::Broken)?;
        usize::try_from(u32::from_le_bytes(bytes)).map_err(|_| Stop::Broken)
    }

    fn long(&mut self) -> Result<usize, Stop> {
        let bytes = self.take(8)?.try_into().map_err(|_| Stop::Broken)?;
        usize::try_from(u64::from_le_bytes(bytes)).map_err(|_| Stop::Broken)
    }

    /// Its size comes first.
    fn sized(&mut self) -> Result<&'a [u8], Stop> {
        let length = self.long()?;
        self.take(length)
    }

    fn name(&mut self) -> Result<String, Stop> {
        let length = self.long()?;
        if length == 0 || length > MAX_PATH {
            return Err(Stop::Broken);
        }
        let name = std::str::from_utf8(self.take(length)?).map_err(|_| Stop::Broken)?;
        match name.contains(char::is_control) {
            true => Err(Stop::Broken),
            false => Ok(name.to_owned()),
        }
    }
}
