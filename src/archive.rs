//! The archive formats that are read as they come: tar, in all the forms that
//! image layers and packages use, and ar, which Debian packages are. Reading
//! them here keeps every length that a file claims under our own limits.

use aho_corasick::AhoCorasick;
use std::{
    io::{self, Read},
    sync::LazyLock,
};

pub const BLOCK: usize = 512;
pub const AR: &[u8] = b"!<arch>\n";
const CRX: &[u8] = b"Cr24";
/// Names and attributes are kept in memory. Real ones are far smaller.
const MAX_ATTRIBUTES: u64 = 1 << 20;

pub(crate) enum Crx<'a> {
    V2 { key: &'a [u8], signature: &'a [u8] },
    V3(&'a [u8]),
}

/// The signing header and the bytes after it, normally a ZIP.
pub(crate) fn crx(bytes: &[u8]) -> Option<(Crx<'_>, &[u8])> {
    fn word(bytes: &[u8]) -> Option<usize> {
        Some(u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?) as usize)
    }

    let bytes = bytes.strip_prefix(CRX)?;
    let length = word(bytes.get(4..)?)?;
    match word(bytes)? {
        2 => {
            let signature_length = word(bytes.get(8..)?)?;
            let (key, rest) = bytes.get(12..)?.split_at_checked(length)?;
            let (signature, payload) = rest.split_at_checked(signature_length)?;
            Some((Crx::V2 { key, signature }, payload))
        }
        3 => {
            let (header, payload) = bytes.get(8..)?.split_at_checked(length)?;
            Some((Crx::V3(header), payload))
        }
        _ => None,
    }
}

fn damaged() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "damaged archive")
}

/// Static libraries for several of Apple's processors in one file, by processor.
/// Nothing stands for a program, which can be beside them.
#[allow(clippy::type_complexity)]
pub fn libraries(bytes: &[u8]) -> Option<Vec<Option<(&'static str, &[u8])>>> {
    let number = |at: usize| {
        let four = bytes.get(at..at.checked_add(4)?)?;
        Some(u32::from_be_bytes(four.try_into().ok()?))
    };
    if number(0)? != 0xcafe_babe {
        return None;
    }
    let count = usize::try_from(number(4)?).ok()?;
    // More than there are processors, and it is a class of Java.
    let rows = (1..=16).contains(&count).then_some(0..count)?;
    let library = |index: usize| {
        let row = 8 + 20 * index;
        let start = usize::try_from(number(row + 8)?).ok()?;
        let end = start.checked_add(usize::try_from(number(row + 12)?).ok()?)?;
        let library = bytes.get(start..end)?;
        let name = match (number(row)?, number(row + 4)? & 0xff) {
            (7, _) => "i386",
            (12, 9) => "armv7",
            (12, 11) => "armv7s",
            (12, _) => "arm",
            (0x0100_0007, _) => "x86_64",
            (0x0100_000c, 2) => "arm64e",
            (0x0100_000c, _) => "arm64",
            (0x0200_000c, _) => "arm64_32",
            _ => "other",
        };
        Some(library.starts_with(AR).then_some((name, library)))
    };
    rows.map(library).collect()
}

/// Every header has a sum of its own bytes, also in tars from before there was
/// a mark to know them by.
pub fn is_tar(head: &[u8]) -> bool {
    let Some(block) = head.first_chunk::<BLOCK>() else {
        return false;
    };
    let sum = |signed: bool| -> i64 {
        let value = |byte: u8| {
            if signed {
                i64::from(byte as i8)
            } else {
                i64::from(byte)
            }
        };
        let all: i64 = block.iter().map(|byte| value(*byte)).sum();
        let field: i64 = block[148..156].iter().map(|byte| value(*byte)).sum();
        all - field + 8 * i64::from(b' ')
    };
    let claimed = number(&block[148..156]).and_then(|sum| i64::try_from(sum).ok());
    block[0] != 0
        && block[148..156].iter().any(u8::is_ascii_digit)
        && claimed.is_some_and(|claimed| claimed == sum(false) || claimed == sum(true))
}

/// Digits of base eight, or the number itself behind a set first bit.
fn number(field: &[u8]) -> Option<u64> {
    if field[0] & 0x80 != 0 {
        if field[0] & 0x7f != 0 {
            return None;
        }
        return field[1..].iter().try_fold(0_u64, |sum, byte| {
            sum.checked_mul(256)?.checked_add(u64::from(*byte))
        });
    }
    let text = std::str::from_utf8(field).ok()?;
    let text = text.trim_matches([' ', '\0']);
    let text = text.split('\0').next()?.trim_end();
    if text.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(text, 8).ok()
}

/// What there is by a name.
pub enum Entry<'a> {
    File(&'a mut dyn Read, u64),
    /// A file's extended attribute, or a value that could not be decoded.
    Attribute(&'a str, Option<Vec<u8>>),
    /// Why it can't be read.
    Missed(&'static str),
    /// A folder, or something else that has no contents.
    Empty,
    /// The path that a link leads to.
    Link(&'a str),
}

type Each<'a> = dyn FnMut(&str, Entry) + 'a;

const HOLES: &str = "is stored with holes, which is not read yet";
const CLAIMS: &str = "is a link or folder that says it has contents";
const BEHIND: &str = "is something behind the end of the archive";

/// The next block, with zeros for what is missing. `None` at the end.
fn next(input: &mut dyn Read) -> io::Result<Option<[u8; BLOCK]>> {
    let mut block = Vec::with_capacity(BLOCK);
    (&mut *input).take(BLOCK as u64).read_to_end(&mut block)?;
    if block.is_empty() {
        return Ok(None);
    }
    block.resize(BLOCK, 0);
    Ok(block.first_chunk().copied())
}

/// What the headers before an entry say about it.
#[derive(Default)]
struct About {
    name: Option<String>,
    size: Option<u64>,
    holes: bool,
    link: Option<String>,
    // Some writers give each attribute twice, once in each form.
    extra: std::collections::BTreeSet<(String, Option<Vec<u8>>)>,
    kept: usize,
}

/// Everything in the input is shown, or reported: also what stands behind the
/// empty blocks that end a tar, where some readers go on and some don't.
pub fn tar(input: &mut dyn Read, each: &mut Each) -> io::Result<()> {
    let mut about = About::default();
    let mut waiting = None;
    loop {
        let block = match waiting.take() {
            Some(block) => block,
            None => match next(input)? {
                Some(block) => block,
                // Some writers leave out the empty blocks at the end.
                None if !about.extra.is_empty() => return Err(damaged()),
                None => return Ok(()),
            },
        };
        if block == [0; BLOCK] {
            continue;
        }
        if !is_tar(&block) {
            each("(end)", Entry::Missed(BEHIND));
            io::copy(input, &mut io::sink())?;
            return Ok(());
        }
        let stated = number(&block[124..136]).ok_or_else(damaged)?;
        let kind = block[156];
        // These describe the entry after them.
        if matches!(kind, b'x' | b'L' | b'K' | b'g') {
            if stated > MAX_ATTRIBUTES {
                return Err(damaged());
            }
            let mut text = vec![0; stated as usize];
            input.read_exact(&mut text)?;
            skip(input, padding(stated))?;
            match kind {
                b'L' | b'K' => {
                    let end = text.iter().position(|byte| *byte == 0);
                    text.truncate(end.unwrap_or(text.len()));
                    let text = Some(String::from_utf8_lossy(&text).into_owned());
                    match kind {
                        b'L' => about.name = text,
                        _ => about.link = text,
                    }
                }
                b'x' => attributes(&text, &mut about)?,
                // What holds for the whole archive need only be read once.
                _ => {
                    let mut global = About::default();
                    attributes(&text, &mut global)?;
                    for (key, value) in global.extra {
                        each("(global)", Entry::Attribute(&key, value));
                    }
                }
            }
            continue;
        }
        let About {
            name,
            size,
            holes,
            link,
            extra,
            ..
        } = std::mem::take(&mut about);
        let size = size.unwrap_or(stated);
        let name = name.unwrap_or_else(|| short_name(&block));
        // A long path must not be copied once for each of many small attributes.
        if name.len().saturating_mul(extra.len()) > MAX_NAMES {
            return Err(damaged());
        }
        for (key, value) in extra {
            each(name.trim_end_matches('/'), Entry::Attribute(&key, value));
        }
        if matches!(kind, b'1' | b'2') {
            let link = link.unwrap_or_else(|| self::text(&block[157..257]));
            // The one kind leads to another entry, by its whole name.
            let top = if kind == b'1' { "/" } else { "" };
            each(&name, Entry::Link(&format!("{top}{link}")));
        }
        if size == 0 {
            match kind {
                b'1' | b'2' => {}
                // An empty file has nothing to read, but it is there.
                b'0' | 0 | b'7' if !name.ends_with('/') => {
                    each(&name, Entry::File(&mut io::empty(), 0));
                }
                _ => each(&name, Entry::Empty),
            }
            continue;
        }
        // Links, devices and folders have no contents, and some writers give
        // them a size all the same. Whether any follow shows in what comes next.
        if matches!(kind, b'1'..=b'6') {
            each(&name, Entry::Missed(CLAIMS));
            match next(input)? {
                Some(block) if !is_tar(&block) => {
                    let left = size.saturating_sub(BLOCK as u64);
                    skip(input, left)?;
                    skip(input, padding(left))?;
                }
                other => waiting = other,
            }
            continue;
        }
        // GNU's own form can go on listing its holes in blocks of their own.
        let mut more = kind == b'S' && block[482] != 0;
        while more {
            more = next(input)?.ok_or_else(damaged)?[504] != 0;
        }
        // Any other kind is to be read as a file, says POSIX.
        let mut content = (&mut *input).take(size);
        match holes || kind == b'S' {
            true => each(&name, Entry::Missed(HOLES)),
            false => each(&name, Entry::File(&mut content, size)),
        }
        let rest = content.limit();
        skip(input, rest)?;
        skip(input, padding(size))?;
    }
}

fn padding(size: u64) -> u64 {
    (BLOCK as u64 - size % BLOCK as u64) % BLOCK as u64
}

fn skip(input: &mut dyn Read, count: u64) -> io::Result<()> {
    let skipped = io::copy(&mut (&mut *input).take(count), &mut io::sink())?;
    if skipped == count {
        Ok(())
    } else {
        Err(damaged())
    }
}

fn text(field: &[u8]) -> String {
    let end = field.iter().position(|byte| *byte == 0);
    String::from_utf8_lossy(&field[..end.unwrap_or(field.len())]).into_owned()
}

fn short_name(block: &[u8]) -> String {
    let name = text(&block[..100]);
    let prefix = text(&block[345..500]);
    // GNU's own form keeps times where the prefix would be.
    if &block[257..263] == b"ustar\0" && !prefix.is_empty() {
        format!("{prefix}/{name}")
    } else {
        name
    }
}

/// Lines of `<length> <key>=<value>`, where the length counts the whole line.
fn attributes(mut text: &[u8], about: &mut About) -> io::Result<()> {
    let mut companion = None;
    while !text.is_empty() {
        let previous = companion.take();
        let space = text.iter().position(|byte| *byte == b' ');
        let length = space
            .and_then(|space| std::str::from_utf8(&text[..space]).ok()?.parse().ok())
            .filter(|length| {
                space.is_some_and(|space| *length > space + 1) && *length <= text.len()
            })
            .ok_or_else(damaged)?;
        let line = &text[space.unwrap_or(0) + 1..length];
        let line = line.strip_suffix(b"\n").unwrap_or(line);
        if let Some(path) = line.strip_prefix(b"path=") {
            about.name = Some(String::from_utf8_lossy(path).into_owned());
        } else if let Some(path) = line.strip_prefix(b"linkpath=") {
            about.link = Some(String::from_utf8_lossy(path).into_owned());
        } else if let Some(stated) = line.strip_prefix(b"size=") {
            let stated = std::str::from_utf8(stated).ok();
            about.size = Some(stated.and_then(|s| s.parse().ok()).ok_or_else(damaged)?);
        } else if line.starts_with(b"GNU.sparse.") {
            about.holes = true;
        } else if line.starts_with(b"SCHILY.xattr.")
            || line.starts_with(b"LIBARCHIVE.xattr.")
            || line.starts_with(b"APK-TOOLS.checksum.")
        {
            about.kept += length;
            if about.kept > MAX_ATTRIBUTES as usize {
                return Err(damaged());
            }
            let equal = line.iter().position(|b| *b == b'=').ok_or_else(damaged)?;
            let (key, value) = (&line[..equal], &line[equal + 1..]);
            if let Some(key) = key.strip_prefix(b"LIBARCHIVE.xattr.") {
                if key.contains(&b'%') {
                    companion = Some((key, value));
                }
                about
                    .extra
                    .insert((attribute_key(key), attribute_value(value)));
            } else {
                // Libarchive can write the same percent-encoded name twice,
                // first with base64 and then with raw bytes.
                let schily = key.strip_prefix(b"SCHILY.xattr.");
                let paired = previous.is_some_and(|(encoded, body)| {
                    schily == Some(encoded) && attribute_value(body).as_deref() == Some(value)
                });
                if !paired {
                    let name = match schily {
                        // GNU tar escapes only '=' and '%'. Decode percent
                        // last so a literal %3D stays a literal %3D.
                        Some(key) => String::from_utf8_lossy(key)
                            .replace("%3D", "=")
                            .replace("%25", "%"),
                        None => String::from_utf8_lossy(key).into_owned(),
                    };
                    about.extra.insert((name, Some(value.to_vec())));
                }
            }
        }
        text = &text[length..];
    }
    Ok(())
}

/// Libarchive writes special bytes of a name as a percent sign and two hex digits.
fn attribute_key(mut key: &[u8]) -> String {
    let mut name = Vec::with_capacity(key.len());
    while let Some((&byte, rest)) = key.split_first() {
        if let [b'%', a, b, tail @ ..] = key {
            let digit = |byte: u8| char::from(byte).to_digit(16);
            if let (Some(high), Some(low)) = (digit(*a), digit(*b)) {
                name.push((high * 16 + low) as u8);
                key = tail;
                continue;
            }
        }
        name.push(byte);
        key = rest;
    }
    String::from_utf8_lossy(&name).into_owned()
}

/// Libarchive omits the padding. Never accept just the part before a stray '='.
fn attribute_value(value: &[u8]) -> Option<Vec<u8>> {
    let digits = value
        .strip_suffix(b"==")
        .or_else(|| value.strip_suffix(b"="))
        .unwrap_or(value);
    if digits.len() != value.len() && digits.len().next_multiple_of(4) != value.len() {
        return None;
    }
    if !digits
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
    {
        return None;
    }
    crate::crypto::base64(digits)
}

/// The largest libraries have some ten.
const MAX_TABLE: u64 = 64 << 20;
/// How much of the names is kept while the files are read, and how much of one.
const MAX_NAMES: usize = 4 << 20;
const MAX_NAME: usize = 4096;

/// This many names with an end each, and nothing but zeros after them.
fn are_names(bytes: &[u8], count: usize) -> bool {
    let end = match count {
        0 => Some(0),
        _ => zeros(bytes).nth(count - 1).map(|end| end + 1),
    };
    let parts = end.and_then(|end| bytes.split_at_checked(end));
    parts.is_some_and(|(names, rest)| {
        !names.iter().any(|byte| (1..0x20).contains(byte)) && rest.iter().all(|byte| *byte == 0)
    })
}

fn zeros(bytes: &[u8]) -> impl Iterator<Item = usize> + '_ {
    let ends = bytes.iter().enumerate().filter(|(_, byte)| **byte == 0);
    ends.map(|(at, _)| at)
}

/// A count, that many places, and that many names.
fn is_symbols(bytes: &[u8]) -> bool {
    let count = bytes.first_chunk().map(|count| u32::from_be_bytes(*count));
    let is_table = count.is_some_and(|count| {
        let names = 4 + 4 * count as usize;
        let names = bytes.get(names..);
        names.is_some_and(|names| are_names(names, count as usize))
    });
    is_table || is_second(bytes)
}

fn is_long_symbols(bytes: &[u8]) -> bool {
    let count = bytes.first_chunk().map(|count| u64::from_be_bytes(*count));
    let count = count.and_then(|count| usize::try_from(count).ok());
    count.is_some_and(|count| {
        let names = count.checked_mul(8).and_then(|size| size.checked_add(8));
        let names = names.and_then(|names| bytes.get(names..));
        names.is_some_and(|names| are_names(names, count))
    })
}

/// Windows has a second table: the places of all files, and which of them has each
/// of the names.
fn is_second(bytes: &[u8]) -> bool {
    let long = |at: usize| {
        let field = bytes.get(at..at.checked_add(4)?)?.first_chunk()?;
        usize::try_from(u32::from_le_bytes(*field)).ok()
    };
    let names = || {
        let count = 4 + long(0)?.checked_mul(4)?;
        let names = long(count)?;
        Some((bytes.get(count + 4 + names.checked_mul(2)?..)?, names))
    };
    names().is_some_and(|(names, count)| are_names(names, count))
}

/// The size of the places, two numbers for each, and the size of the names.
fn is_apple_symbols(bytes: &[u8]) -> bool {
    let long = |at: usize| {
        let field = bytes.get(at..at.checked_add(4)?)?.first_chunk()?;
        usize::try_from(u32::from_le_bytes(*field)).ok()
    };
    let names = || {
        let places = long(0).filter(|size| size % 8 == 0)?;
        let size = long(places + 4)?;
        let names = bytes.get(places + 8..)?;
        (size <= names.len()).then_some((names, places / 8))
    };
    names().is_some_and(|(names, count)| are_names(names, count))
}

/// Each name has an end: in Unix a slash and a new line, in Windows a zero.
fn is_names(bytes: &[u8]) -> bool {
    let is_name = |name: &[u8]| match name.strip_suffix(b"\n") {
        Some(name) => name.ends_with(b"/") || name.is_empty(),
        None => false,
    };
    let text = bytes.strip_suffix(b"\0").unwrap_or(bytes);
    let mut lines = text.split_inclusive(|byte| *byte == b'\n');
    let has_other = bytes
        .iter()
        .any(|byte| (1..0x20).contains(byte) && *byte != b'\n');
    !has_other && (lines.all(is_name) || !bytes.contains(&b'\n') && bytes.ends_with(b"\0"))
}

/// Leave a member of this size, of which this much is left.
fn leave(input: &mut dyn Read, rest: u64, size: u64) -> io::Result<()> {
    skip(input, rest)?;
    // The last one may go without its padding.
    io::copy(&mut (&mut *input).take(size % 2), &mut io::sink())?;
    Ok(())
}

pub fn ar(input: &mut dyn Read, each: &mut dyn FnMut(&str, &mut dyn Read)) -> io::Result<()> {
    skip(input, AR.len() as u64)?;
    let mut long_names = Vec::new();
    for index in 0_usize.. {
        let mut header = Vec::with_capacity(60);
        (&mut *input).take(60).read_to_end(&mut header)?;
        if header.is_empty() {
            return Ok(());
        }
        if header.len() < 60 || &header[58..] != b"`\n" {
            return Err(damaged());
        }
        let size = std::str::from_utf8(&header[48..58]).ok();
        let size: u64 = size
            .and_then(|size| size.trim().parse().ok())
            .ok_or_else(damaged)?;
        let name = String::from_utf8_lossy(&header[..16]);
        let mut name = name.trim_end().to_owned();
        let mut content = (&mut *input).take(size);
        if name == "//" {
            long_names = Vec::new();
            (&mut content)
                .take(MAX_TABLE)
                .read_to_end(&mut long_names)?;
            // Whoever links with it takes this for names, whatever it is.
            if content.limit() > 0 || index > 2 || !is_names(&long_names) {
                let mut whole = io::Cursor::new(&long_names).chain(&mut content);
                each("(names)", &mut whole);
            }
            long_names.truncate(MAX_NAMES);
            long_names.shrink_to_fit();
            let rest = content.limit();
            leave(input, rest, size)?;
            continue;
        }
        if let Some(length) = name.strip_prefix("#1/") {
            // The BSD form has the name before the content.
            let length = length.parse().ok();
            let length = length.filter(|length| *length <= size.min(MAX_ATTRIBUTES));
            let mut own = Vec::new();
            (&mut content)
                .take(length.ok_or_else(damaged)?)
                .read_to_end(&mut own)?;
            name = text(&own);
        } else if let Some(at) = name.strip_prefix('/').and_then(|at| at.parse().ok()) {
            // GNU's has it in the table that comes first.
            let rest: Option<&[u8]> = long_names.get(at..);
            // Windows ends them with a zero.
            let is_end = |byte: &u8| matches!(byte, b'\n' | 0);
            let end = rest.and_then(|rest| rest.iter().take(MAX_NAME).position(is_end));
            if let (Some(rest), Some(end)) = (rest, end) {
                name = text(&rest[..end]);
            }
        }
        let is_table: Option<fn(&[u8]) -> bool> = match &*name {
            // Those of Windows have two of these.
            "/" if index < 2 => Some(is_symbols),
            "/SYM64/" if index == 0 => Some(is_long_symbols),
            "__.SYMDEF" | "__.SYMDEF SORTED" if index == 0 => Some(is_apple_symbols),
            _ => None,
        };
        let shown = match name.trim_end_matches('/') {
            "" | "/SYM64" | "__.SYMDEF" | "__.SYMDEF SORTED" => "(symbols)",
            shown => shown,
        };
        match is_table {
            None => each(shown, &mut content),
            Some(is_table) => {
                let mut bytes = Vec::new();
                (&mut content).take(MAX_TABLE).read_to_end(&mut bytes)?;
                // Anything can be called that, and nobody else would look at it.
                if content.limit() > 0 || !is_table(&bytes) {
                    each(shown, &mut io::Cursor::new(bytes).chain(&mut content));
                }
            }
        }
        let rest = content.limit();
        leave(input, rest, size)?;
    }
    Ok(())
}

/// Where a zip ends in these bytes, for each one. It begins wherever it likes:
/// behind a script or a program that opens it, or behind a picture.
pub fn ends(bytes: &[u8]) -> Vec<usize> {
    let long = |at: usize| {
        let value = bytes.get(at..at + 4)?;
        usize::try_from(u32::from_le_bytes(value.try_into().ok()?)).ok()
    };
    // Programs that read zips contain the mark too. Here the list of files has
    // to stand before it, or the longer form of the same.
    let is_right = |at: &usize| -> bool {
        let list = long(at + 12).unwrap_or(0);
        let before = |back: usize| bytes[..*at].get(at.wrapping_sub(back)..);
        let starts = |back: usize, mark: &[u8]| before(back).is_some_and(|b| b.starts_with(mark));
        long(at + 16).is_some()
            && (starts(20, b"PK\x06\x07") || list > 0 && starts(list, b"PK\x01\x02"))
    };
    // Made once, since an artifact can have a million files in it.
    static SEARCH: LazyLock<AhoCorasick> =
        LazyLock::new(|| AhoCorasick::new([b"PK\x05\x06"]).expect("one fixed mark"));
    let found = SEARCH.find_iter(bytes).map(|found| found.start());
    found.filter(is_right).collect()
}

/// Whether the zip that ends here is what the file is, and not a part of it: the
/// end has to be where those who open it look.
pub fn is_last(bytes: &[u8], end: usize) -> bool {
    bytes.len() - end <= 22 + usize::from(u16::MAX)
}

/// How many files the list at the end of a zip has, counted in the list, and how
/// long it is.
pub fn listed(list: &[u8]) -> (usize, usize) {
    let (mut count, mut at) = (0, 0);
    while let Some(entry) = list
        .get(at..)
        .and_then(|rest| rest.get(..46))
        .filter(|entry| entry.starts_with(b"PK\x01\x02"))
    {
        let length = |at: usize| usize::from(u16::from_le_bytes([entry[at], entry[at + 1]]));
        at += 46 + length(28) + length(30) + length(32);
        count += 1;
    }
    (count, at)
}

/// The end of a zip whose last part starts here. That can have a remark.
pub fn behind(bytes: &[u8], end: usize) -> usize {
    let remark = bytes.get(end + 20..end + 22).map_or(0, |length| {
        usize::from(u16::from_le_bytes([length[0], length[1]]))
    });
    let is_text =
        |remark: &[u8]| std::str::from_utf8(remark).is_ok_and(|text| !text.contains('\0'));
    // One that isn't text is something else that was put there.
    match bytes.get(end + 22..).and_then(|rest| rest.get(..remark)) {
        Some(remark) if !is_text(remark) => end + 22,
        _ => end + 22 + remark,
    }
}

/// Whether anything is left from here on between these parts of a zip and behind
/// them. Some programs that open one go through it without looking at its list.
pub fn has_more(bytes: &[u8], from: usize, mut known: Vec<(usize, usize)>) -> bool {
    // Behind a file its size can be written once more, which takes up to 24 bytes,
    // and behind the list are two parts of 76 bytes together if the zip is large.
    // Nothing that is worth hiding fits, and what only fills up is zeros.
    const SMALL: usize = 76;
    known.sort_unstable();
    known.push((bytes.len(), bytes.len()));
    let mut at = from;
    for (start, end) in known {
        if start > at {
            let rest = bytes.get(at..start.min(bytes.len())).unwrap_or_default();
            let last = rest.iter().rposition(|byte| *byte != 0);
            if last.is_some_and(|last| last >= SMALL) {
                return true;
            }
        }
        at = at.max(end);
    }
    false
}

/// What an apk is signed with ends with this, right before the list of files.
pub const SIGNATURE_END: &[u8] = b"APK Sig Block 42";

/// Where the signature of an apk is that ends at this place.
pub fn signature(bytes: &[u8], list: usize) -> Option<std::ops::Range<usize>> {
    let size = |at: usize| {
        let size = bytes.get(at..at.checked_add(8)?)?;
        usize::try_from(u64::from_le_bytes(size.try_into().ok()?)).ok()
    };
    if !bytes.get(..list)?.ends_with(SIGNATURE_END) {
        return None;
    }
    // Its size is written at both ends, and leaves out the first of them.
    let length = size(list.checked_sub(24)?)?;
    let start = list.checked_sub(length.checked_add(8)?)?;
    (length >= 24 && size(start)? == length).then_some(start..list)
}
