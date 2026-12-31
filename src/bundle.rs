//! Programs that are packed into the one that runs them.
//!
//! A .NET program published as a single file: the program that starts it with
//! its assemblies behind it. The layout is that of the .NET SDK, versions 1
//! (.NET Core 3), 2 (.NET 5) and 6 (.NET 6 and later).

use crate::{mark, turned};
use object::{Object, ObjectSection};

/// Marks where the program keeps the place of the files packed into it.
static MARK: [u8; 32] = turned(&[
    0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38, 0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32,
    0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18, 0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae,
]);
const MAX_FILES: u32 = 100_000;
/// A program has one.
const MAX_MARKS: usize = 4;
const SEVERAL: &str = "says in more than one place which files are packed into it";
const DAMAGED: &str = "is a single-file .NET program whose list of files could not be read";
const NO_DART: &str = "has a Dart program behind it that could not be read";

pub struct Packed<'a> {
    pub name: String,
    pub bytes: &'a [u8],
    pub compressed: bool,
    /// Why it can't be unpacked.
    pub skipped: Option<&'static str>,
}

/// Where the lists of files are, one for each mark: zero if nothing is packed.
/// None at all if this doesn't start .NET programs.
pub fn places(bytes: &[u8]) -> Vec<u64> {
    if !(bytes.starts_with(b"\x7fELF")
        || bytes.starts_with(b"MZ")
        || bytes.starts_with(&[0xcf, 0xfa, 0xed, 0xfe]))
    {
        return Vec::new();
    }
    let search = aho_corasick::AhoCorasick::new([mark(&MARK)]).expect("one fixed mark");
    let place = |at: usize| Some(u64::from_le_bytes(*bytes[..at].last_chunk()?));
    let found = search.find_iter(bytes).map(|found| found.start());
    found.filter_map(place).take(MAX_MARKS).collect()
}

/// What is packed into this file, and what is wrong with it. .NET itself looks
/// at one mark only, and which one can't be told if there are more.
pub fn files(bytes: &[u8]) -> (Vec<Packed<'_>>, Option<&'static str>) {
    let places = places(bytes);
    let mut wrong = (places.len() > 1).then_some(SEVERAL);
    let mut files = Vec::new();
    for at in places.into_iter().filter(|at| *at != 0) {
        match list(bytes, at) {
            Some(packed) => files.extend(packed),
            None => wrong = Some(DAMAGED),
        }
    }
    match dart(bytes) {
        Some(Some(program)) => files.push(program),
        Some(None) => wrong = wrong.or(Some(NO_DART)),
        None => {}
    }
    (files, wrong)
}

/// What `dart compile exe` makes is the program that runs Dart, with a library
/// behind it, and at the end where that begins. Newer versions for Macs put it in a
/// section instead. `None` if it is something else.
fn dart(bytes: &[u8]) -> Option<Option<Packed<'_>>> {
    let section = bytes
        .starts_with(&[0xcf, 0xfa, 0xed, 0xfe])
        .then(|| object::File::parse(bytes).ok())
        .flatten()
        .and_then(|program| {
            let section = program.section_by_name_bytes(b"__dart_app_snap")?;
            Some(section.data().ok().filter(|library| !library.is_empty()))
        });
    let library = if let Some(library) = section {
        library
    } else {
        let (rest, mark) = bytes.split_last_chunk()?;
        let (all, start) = rest.split_last_chunk()?;
        if u64::from_le_bytes(*mark) != 0xf6f6_dcdc {
            return None;
        }
        let start = usize::try_from(u64::from_le_bytes(*start)).ok();
        let start = start.filter(|start| *start > 0 && *start < all.len());
        start.and_then(|start| all.get(start..))
    };
    Some(library.map(|bytes| Packed {
        name: "(Dart program)".to_owned(),
        bytes,
        compressed: false,
        skipped: None,
    }))
}

fn list(bytes: &[u8], at: u64) -> Option<Vec<Packed<'_>>> {
    let mut rest = bytes.get(usize::try_from(at).ok()?..)?;
    let major = u32::from_le_bytes(take(&mut rest, 4)?.try_into().ok()?);
    take(&mut rest, 4)?;
    let count = u32::from_le_bytes(take(&mut rest, 4)?.try_into().ok()?);
    text(&mut rest)?;
    match major {
        1 => {}
        2..=6 => {
            take(&mut rest, 40)?;
        }
        _ => return None,
    }
    if count > MAX_FILES {
        return None;
    }
    let mut files = Vec::new();
    for _ in 0..count {
        let start = usize::try_from(long(&mut rest)?).ok()?;
        let size = usize::try_from(long(&mut rest)?).ok()?;
        let packed = if major >= 6 {
            usize::try_from(long(&mut rest)?).ok()?
        } else {
            0
        };
        take(&mut rest, 1)?;
        let name = text(&mut rest)?;
        let length = if packed == 0 { size } else { packed };
        files.push(Packed {
            name,
            bytes: bytes.get(start..start.checked_add(length)?)?,
            compressed: packed != 0,
            skipped: None,
        });
    }
    Some(files)
}

fn take<'a>(rest: &mut &'a [u8], count: usize) -> Option<&'a [u8]> {
    let (taken, after) = rest.split_at_checked(count)?;
    *rest = after;
    Some(taken)
}

fn long(rest: &mut &[u8]) -> Option<u64> {
    Some(u64::from_le_bytes(take(rest, 8)?.try_into().ok()?))
}

/// The length comes first, seven bits to a byte.
fn text(rest: &mut &[u8]) -> Option<String> {
    let mut length = 0_usize;
    for shift in [0, 7, 14] {
        let byte = take(rest, 1)?[0];
        length |= usize::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(String::from_utf8_lossy(take(rest, length)?).into_owned());
        }
    }
    None
}
