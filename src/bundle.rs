//! A .NET program published as a single file: the program that starts it with
//! its assemblies behind it. The layout is that of the .NET SDK, versions 1
//! (.NET Core 3), 2 (.NET 5) and 6 (.NET 6 and later).

/// Marks where the program keeps the place of the files packed into it.
const MARK: [u8; 32] = [
    0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38, 0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32,
    0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18, 0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae,
];
const MAX_FILES: u32 = 100_000;
const DAMAGED: &str = "is a single-file .NET program whose list of files could not be read";

pub struct Packed<'a> {
    pub name: String,
    pub bytes: &'a [u8],
    pub compressed: bool,
}

/// Where the list of files is: `None` if this doesn't start .NET programs,
/// zero if nothing is packed into it.
pub fn place(bytes: &[u8]) -> Option<u64> {
    if !(bytes.starts_with(b"\x7fELF")
        || bytes.starts_with(b"MZ")
        || bytes.starts_with(&[0xcf, 0xfa, 0xed, 0xfe]))
    {
        return None;
    }
    let at = aho_corasick::AhoCorasick::new([MARK])
        .ok()?
        .find(bytes)?
        .start();
    let place = bytes.get(at.checked_sub(8)?..at)?;
    Some(u64::from_le_bytes(place.try_into().ok()?))
}

/// `None` when nothing is packed into this file.
pub fn files(bytes: &[u8]) -> Option<Result<Vec<Packed<'_>>, &'static str>> {
    let at = place(bytes).filter(|at| *at != 0)?;
    Some(list(bytes, at).ok_or(DAMAGED))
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
