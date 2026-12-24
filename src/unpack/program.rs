//! Programs with something attached behind their end, or packed into them.

use super::{
    disk::{u16_at, u32_at, u64_at},
    Out,
};

/// Where the program ends and a file system starts, if this is such a program. That
/// is how an AppImage is made: Linux starts the program, which mounts the rest.
pub fn with_image(bytes: &[u8]) -> Option<usize> {
    let is_image = |end: &usize| {
        let rest = bytes.get(*end..);
        rest.is_some_and(|rest| super::image(&rest).is_some())
    };
    ends_of_elf(bytes)?.into_iter().find(is_image)
}

/// Behind the last of the tables and sections that the head of the program names. The
/// program itself only looks at the table of sections and at the last of them.
fn ends_of_elf(bytes: &[u8]) -> Option<[usize; 2]> {
    if !bytes.starts_with(b"\x7fELF") || bytes.get(5) != Some(&1) {
        return None;
    }
    let wide = bytes.get(4) == Some(&2);
    let (table, each, count) = match wide {
        true => (u64_at(bytes, 40), u16_at(bytes, 58), u16_at(bytes, 60)),
        false => (
            u32_at(bytes, 32).into(),
            u16_at(bytes, 46),
            u16_at(bytes, 48),
        ),
    };
    let table = usize::try_from(table).ok()?;
    let start = table.checked_add(usize::from(each) * usize::from(count))?;
    let (mut end, mut last) = (start, start);
    for index in 0..usize::from(count) {
        let section = bytes.get(table + index * usize::from(each)..)?;
        let (kind, at, size) = match wide {
            true => (u32_at(section, 4), u64_at(section, 24), u64_at(section, 32)),
            false => (
                u32_at(section, 4),
                u32_at(section, 16).into(),
                u32_at(section, 20).into(),
            ),
        };
        let ends = usize::try_from(at.saturating_add(size)).unwrap_or(usize::MAX);
        // One that is only zeros takes no place in the file.
        if kind != 8 {
            end = end.max(ends);
        }
        last = start.max(ends);
    }
    Some([end, last])
}

/// Opens what is packed and attached to a program for Windows or among its
/// resources. That is how an installer in one file is made.
pub fn attached(bytes: &[u8], out: &mut dyn Out) {
    let Some(program) = Program::new(bytes) else {
        return;
    };
    program.resources(out);
    behind(
        &bytes[program.end.min(program.signature)..program.signature],
        out,
    );
}

const MAX_RESOURCES: usize = 1 << 16;

/// Everything packed that is somewhere behind the end.
fn behind(mut bytes: &[u8], out: &mut dyn Out) {
    let marks: [&[u8]; 5] = [
        b"MSCF\0\0\0\0",
        b"7z\xbc\xaf\x27\x1c\0",
        b"\xef\xbe\xad\xdeNullsoftInst",
        b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
        b"Inno Setup Setup Data (",
    ];
    let search = aho_corasick::AhoCorasick::new(marks).expect("fixed marks");
    let whole = bytes;
    for found in search.find_iter(whole) {
        // What stands in one that was opened belongs to it.
        let Some(at) = found.start().checked_sub(whole.len() - bytes.len()) else {
            continue;
        };
        let rest = &bytes[at..];
        let size = |size: u64| {
            usize::try_from(size)
                .ok()
                .filter(|size| *size <= rest.len())
        };
        let (at, size) = match found.pattern().as_usize() {
            // The rest of its header has to be right too.
            0 if rest.get(25) == Some(&1) => (at, size(u32_at(rest, 8).into())),
            1 => (at, super::sevenz::end(&rest).and_then(size)),
            2 if at >= 4 => {
                let size = u32_at(rest, 20) as usize;
                (at - 4, (size <= rest.len() + 4).then_some(size))
            }
            // Where these end isn't written at the start.
            3 | 4 => (at, Some(rest.len())),
            _ => continue,
        };
        if let Some(size) = size.filter(|size| *size > 0) {
            out.disk("", &&bytes[at..at + size]);
            bytes = &bytes[at + size..];
        }
    }
}

struct Program<'a> {
    bytes: &'a [u8],
    /// Address, size in the file and place in it of each section.
    sections: Vec<(u32, u32, u32)>,
    resources: u32,
    end: usize,
    signature: usize,
}

impl<'a> Program<'a> {
    fn new(bytes: &'a [u8]) -> Option<Self> {
        if !bytes.starts_with(b"MZ") {
            return None;
        }
        let head = bytes.get(u32_at(bytes, 60) as usize..)?;
        let head = head.strip_prefix(b"PE\0\0")?;
        let (count, optional) = (usize::from(u16_at(head, 2)), usize::from(u16_at(head, 16)));
        let options = head.get(20..20 + optional)?;
        let folders = match u16_at(options, 0) {
            0x10b => 96,
            0x20b => 112,
            _ => return None,
        };
        let table = head.get(20 + optional..)?.get(..40 * count)?;
        let sections = table.as_chunks::<40>().0.iter();
        let sections = sections.map(|s| (u32_at(s, 12), u32_at(s, 16), u32_at(s, 20)));
        let sections: Vec<_> = sections.collect();
        let ends = sections
            .iter()
            .map(|(_, size, at)| u64::from(*size) + u64::from(*at));
        let end = usize::try_from(ends.max()?).ok()?;
        // Its signature is the only part that is named by its place in the file.
        let signature = u32_at(options, folders + 32) as usize;
        Some(Self {
            bytes,
            sections,
            resources: u32_at(options, folders + 16),
            end,
            signature: match signature {
                0 => bytes.len(),
                at => at.min(bytes.len()),
            },
        })
    }

    fn at(&self, address: u32) -> Option<&'a [u8]> {
        self.sections.iter().find_map(|(start, size, at)| {
            let from = address.checked_sub(*start).filter(|from| from < size)?;
            self.bytes.get(*at as usize + from as usize..)
        })
    }

    /// Three levels: what it is, its name, and its language.
    fn resources(&self, out: &mut dyn Out) {
        let Some(table) = self.at(self.resources).filter(|_| self.resources != 0) else {
            return;
        };
        let mut waiting = vec![(0, String::from("(resources)"), 0)];
        let mut left = MAX_RESOURCES;
        while let Some((at, path, depth)) = waiting.pop() {
            let Some(folder) = table.get(at..) else {
                continue;
            };
            let count = usize::from(u16_at(folder, 12)) + usize::from(u16_at(folder, 14));
            let entries = folder.get(16..).unwrap_or_default().as_chunks::<8>().0;
            for entry in entries.iter().take(count) {
                left -= 1;
                if left == 0 {
                    out.missed("(resources)", "are more than are looked at");
                    return;
                }
                let (name, place) = (u32_at(entry, 0), u32_at(entry, 4));
                let place_below = (place & !(1 << 31)) as usize;
                let path = match depth {
                    2 => path.clone(),
                    _ => format!("{path}/{}", resource_name(table, name)),
                };
                if place >> 31 == 1 {
                    if depth < 2 {
                        waiting.push((place_below, path, depth + 1));
                    }
                    continue;
                }
                let about = table.get(place_below..).unwrap_or_default();
                let content = self.at(u32_at(about, 0));
                let content = content.and_then(|c| c.get(..u32_at(about, 4) as usize));
                if let Some(content) = content.filter(|content| is_packed(content)) {
                    out.disk(&path, &content);
                }
            }
        }
    }
}

/// A number, or where a text with its length is.
fn resource_name(table: &[u8], name: u32) -> String {
    if name >> 31 == 0 {
        return name.to_string();
    }
    let text = table
        .get((name & !(1 << 31)) as usize..)
        .unwrap_or_default();
    let units = text.get(2..).unwrap_or_default().as_chunks::<2>().0.iter();
    let units = units.take(usize::from(u16_at(text, 0)).min(256));
    let units: Vec<u16> = units.map(|unit| u16::from_le_bytes(*unit)).collect();
    String::from_utf16_lossy(&units)
}

/// Archives, installers and other programs. Icons, texts and the like belong to the
/// program itself.
fn is_packed(bytes: &[u8]) -> bool {
    let marks: [&[u8]; 9] = [
        b"MSCF\0\0\0\0",
        b"7z\xbc\xaf\x27\x1c",
        b"PK\x03\x04",
        b"MZ",
        b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
        b"\x1f\x8b\x08",
        b"\xfd7zXZ\0",
        b"-----BEGIN ",
        b"\x7fELF",
    ];
    marks.iter().any(|mark| bytes.starts_with(mark))
}
