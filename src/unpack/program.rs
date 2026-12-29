//! Programs with something attached behind their end, or packed into them.

use super::{
    compress,
    disk::{u16_at, u32_at, u64_at},
    signature::{self, Signature, MAX_SIGNATURES, TOO_MUCH, WRONG},
    Out, BEHIND,
};
use std::ops::Range;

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

/// A program can end after its last section. Count its tables and all the
/// segments it loads, even when it has no section table.
fn native_end(bytes: &[u8]) -> Option<usize> {
    use object::{elf, macho, Endianness, FileKind};
    let end = match FileKind::parse(bytes).ok()? {
        FileKind::Elf32 => elf_end::<elf::FileHeader32<Endianness>>(bytes),
        FileKind::Elf64 => elf_end::<elf::FileHeader64<Endianness>>(bytes),
        FileKind::MachO32 => mac_end::<macho::MachHeader32<Endianness>>(bytes),
        FileKind::MachO64 => mac_end::<macho::MachHeader64<Endianness>>(bytes),
        _ => None,
    }?;
    usize::try_from(end).ok()
}

fn extent((at, size): (u64, u64)) -> u64 {
    if size == 0 {
        0
    } else {
        at.saturating_add(size)
    }
}

fn elf_end<H: object::read::elf::FileHeader>(bytes: &[u8]) -> Option<u64> {
    use object::read::elf::{ProgramHeader, SectionHeader};
    let header = H::parse(bytes).ok()?;
    let order = header.endian().ok()?;
    if !matches!(
        header.e_type(order),
        object::elf::ET_EXEC | object::elf::ET_DYN
    ) {
        return None;
    }
    let segments = header.program_headers(order, bytes).ok()?;
    let sections = header.section_headers(order, bytes).ok()?;
    let mut end = size_of::<H>() as u64;
    end = end.max(extent((
        header.e_phoff(order).into(),
        size_of_val(segments) as u64,
    )));
    end = end.max(extent((
        header.e_shoff(order).into(),
        size_of_val(sections) as u64,
    )));
    for segment in segments {
        end = end.max(extent(segment.file_range(order)));
    }
    for section in sections {
        if let Some(place) = section.file_range(order) {
            end = end.max(extent(place));
        }
    }
    Some(end)
}

fn mac_end<H: object::read::macho::MachHeader>(bytes: &[u8]) -> Option<u64> {
    use object::{
        macho,
        read::macho::{LoadCommandVariant, Segment},
    };
    let header = H::parse(bytes, 0).ok()?;
    let order = header.endian().ok()?;
    if !matches!(
        header.filetype(order),
        macho::MH_EXECUTE | macho::MH_DYLIB | macho::MH_BUNDLE
    ) {
        return None;
    }
    let mut end = size_of::<H>() as u64 + u64::from(header.sizeofcmds(order));
    for command in header.load_commands(order, bytes, 0).ok()? {
        let place = match command.ok()?.variant().ok()? {
            LoadCommandVariant::Segment32(part, _) => part.file_range(order),
            LoadCommandVariant::Segment64(part, _) => part.file_range(order),
            LoadCommandVariant::LinkeditData(data) => (
                data.dataoff.get(order).into(),
                data.datasize.get(order).into(),
            ),
            LoadCommandVariant::Symtab(names) => {
                let each = if header.is_type_64() { 16 } else { 12 };
                end = end.max(extent((
                    names.symoff.get(order).into(),
                    u64::from(names.nsyms.get(order)) * each,
                )));
                (
                    names.stroff.get(order).into(),
                    names.strsize.get(order).into(),
                )
            }
            _ => continue,
        };
        end = end.max(extent(place));
    }
    Some(end)
}

/// Opens what is packed and attached to a program for Windows, or anywhere in it. That
/// is how an installer in one file is made. What is behind the program and isn't opened
/// is a file by itself, unless others know that and took files from there.
pub fn attached(bytes: &[u8], has_files: bool, out: &mut dyn Out) {
    if !bytes.starts_with(b"MZ") {
        if !has_files {
            if let Some(end) = native_end(bytes) {
                behind(bytes, end, Vec::new(), out);
            }
        }
        return;
    }
    let Some(program) = Program::new(bytes) else {
        packed(bytes, 0..0, Vec::new(), out);
        return;
    };
    let mut known = program.resources(out);
    known.sort_unstable();
    known = packed(bytes, program.head..program.end, known, out);
    let (at, end) = program.signature;
    if out.pay(signature::work(end.saturating_sub(at))).is_err() {
        return;
    }
    match program.signatures() {
        Some(Ok(all)) => {
            known.push(program.signature);
            for one in all {
                signature::show("(signature)", one, out);
            }
        }
        Some(Err(reason)) => out.missed("(signature)", reason),
        None => {}
    }
    known.extend(program.symbols());
    if !has_files {
        behind(bytes, program.end, known, out);
    }
}

const MAX_RESOURCES: usize = 1 << 16;
/// What it costs to look at one of them.
const ENTRY: usize = 256;

/// Where something is, and where it ends.
type Place = (usize, usize);

/// Everything packed that is somewhere behind the header, whatever the header says is
/// there. What is in one of the known places was opened before. Adds the new ones.
fn packed(bytes: &[u8], program: Range<usize>, known: Vec<Place>, out: &mut dyn Out) -> Vec<Place> {
    let marks: [&[u8]; 5] = [
        b"MSCF\0\0\0\0",
        b"7z\xbc\xaf\x27\x1c\0",
        b"\xef\xbe\xad\xdeNullsoftInst",
        b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
        INNO,
    ];
    let search = aho_corasick::AhoCorasick::new(marks).expect("fixed marks");
    let mut all = known.clone();
    let mut known = known.into_iter().peekable();
    let (start, mut end) = (program.start, program.start);
    for found in search.find_iter(bytes.get(start..).unwrap_or_default()) {
        let at = start + found.start();
        while let Some((_, behind)) = known.next_if(|(from, _)| *from <= at) {
            end = end.max(behind);
        }
        // What stands in one that was opened belongs to it.
        if at < end {
            continue;
        }
        let rest = &bytes[at..];
        let (at, size) = match found.pattern().as_usize() {
            0 => (at, super::cab::size(rest)),
            1 => (at, super::sevenz::end(&rest)),
            2 if at >= end + 4 => {
                let size = u32_at(rest, 20).into();
                (at - 4, (size <= rest.len() as u64 + 4).then_some(size))
            }
            // Where these end isn't written at the start.
            3 if super::ole::is_header(rest) => (at, Some(rest.len() as u64)),
            4 if at >= program.end || is_inno(rest) => (at, Some(rest.len() as u64)),
            _ => continue,
        };
        let size = size.and_then(|size| usize::try_from(size).ok());
        let size = size.filter(|size| (1..=bytes.len() - at).contains(size));
        if let Some(size) = size {
            out.attached("", &bytes[at..at + size]);
            end = at + size;
            all.push((at, end));
        }
    }
    all
}

/// A 7-Zip self-extractor can put UTF-8 installation instructions immediately
/// before its archive. Only line endings can follow the first closing marker.
fn install_settings(bytes: &[u8]) -> bool {
    const END: &str = ";!@InstallEnd@!";
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let Some(body) = text.strip_prefix(";!@Install@!UTF-8!") else {
        return false;
    };
    let Some((settings, rest)) = body.split_once(END) else {
        return false;
    };
    settings.starts_with(['\n', '\r'])
        && settings.ends_with(['\n', '\r'])
        && !settings.contains('\0')
        && rest.trim_matches(['\n', '\r']).is_empty()
}

/// What is behind the end of the program, in none of the known places.
fn behind(bytes: &[u8], mut at: usize, mut known: Vec<Place>, out: &mut dyn Out) {
    known.sort_unstable();
    known.push((bytes.len(), bytes.len()));
    let mut count = 0;
    for (from, to) in known {
        let gap = bytes.get(at..from).unwrap_or_default();
        at = at.max(to);
        let Some(zeros) = gap.iter().position(|byte| *byte != 0) else {
            continue;
        };
        if bytes[from..].starts_with(b"7z\xbc\xaf\x27\x1c\0") && install_settings(&gap[zeros..]) {
            out.file("(7z settings)", &mut &gap[zeros..]);
            continue;
        }
        count += 1;
        let name = match count {
            1 => BEHIND.to_owned(),
            count => format!("(behind the end {count})"),
        };
        // Zeros can fill it up in front, or belong to it.
        match super::image(&gap).is_some() {
            true => out.attached(&name, gap),
            false => out.attached(&name, &gap[zeros..]),
        }
    }
}

const INNO: &[u8] = b"Inno Setup Setup Data (";

/// The program that unpacks these has the same mark in its code. Behind the real one
/// is a header with its sum: of a size, and of whether it is packed.
fn is_inno(bytes: &[u8]) -> bool {
    let Some(header) = bytes.get(64..73) else {
        return false;
    };
    let (sum, rest) = header.split_at(4);
    let mut now = flate2::Crc::new();
    now.update(rest);
    sum == now.sum().to_le_bytes()
}

/// Each ends where it says itself, and is filled up to eight bytes.
fn signatures(mut rest: &[u8]) -> Result<Vec<Signature<'_>>, &'static str> {
    let mut all = Vec::new();
    while !super::is_empty(rest) {
        let size = u32_at(rest, 0) as usize;
        // Its version, and that it is PKCS #7.
        let is_known = matches!(u16_at(rest, 4), 0x100 | 0x200) && u16_at(rest, 6) == 2;
        let content = rest.get(8..size).filter(|_| is_known).ok_or(WRONG)?;
        all.push(signature::read(content)?);
        if all.len() > MAX_SIGNATURES {
            return Err(TOO_MUCH);
        }
        let (filled, next) = rest[size..]
            .split_at_checked(size.next_multiple_of(8) - size)
            .unwrap_or((&rest[size..], &[]));
        if !super::is_empty(filled) {
            return Err(WRONG);
        }
        rest = next;
    }
    match all.is_empty() {
        true => Err(WRONG),
        false => Ok(all),
    }
}

struct Program<'a> {
    bytes: &'a [u8],
    /// Where the list of sections ends.
    head: usize,
    /// Address, size in the file and place in it of each section.
    sections: Vec<(u32, u32, u32)>,
    resources: u32,
    end: usize,
    signature: Place,
    symbols: (usize, usize),
}

impl<'a> Program<'a> {
    fn new(bytes: &'a [u8]) -> Option<Self> {
        let start = u32_at(bytes, 60) as usize;
        let head = bytes.get(start..)?.strip_prefix(b"PE\0\0")?;
        let (count, optional) = (usize::from(u16_at(head, 2)), usize::from(u16_at(head, 16)));
        let options = head.get(20..20 + optional)?;
        let folders = match u16_at(options, 0) {
            0x10b => 96,
            0x20b => 112,
            _ => return None,
        };
        let table = head.get(20 + optional..)?;
        let sections = table.as_chunks::<40>().0.iter().take(count);
        let sections = sections.map(|s| (u32_at(s, 12), u32_at(s, 16), u32_at(s, 20)));
        let sections: Vec<_> = sections.collect();
        let head_end = start + 24 + optional + 40 * sections.len();
        // One without a size can have any place.
        let ends = sections.iter().filter(|(_, size, _)| *size > 0);
        let ends = ends.map(|(_, size, at)| (*size as usize).saturating_add(*at as usize));
        let end = ends.fold(head_end, usize::max).min(bytes.len());
        // Its signature is the only part that is named by its place in the file.
        let about = |at: usize| u32_at(options, folders + at) as usize;
        Some(Self {
            bytes,
            head: head_end,
            sections,
            resources: u32_at(options, folders + 16),
            end,
            signature: (about(32), about(32).saturating_add(about(36))),
            symbols: (u32_at(head, 8) as usize, u32_at(head, 12) as usize),
        })
    }

    /// What is said to be a signature, if it is one and nothing else, or several.
    fn signatures(&self) -> Option<Result<Vec<Signature<'a>>, &'static str>> {
        let (at, end) = self.signature;
        if (at, end) == (0, 0) {
            return None;
        }
        let is_there = at >= self.end && end - at <= signature::MAX;
        let rest = self.bytes.get(at..end).filter(|_| is_there);
        Some(rest.ok_or(WRONG).and_then(signatures))
    }

    /// Names for a debugger, which some compilers put behind the end: 18 bytes for each,
    /// and then those that are too long for that.
    fn symbols(&self) -> Option<Place> {
        let (at, count) = self.symbols;
        let texts = count.checked_mul(18)?.checked_add(at)?;
        let size = u32_at(self.bytes.get(texts..)?, 0) as usize;
        let is_there = at >= self.end && count > 0 && size >= 4;
        let end = texts.checked_add(size)?;
        (is_there && end <= self.bytes.len()).then_some((at, end))
    }

    /// Where in the file something is that has this address.
    fn place(&self, address: u32) -> Option<usize> {
        self.sections.iter().find_map(|(start, size, at)| {
            let from = address.checked_sub(*start).filter(|from| from < size)?;
            Some(*at as usize + from as usize)
        })
    }

    /// Three levels: what it is, its name, and its language. Returns where those are that
    /// were opened.
    fn resources(&self, out: &mut dyn Out) -> Vec<Place> {
        let mut opened = Vec::new();
        let table = self.place(self.resources).filter(|_| self.resources != 0);
        let Some(table) = table.and_then(|at| self.bytes.get(at..)) else {
            return opened;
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
                // Each can have a long name, and be in the last of many sections.
                if out.pay(ENTRY + self.sections.len()).is_err() {
                    return opened;
                }
                left -= 1;
                if left == 0 {
                    out.missed("(resources)", "are more than are looked at");
                    return opened;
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
                let Some(at) = self.place(u32_at(about, 0)) else {
                    continue;
                };
                let end = at.saturating_add(u32_at(about, 4) as usize);
                let content = self.bytes.get(at..end).unwrap_or_default();
                if is_packed(content) {
                    out.disk(&path, &content);
                    // These say nothing of what is behind their own end.
                    let is_open = content.starts_with(b"-----") || content.starts_with(b"\x7fELF");
                    opened.extend((!is_open).then_some((at, end)));
                }
            }
        }
        opened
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
pub fn is_packed(bytes: &[u8]) -> bool {
    let marks: [&[u8]; 7] = [
        b"MSCF\0\0\0\0",
        b"7z\xbc\xaf\x27\x1c",
        b"PK\x03\x04",
        b"MZ",
        b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
        b"-----BEGIN ",
        b"\x7fELF",
    ];
    let is_nsis = super::nsis::is_nsis(&bytes);
    is_nsis || compress::kind(bytes).is_some() || marks.iter().any(|mark| bytes.starts_with(mark))
}
