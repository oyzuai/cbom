//! Which line of the source an instruction came from, where a program still has
//! what a debugger needs: the line tables of DWARF.

use crate::Budget;
use gimli::{AttributeValue, DebugLine, DebugLineOffset, EndianSlice, Reader, RunTimeEndian};
use object::{Object, ObjectSection};
use std::{
    borrow::Cow,
    cell::Cell,
    collections::{BTreeMap, BTreeSet, HashMap},
};

/// Tables are packed in some programs, and say themselves how large they are.
const MAX_TABLE: u64 = 256 << 20;
const MAX_NAME: usize = 4_096;
/// The names of folders and files of one table. Real ones take a few KiB, and
/// each byte can ask for a hundred in memory.
const MAX_HEADER: u64 = 1 << 20;
const HEADER_BYTE: usize = 64;
/// What a row costs, against the bytes that it is made from.
const ROW: usize = 8;

/// Lines are good to have. What they take is a part of what the file may, so
/// that damaged ones can't keep the rest from being read.
struct Share<'a>(&'a Budget, Cell<usize>);

impl Share<'_> {
    fn spend(&self, work: usize) -> Option<()> {
        self.1.set(self.1.get().checked_sub(work)?);
        self.0.spend(work)
    }
}

type Bytes<'a> = EndianSlice<'a, RunTimeEndian>;

fn table<'a>(object: &object::File<'a>, name: &str, budget: &Share) -> Option<Cow<'a, [u8]>> {
    let Some(section) = object.section_by_name(name) else {
        return Some(Cow::Borrowed(&[]));
    };
    let packed = section.compressed_data().ok()?;
    if packed.uncompressed_size > MAX_TABLE {
        return None;
    }
    budget.spend(usize::try_from(packed.uncompressed_size).ok()?)?;
    packed.decompress().ok()
}

/// The file and line of each of these addresses, for those that have one.
pub(in crate::crypto) fn of(
    object: &object::File,
    wanted: &[u64],
    budget: &Budget,
) -> BTreeMap<u64, String> {
    let mut found = BTreeMap::new();
    if !wanted.is_empty() {
        // What is damaged has fewer lines, and nothing else is missing then.
        let share = Share(budget, Cell::new(budget.of_file() / 2));
        let _ = read(object, wanted, &share, &mut found);
    }
    found
}

fn read(
    object: &object::File,
    wanted: &[u64],
    budget: &Share,
    found: &mut BTreeMap<u64, String>,
) -> Option<()> {
    // Those that have no line yet.
    let mut wanted: BTreeSet<u64> = wanted.iter().copied().collect();
    let endian = match object.is_little_endian() {
        true => RunTimeEndian::Little,
        false => RunTimeEndian::Big,
    };
    let lines = table(object, ".debug_line", budget)?;
    let texts = table(object, ".debug_line_str", budget)?;
    let others = table(object, ".debug_str", budget)?;
    let text = |value: AttributeValue<Bytes>| -> Option<String> {
        let from = |table: &[u8], at: usize| {
            let rest = table.get(at..)?;
            let rest = &rest[..rest.len().min(MAX_NAME)];
            let end = rest.iter().position(|byte| *byte == 0)?;
            Some(String::from_utf8_lossy(&rest[..end]).into_owned())
        };
        match value {
            AttributeValue::String(text) => {
                (text.len() < MAX_NAME).then(|| String::from_utf8_lossy(text.slice()).into_owned())
            }
            AttributeValue::DebugLineStrRef(at) => from(&texts, at.0),
            AttributeValue::DebugStrRef(at) => from(&others, at.0),
            _ => None,
        }
    };
    let size = if object.is_64() { 8 } else { 4 };
    let section = DebugLine::new(&lines, endian);
    let mut at = 0;
    // One table behind the other, each for one file that was compiled.
    while at < lines.len() {
        budget.spend(64)?;
        let (length, header) = lengths(&lines[at..], endian)?;
        if header > MAX_HEADER {
            at = at.checked_add(length)?;
            continue;
        }
        budget.spend(usize::try_from(header).ok()? * HEADER_BYTE)?;
        let program = section
            .program(DebugLineOffset(at), size, None, None)
            .ok()?;
        let mut rows = program.rows();
        let mut paths: HashMap<u64, Option<String>> = HashMap::new();
        // The row before: its address, file and line.
        let mut last: Option<(u64, u64, u64)> = None;
        while let Ok(Some((header, row))) = rows.next_row() {
            budget.spend(ROW)?;
            let address = row.address();
            if let Some((start, index, line)) = last.filter(|(start, ..)| *start < address) {
                while let Some(one) = wanted.range(start..address).next().copied() {
                    let path = paths.entry(index).or_insert_with(|| {
                        let file = header.file(index)?;
                        let folder = file.directory(header).and_then(text);
                        let name = text(file.path_name())?;
                        let on_windows = object.format() == object::BinaryFormat::Pe;
                        let (folder, name) = match on_windows {
                            true => (
                                folder.map(|folder| crate::windows_path_text(&folder)),
                                crate::windows_path_text(&name),
                            ),
                            false => (folder, name),
                        };
                        let absolute = name.starts_with('/')
                            || on_windows && name.as_bytes().get(1..3) == Some(b":/");
                        Some(match folder {
                            Some(folder) if !absolute && !folder.is_empty() => {
                                format!("{}/{name}", folder.trim_end_matches('/'))
                            }
                            _ => name,
                        })
                    });
                    // Looking for the names takes this much, also without one.
                    budget.spend(path.as_ref().map_or(2 * MAX_NAME, String::len) + 64)?;
                    let Some(path) = path else {
                        break;
                    };
                    found.insert(one, format!("{path}:{line}"));
                    wanted.remove(&one);
                }
            }
            let line = row.line().map(std::num::NonZeroU64::get);
            last = line
                .filter(|_| !row.end_sequence())
                .map(|line| (address, row.file_index(), line));
        }
        at = at.checked_add(length)?;
    }
    Some(())
}

/// How long the table is that begins here, and the part of it with the names. A
/// table says so before anything that takes memory.
fn lengths(table: &[u8], endian: RunTimeEndian) -> Option<(usize, u64)> {
    let mut rest = EndianSlice::new(table, endian);
    let (length, format) = rest.read_initial_length().ok()?;
    let version = rest.read_u16().ok()?;
    if version >= 5 {
        // The sizes of an address and of a segment.
        rest.read_u16().ok()?;
    }
    let header = rest.read_length(format).ok()?;
    let whole = length.checked_add(usize::from(format.initial_length_size()))?;
    Some((whole, u64::try_from(header).ok()?))
}
