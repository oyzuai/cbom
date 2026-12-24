//! Which line of the source an instruction came from, where a program still has
//! what a debugger needs: the line tables of DWARF.

use crate::Budget;
use gimli::{AttributeValue, DebugLine, DebugLineOffset, EndianSlice, RunTimeEndian};
use object::{Object, ObjectSection};
use std::{borrow::Cow, collections::BTreeMap};

/// Tables are packed in some programs, and say themselves how large they are.
const MAX_TABLE: u64 = 256 << 20;
/// What a row costs, against the bytes that it is made from.
const ROW: usize = 4;

type Bytes<'a> = EndianSlice<'a, RunTimeEndian>;

fn table<'a>(object: &object::File<'a>, name: &str, budget: &Budget) -> Option<Cow<'a, [u8]>> {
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
pub(super) fn of(object: &object::File, wanted: &[u64], budget: &Budget) -> BTreeMap<u64, String> {
    let mut found = BTreeMap::new();
    if !wanted.is_empty() {
        // What is damaged has fewer lines, and nothing else is missing then.
        let _ = read(object, wanted, budget, &mut found);
    }
    found
}

fn read(
    object: &object::File,
    wanted: &[u64],
    budget: &Budget,
    found: &mut BTreeMap<u64, String>,
) -> Option<()> {
    let mut wanted = wanted.to_vec();
    wanted.sort_unstable();
    wanted.dedup();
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
            let rest = &rest[..rest.len().min(4_096)];
            let end = rest.iter().position(|byte| *byte == 0)?;
            Some(String::from_utf8_lossy(&rest[..end]).into_owned())
        };
        match value {
            AttributeValue::String(text) => {
                (text.len() < 4_096).then(|| String::from_utf8_lossy(text.slice()).into_owned())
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
        let program = section
            .program(DebugLineOffset(at), size, None, None)
            .ok()?;
        let header = program.header();
        let prefix = usize::from(header.format().initial_length_size());
        let length = header.unit_length().saturating_add(prefix);
        budget.spend(header.header_length())?;
        let mut rows = program.clone().rows();
        // The row before: its address, file and line.
        let mut last: Option<(u64, u64, u64)> = None;
        while let Ok(Some((header, row))) = rows.next_row() {
            budget.spend(ROW)?;
            let address = row.address();
            if let Some((start, file, line)) = last.filter(|(start, ..)| *start < address) {
                let from = wanted.partition_point(|one| *one < start);
                for one in wanted[from..].iter().take_while(|one| **one < address) {
                    let Some(file) = header.file(file) else {
                        break;
                    };
                    budget.spend(64)?;
                    let name = text(file.path_name());
                    let folder = file.directory(header).and_then(text);
                    let Some(name) = name else {
                        break;
                    };
                    let path = match folder {
                        Some(folder) if !name.starts_with('/') && !folder.is_empty() => {
                            format!("{}/{name}", folder.trim_end_matches('/'))
                        }
                        _ => name,
                    };
                    found.entry(*one).or_insert(format!("{path}:{line}"));
                }
            }
            let line = row.line().map(std::num::NonZeroU64::get);
            last = line
                .filter(|_| !row.end_sequence())
                .map(|line| (address, row.file_index(), line));
        }
        at = at.checked_add(length.max(4))?;
    }
    Some(())
}
