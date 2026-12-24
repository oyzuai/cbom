//! What a program for Linux takes from libraries, as the one who loads it sees
//! it. A list of sections isn't needed to run a program, and can be taken out.

use crate::Budget;
use object::{
    elf, pod,
    read::elf::{Dyn, ElfFile, FileHeader, ProgramHeader, Sym},
    Endianness, Object, ObjectSegment, ReadRef,
};

const MAX_ROWS: usize = 4_096;
const MAX_TEXT: usize = 4_096;

#[derive(Default)]
pub(super) struct Loaded {
    pub calls: Vec<String>,
    pub offers: Vec<String>,
    pub needs: Vec<String>,
    /// How it calls itself.
    pub own: Option<String>,
    /// Whether something of this could not be read.
    pub is_unclear: bool,
}

/// `None` for a program that has a list of sections, which says the same.
pub(super) fn read(object: &object::File, budget: &Budget) -> Option<Loaded> {
    match object {
        object::File::Elf64(file) => of(file, budget),
        object::File::Elf32(file) => of(file, budget),
        _ => None,
    }
}

fn of<Elf: FileHeader<Endian = Endianness>>(
    file: &ElfFile<Elf>,
    budget: &Budget,
) -> Option<Loaded> {
    if file.sections().next().is_some() {
        return None;
    }
    let endian = file.endian();
    let headers = file.elf_program_headers().iter();
    let mut rows = headers.filter_map(|part| part.dynamic(endian, file.data()).transpose());
    let mut found = Loaded::default();
    match rows.next()? {
        Ok(rows) if fill(&mut found, file, rows, budget).is_some() => {}
        _ => found.is_unclear = true,
    }
    Some(found)
}

fn fill<Elf: FileHeader<Endian = Endianness>>(
    found: &mut Loaded,
    file: &ElfFile<Elf>,
    rows: &[Elf::Dyn],
    budget: &Budget,
) -> Option<()> {
    let endian = file.endian();
    let at = |address: u64| {
        file.segments().find_map(|segment| {
            let inside = address.checked_sub(segment.address())?;
            let bytes = segment.data().ok()?;
            bytes
                .get(usize::try_from(inside).ok()?..)
                .filter(|rest| !rest.is_empty())
        })
    };
    let all = |tag: elf::DynamicTag| {
        let rows = rows.iter().take(MAX_ROWS);
        rows.filter(move |row| row.tag(endian) == tag)
            .map(|row| row.val(endian))
    };
    let one = |tag: elf::DynamicTag| all(tag).next();
    let strings = at(one(elf::DT_STRTAB)?)?;
    let text = |start: u64| {
        let rest = strings.get(usize::try_from(start).ok()?..)?;
        let rest = &rest[..rest.len().min(MAX_TEXT)];
        let end = rest.iter().position(|byte| *byte == 0)?;
        budget.spend(end + 32)?;
        Some(String::from_utf8_lossy(&rest[..end]).into_owned())
    };
    for name in all(elf::DT_NEEDED) {
        found.needs.push(text(name)?);
    }
    found.own = one(elf::DT_SONAME).and_then(text);
    let start = one(elf::DT_SYMTAB)?;
    let symbols = at(start)?;
    let size = size_of::<Elf::Sym>();
    // Only one of the two forms of a table for searching says how many there are.
    // Linkers put the names right behind the list.
    let count = match one(elf::DT_HASH) {
        Some(table) => at(table)?.read_at::<object::U32<_>>(4).ok()?.get(endian) as usize,
        None => usize::try_from(one(elf::DT_STRTAB)?.checked_sub(start)?).ok()? / size,
    };
    budget.spend(count.checked_mul(size)?)?;
    let (symbols, _) = pod::slice_from_bytes::<Elf::Sym>(symbols, count).ok()?;
    for symbol in symbols.iter().skip(1) {
        let name = text(symbol.st_name(endian).into())?;
        if name.is_empty() {
            continue;
        }
        match symbol.is_undefined(endian) {
            true => found.calls.push(name),
            false => found.offers.push(name),
        }
    }
    Some(())
}
