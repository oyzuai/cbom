//! What a program for Linux takes from libraries, as the one who loads it sees
//! it. Sections aren't needed to run a program, and can be taken out or be wrong.

use crate::Budget;
use object::{
    elf, pod,
    read::elf::{Dyn, ElfFile, FileHeader, GnuHashTable, ProgramHeader, Sym},
    read::macho::{MachHeader, MachOFile},
    Endianness, Object, ObjectSegment, ReadRef,
};

const MAX_ROWS: usize = 4_096;
const MAX_TEXT: usize = 4_096;

#[derive(Default)]
pub(super) struct Loaded {
    pub calls: Vec<String>,
    /// These imports need a named provider before they can identify a signature.
    pub versioned_signatures: std::collections::BTreeSet<String>,
    pub offers: Vec<String>,
    pub needs: Vec<String>,
    /// How it calls itself.
    pub own: Option<String>,
    /// Whether something of this could not be read.
    pub is_unclear: bool,
}

/// `None` for a file that doesn't load anything.
pub(super) fn read(object: &object::File, budget: &Budget) -> Option<Loaded> {
    match object {
        object::File::Elf64(file) => of(file, budget),
        object::File::Elf32(file) => of(file, budget),
        _ => None,
    }
}

/// Whether the file says what to load with it, or who loads it. What was taken out
/// of a program for a debugger has the rows that say so, and nothing where they point.
pub(super) fn is_led(object: &object::File) -> bool {
    match object {
        object::File::Elf64(file) => is_led_elf(file),
        object::File::Elf32(file) => is_led_elf(file),
        object::File::MachO64(file) => is_led_apple(file),
        object::File::MachO32(file) => is_led_apple(file),
        _ => false,
    }
}

fn is_led_elf<Elf: FileHeader<Endian = Endianness>>(file: &ElfFile<Elf>) -> bool {
    let endian = file.endian();
    file.elf_program_headers().iter().any(|part| {
        let (kind, size) = (part.p_type(endian), part.p_filesz(endian).into());
        // Linux takes the name of who loads it from the file, and that one the rest
        // from memory, whatever the row says of the file.
        kind == elf::PT_INTERP && size > 0
            || kind == elf::PT_DYNAMIC
                && (size > 0 || at(file, part.p_vaddr(endian).into()).is_some())
    })
}

fn is_led_apple<Mach: MachHeader<Endian = Endianness>>(file: &MachOFile<Mach>) -> bool {
    let Ok(mut commands) = file.macho_load_commands() else {
        return true;
    };
    loop {
        match commands.next() {
            Ok(Some(command)) if matches!(command.dylib(), Ok(None)) => {}
            Ok(None) => return false,
            _ => return true,
        }
    }
}

/// What is in memory from this address on.
fn at<'a, Elf: FileHeader<Endian = Endianness>>(
    file: &ElfFile<'a, Elf>,
    address: u64,
) -> Option<&'a [u8]> {
    file.segments().find_map(|segment| {
        let inside = address.checked_sub(segment.address())?;
        let bytes = segment.data().ok()?;
        bytes
            .get(usize::try_from(inside).ok()?..)
            .filter(|rest| !rest.is_empty())
    })
}

fn of<Elf: FileHeader<Endian = Endianness>>(
    file: &ElfFile<Elf>,
    budget: &Budget,
) -> Option<Loaded> {
    let endian = file.endian();
    let mut headers = file.elf_program_headers().iter();
    // The last one counts, and where it is in memory, not where it says it is in
    // the file.
    let table = headers.rfind(|part| part.p_type(endian) == elf::PT_DYNAMIC)?;
    let mut found = Loaded::default();
    if fill(&mut found, file, table.p_vaddr(endian).into(), budget).is_none() {
        found.is_unclear = true;
    }
    Some(found)
}

fn fill<Elf: FileHeader<Endian = Endianness>>(
    found: &mut Loaded,
    file: &ElfFile<Elf>,
    table: u64,
    budget: &Budget,
) -> Option<()> {
    let endian = file.endian();
    let at = |address: u64| at(file, address);
    let rows = at(table)?;
    let count = (rows.len() / size_of::<Elf::Dyn>()).min(MAX_ROWS);
    let (rows, _) = pod::slice_from_bytes::<Elf::Dyn>(rows, count).ok()?;
    let end = rows
        .iter()
        .position(|row| row.tag(endian) == elf::DT_NULL)?;
    let rows = &rows[..end];
    let all = |tag: elf::DynamicTag| {
        rows.iter()
            .filter(move |row| row.tag(endian) == tag)
            .map(|row| row.val(endian))
    };
    let one = |tag: elf::DynamicTag| all(tag).next();
    let strings = at(one(elf::DT_STRTAB)?)?;
    let mut room = super::MAX_NAMES;
    let text = |start: u64, room: &mut usize| {
        let rest = strings.get(usize::try_from(start).ok()?..)?;
        let rest = &rest[..rest.len().min(MAX_TEXT)];
        let end = rest.iter().position(|byte| *byte == 0)?;
        budget.spend(end + 32)?;
        let name = String::from_utf8_lossy(&rest[..end]);
        super::keep(room, &name).ok()?;
        Some(name.into_owned())
    };
    for name in all(elf::DT_NEEDED) {
        let name = text(name, &mut room)?;
        // Nothing has no name.
        found.is_unclear |= name.is_empty();
        found
            .needs
            .extend(Some(name).filter(|name| !name.is_empty()));
    }
    if let Some(name) = one(elf::DT_SONAME) {
        found.own = Some(text(name, &mut room)?);
    }
    if one(elf::DT_SYMTAB).is_none() {
        return Some(());
    }
    let start = one(elf::DT_SYMTAB)?;
    let symbols = at(start)?;
    let size = size_of::<Elf::Sym>();
    // How many there are is only told by the tables to search in them, and not by
    // one of these if nothing is offered. Then the list goes on to the next table.
    let behind = [
        elf::DT_STRTAB,
        elf::DT_GNU_HASH,
        elf::DT_VERSYM,
        elf::DT_VERNEED,
        elf::DT_VERDEF,
        elf::DT_RELA,
        elf::DT_REL,
        elf::DT_JMPREL,
    ];
    let behind = behind.into_iter().filter_map(one);
    let behind = behind.filter_map(|table| table.checked_sub(start)).min();
    let count = if let Some(table) = one(elf::DT_HASH) {
        at(table)?.read_at::<object::U32<_>>(4).ok()?.get(endian) as usize
    } else if let Some(count) = one(elf::DT_GNU_HASH).and_then(|table| {
        let table = at(table)?;
        budget.spend(table.len())?;
        GnuHashTable::<Elf>::parse(endian, table)
            .ok()?
            .symbol_table_length(endian)
    }) {
        count as usize
    } else {
        usize::try_from(behind?).ok()? / size
    };
    budget.spend(count.checked_mul(size)?)?;
    let (symbols, _) = pod::slice_from_bytes::<Elf::Sym>(symbols, count).ok()?;
    let versions = one(elf::DT_VERSYM);
    let versioned =
        versions.is_some() || one(elf::DT_VERNEED).is_some() || one(elf::DT_VERNEEDNUM).is_some();
    let versions = versions.and_then(at);
    for (index, symbol) in symbols.iter().enumerate().skip(1) {
        let name = text(symbol.st_name(endian).into(), &mut room)?;
        if name.is_empty() {
            continue;
        }
        match symbol.is_undefined(endian) {
            true => {
                // Section headers may be missing even though the loader has
                // version requirements. Only a global index is unversioned.
                let key = super::plain(&name, false);
                if versioned && super::signature_import(key).is_some() {
                    budget.spend(2)?;
                    let slot = versions
                        .and_then(|table| table.read_at::<elf::Versym<_>>((index * 2) as u64).ok());
                    if !slot.is_some_and(|v| v.0.get(endian).is_global()) {
                        super::insert(&mut found.versioned_signatures, &mut room, key).ok()?;
                    }
                }
                found.calls.push(name);
            }
            false => found.offers.push(name),
        }
    }
    Some(())
}
