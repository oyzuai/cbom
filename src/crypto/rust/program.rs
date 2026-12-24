//! What a compiled Rust program says about itself: the names of its functions,
//! where it wasn't stripped, and which code refers to what.

use crate::Budget;
use object::{
    read::macho::{FatArch, MachOFatFile32},
    Object, ObjectSection, ObjectSegment, ObjectSymbol, SectionKind, SymbolKind,
};
use std::{
    collections::{BTreeMap, HashMap},
    fmt::Write,
    ops::Range,
};

/// The largest programs have a few million.
const MAX_SYMBOLS: usize = 8_000_000;
/// Types can be in a name over and over. Its start says what is needed.
const MAX_NAME: usize = 16 << 10;
/// The same for one as the compiler wrote it. No real one is near this.
const MAX_RAW: usize = 4 * MAX_NAME;
/// How many parts of a file are read, each for another processor.
const MAX_SLICES: usize = 16;
const MAX_PARTS: usize = 256;
/// More uses than anyone reads. The first ones are kept.
const MAX_USES: usize = 200_000;

#[derive(Clone, Copy, PartialEq)]
enum Machine {
    Amd64,
    Arm64,
    Other,
}

/// A piece of the file and where it is once the program runs.
struct Part<'a> {
    address: u64,
    offset: usize,
    bytes: &'a [u8],
}

struct Symbol<'a> {
    address: u64,
    name: &'a str,
}

pub(super) struct Program<'a> {
    machine: Machine,
    /// Everything that is loaded, and of that the code.
    loaded: Vec<Part<'a>>,
    code: Vec<Part<'a>>,
    /// By address. Several can have the same one.
    symbols: Vec<Symbol<'a>>,
    /// Whether some names were broken or too long to be read.
    pub(super) lost_names: bool,
    /// Addresses that the code reads from a table before it goes there: where
    /// in the table, and which.
    table: Vec<(u64, u64)>,
}

/// One place in the code that leads to something that was asked for.
pub(super) struct Use {
    pub address: u64,
    /// The function it is in, as an index for [`Program::name`].
    pub function: usize,
    /// The numbers that code sets up shortly before.
    pub numbers: Vec<u32>,
}

/// The programs in one file, since a Mach-O file can have one for each
/// processor, and whether there are more.
pub(super) fn slices(bytes: &[u8]) -> (Vec<Range<usize>>, bool) {
    let fat = MachOFatFile32::parse(bytes).ok();
    let mut parts: Vec<_> = fat
        .iter()
        .flat_map(|fat| fat.arches().iter().take(MAX_SLICES))
        .filter_map(|arch| {
            let (start, size) = arch.file_range();
            let start = usize::try_from(start).ok()?;
            let end = start.checked_add(usize::try_from(size).ok()?)?;
            (end <= bytes.len()).then_some(start..end)
        })
        .collect();
    let all = fat.map_or(0, |fat| fat.arches().len());
    let is_more = parts.len() < all;
    // Those of a real one are apart, so nothing is read twice.
    parts.sort_unstable_by_key(|part| part.start);
    if parts.is_empty() || parts.windows(2).any(|pair| pair[0].end > pair[1].start) {
        parts = std::iter::once(0..bytes.len()).collect();
    }
    (parts, is_more)
}

impl<'a> Program<'a> {
    pub(super) fn read(bytes: &'a [u8], budget: &Budget) -> Option<Self> {
        let object = object::File::parse(bytes).ok()?;
        let machine = match object.architecture() {
            object::Architecture::X86_64 => Machine::Amd64,
            object::Architecture::Aarch64 => Machine::Arm64,
            _ => Machine::Other,
        };
        let part = |address: u64, range: Option<(u64, u64)>| {
            let (start, size) = range?;
            let start = usize::try_from(start).ok()?;
            let end = start.checked_add(usize::try_from(size).ok()?)?;
            address.checked_add(size)?;
            let bytes = bytes.get(start..end).filter(|bytes| !bytes.is_empty())?;
            Some(Part {
                address,
                offset: start,
                bytes,
            })
        };
        let loaded = object
            .segments()
            .take(MAX_PARTS)
            .filter_map(|segment| part(segment.address(), Some(segment.file_range())));
        let code = object
            .sections()
            .take(1 << 16)
            .filter(|section| section.kind() == SectionKind::Text)
            .take(MAX_PARTS)
            .filter_map(|section| part(section.address(), section.file_range()));
        let mut program = Self {
            machine,
            loaded: apart(loaded.collect()),
            code: apart(code.collect()),
            symbols: Vec::new(),
            lost_names: false,
            table: Vec::new(),
        };
        program.table = table(&object, bytes, budget)?;
        let mut symbols = Vec::new();
        for symbol in object.symbols().take(MAX_SYMBOLS) {
            budget.spend(32)?;
            let kept = symbol.is_definition()
                && !matches!(
                    symbol.kind(),
                    SymbolKind::File | SymbolKind::Section | SymbolKind::Tls
                );
            if !kept {
                continue;
            }
            let name = paid(symbol.name_bytes(), bytes, budget)?;
            let name = name.filter(|name| name.len() <= MAX_RAW);
            let name = name.and_then(|name| std::str::from_utf8(name).ok());
            if let Some(name) = name {
                let address = symbol.address();
                symbols.push(Symbol { address, name });
            } else {
                program.lost_names = true;
            }
        }
        // By where the name is, since comparing what they say can take long.
        symbols.sort_unstable_by_key(|symbol| (symbol.address, symbol.name.as_ptr()));
        program.symbols = symbols;
        Some(program)
    }

    pub(super) fn symbols(&self) -> impl Iterator<Item = (u64, &'a str)> + '_ {
        self.symbols
            .iter()
            .map(|symbol| (symbol.address, symbol.name))
    }

    /// The name of a function, as it is in the source.
    pub(super) fn name(&self, function: usize) -> String {
        let mut name = String::new();
        plain(self.symbols[function].name, &mut name);
        name
    }

    /// Where the file has code for 64-bit ARM.
    pub(super) fn arm64(&self) -> Vec<Range<usize>> {
        let parts = self.code.iter().filter(|_| self.machine == Machine::Arm64);
        parts
            .map(|part| part.offset..part.offset + part.bytes.len())
            .collect()
    }

    /// The address that a place in the file is loaded at.
    pub(super) fn address(&self, offset: usize) -> Option<u64> {
        let mut parts = self.loaded.iter();
        let part =
            parts.find(|part| (part.offset..part.offset + part.bytes.len()).contains(&offset))?;
        Some(part.address + (offset - part.offset) as u64)
    }

    fn is_code(&self, address: u64) -> bool {
        self.code
            .iter()
            .any(|part| address.wrapping_sub(part.address) < part.bytes.len() as u64)
    }

    /// The last function that starts at or before this address.
    fn function(&self, address: u64) -> Option<usize> {
        if !self.is_code(address) {
            return None;
        }
        let after = self.symbols.partition_point(|s| s.address <= address);
        let start = self.symbols[..after].last()?.address;
        self.is_code(start)
            .then(|| self.symbols.partition_point(|s| s.address < start))
    }

    /// Everywhere the code calls one of these addresses or refers to it. One in
    /// the code itself is also used by the function around it.
    pub(super) fn uses<T>(&self, of: &BTreeMap<u64, T>, budget: &Budget) -> Option<Vec<Use>> {
        let mut out = Vec::new();
        if of.is_empty() || self.symbols.is_empty() {
            return Some(out);
        }
        // Most code refers to nothing that is wanted, and this tells so fast.
        let mut near = vec![false; 1 << 16];
        let mut through: HashMap<u64, u64> = HashMap::new();
        for (place, address) in &self.table {
            if of.contains_key(address) {
                near[(place & 0xffff) as usize] = true;
                through.insert(*place, *address);
            }
        }
        for address in of.keys() {
            near[(address & 0xffff) as usize] = true;
            if let Some(function) = self.function(*address) {
                if self.symbols[function].address != *address {
                    out.push(Use {
                        address: *address,
                        function,
                        numbers: Vec::new(),
                    });
                }
            }
        }
        for part in &self.code {
            budget.spend(part.bytes.len() * 2)?;
            let mut add = |at: usize, address: u64| {
                if !near[(address & 0xffff) as usize] || out.len() >= MAX_USES {
                    return;
                }
                let address = through.get(&address).copied().unwrap_or(address);
                if !of.contains_key(&address) {
                    return;
                }
                if let Some(function) = self.function(part.address + at as u64) {
                    // A function that calls itself is no use of it.
                    if self.symbols[function].address != address {
                        let start = self.symbols[function].address.max(part.address);
                        let start = (start - part.address) as usize;
                        let numbers =
                            self.numbers(&part.bytes[start.max(at.saturating_sub(128))..at]);
                        out.push(Use {
                            address,
                            function,
                            numbers,
                        });
                    }
                }
            };
            match self.machine {
                // Four bytes that lead from right behind them to exactly one of
                // a few addresses are no accident, whatever instruction they
                // belong to.
                Machine::Amd64 => {
                    for (at, bytes) in part.bytes.windows(4).enumerate() {
                        let distance = i32::from_le_bytes(bytes.try_into().expect("they are four"));
                        let next = part.address.wrapping_add(at as u64 + 4);
                        add(at, next.wrapping_add_signed(distance.into()));
                    }
                }
                Machine::Arm64 => arm64(part, &mut add),
                Machine::Other => {}
            }
        }
        Some(out)
    }

    /// The numbers that are put into registers in this code.
    fn numbers(&self, code: &[u8]) -> Vec<u32> {
        match self.machine {
            Machine::Amd64 => code
                .windows(5)
                .filter(|bytes| matches!(bytes[0], 0xb8..=0xbf))
                .map(|bytes| u32::from_le_bytes(bytes[1..].try_into().expect("they are four")))
                .collect(),
            Machine::Arm64 => code
                .rchunks_exact(4)
                .map(|bytes| u32::from_le_bytes(bytes.try_into().expect("they are four")))
                .filter(|word| word & 0x7fe0_0000 == 0x5280_0000)
                .map(|word| word >> 5 & 0xffff)
                .collect(),
            Machine::Other => Vec::new(),
        }
    }
}

/// A name that was read, which many symbols or sections can share. One that has
/// no end was looked for in all of the file, or in most of it. `None` once there
/// is nothing left to pay with.
fn paid<'a>(
    name: object::Result<&'a [u8]>,
    bytes: &[u8],
    budget: &Budget,
) -> Option<Option<&'a [u8]>> {
    let name = name.ok();
    budget.spend(name.map_or(bytes.len(), <[u8]>::len))?;
    Some(name)
}

/// The first section with one of these names.
pub(super) fn section<'a, 'file>(
    object: &'file object::File<'a>,
    names: &[&[u8]],
    bytes: &[u8],
    budget: &Budget,
) -> Option<object::Section<'a, 'file>> {
    for section in object.sections().take(1 << 16) {
        let name = paid(section.name_bytes(), bytes, budget)?;
        if name.is_some_and(|name| names.contains(&name)) {
            return Some(section);
        }
    }
    None
}

/// The global offset table: what is in it, or what the loader writes there.
fn table(object: &object::File, bytes: &[u8], budget: &Budget) -> Option<Vec<(u64, u64)>> {
    let mut out = Vec::new();
    let Some(section) = section(object, &[b".got", b"__got"], bytes, budget) else {
        return Some(out);
    };
    let start = section.address();
    for (index, word) in section.data().ok()?.as_chunks::<8>().0.iter().enumerate() {
        let word = u64::from_le_bytes(*word);
        out.push((start.wrapping_add(index as u64 * 8), word));
    }
    budget.spend(out.len())?;
    for (at, change) in object.dynamic_relocations().into_iter().flatten() {
        budget.spend(8)?;
        let place = at.wrapping_sub(start) / 8;
        if let Some(entry) = usize::try_from(place).ok().and_then(|i| out.get_mut(i)) {
            if change.target() == object::RelocationTarget::Absolute {
                entry.1 = change.addend() as u64;
            }
        }
    }
    Some(out)
}

/// Without those that overlap another. A real program has none.
fn apart(mut parts: Vec<Part>) -> Vec<Part> {
    parts.sort_unstable_by_key(|part| (part.address, part.offset));
    let mut end = 0;
    parts.retain(|part| {
        let keep = part.address >= end;
        if keep {
            end = part.address + part.bytes.len() as u64;
        }
        keep
    });
    parts
}

fn arm64(part: &Part, add: &mut impl FnMut(usize, u64)) {
    // The page that each register was last given, and how long ago.
    let mut pages = [(0_u64, usize::MAX); 32];
    for (index, bytes) in part.bytes.as_chunks::<4>().0.iter().enumerate() {
        let word = u32::from_le_bytes(*bytes);
        let here = part.address.wrapping_add(index as u64 * 4);
        let from = (word >> 5 & 31) as usize;
        if word & 0x7c00_0000 == 0x1400_0000 {
            // b, bl
            let distance = i64::from((word << 6) as i32 >> 4);
            add(index * 4, here.wrapping_add_signed(distance));
        } else if word & 0x9f00_0000 == 0x9000_0000 {
            // adrp
            let distance = (word >> 5 & 0x7_ffff) << 2 | word >> 29 & 3;
            let distance = i64::from((distance << 11) as i32 >> 11) << 12;
            let page = (here & !0xfff).wrapping_add_signed(distance);
            pages[(word & 31) as usize] = (page, index);
        } else if pages[from].1 <= index && index - pages[from].1 < 32 {
            let rest = u64::from(word >> 10 & 0xfff);
            let rest = match word {
                // add
                _ if word & 0xffc0_0000 == 0x9100_0000 => rest,
                // ldr of a whole register, and of one for vectors
                _ if word & 0xffc0_0000 == 0xf940_0000 => rest * 8,
                _ if word & 0xffc0_0000 == 0x3dc0_0000 => rest * 16,
                _ => continue,
            };
            add(index * 4, pages[from].0.wrapping_add(rest));
        }
    }
}

/// Writes a name as it is in the source, in place of what was there. `false` if
/// it isn't one that Rust made.
pub(super) fn plain(name: &str, into: &mut String) -> bool {
    struct Limited<'a>(&'a mut String);
    impl Write for Limited<'_> {
        fn write_str(&mut self, text: &str) -> std::fmt::Result {
            if self.0.len() + text.len() > MAX_NAME {
                return Err(std::fmt::Error);
            }
            self.0.push_str(text);
            Ok(())
        }
    }
    into.clear();
    match rustc_demangle::try_demangle(name) {
        Ok(name) => {
            // Without the digests that only tell versions apart. What didn't
            // fit is left out.
            let _ = write!(Limited(into), "{name:#}");
            make_printable(into);
            true
        }
        Err(_) => {
            into.push_str(crate::shortened(name, MAX_NAME).as_ref());
            make_printable(into);
            false
        }
    }
}

/// A name can hold any character, also those that change how a text is shown.
fn make_printable(name: &mut String) {
    if !name.bytes().all(|byte| matches!(byte, b' '..=b'~')) {
        *name = crate::printable(name);
    }
}
