//! Who calls a function of a library, and with what. Compilers put the
//! arguments of a call into registers shortly before it, so the last thing that
//! was put there is what the function gets.
//!
//! This doesn't follow the program. An argument that comes from further away,
//! or that isn't clear, is one that can't be told.

use crate::Budget;
use object::{
    read::{
        macho::{MachOFile64, Section},
        pe::{ImageNtHeaders, ImageThunkData, ImportThunkList, PeFile},
    },
    Object, ObjectSection, ObjectSegment, ObjectSymbol, ObjectSymbolTable, RelocationTarget,
    SectionKind, SymbolKind,
};
use std::collections::{HashMap, HashSet};

/// How far before a call its arguments are looked for.
const REACH: usize = 160;
const MAX_SEGMENTS: usize = 256;
const MAX_TEXT: usize = 256;

#[derive(Clone, Copy, PartialEq, Debug)]
pub(super) enum Argument {
    /// A number, or an address in a program that is always at the same place.
    Number(i64),
    Address(u64),
}

/// The registers with the first six arguments. `None` is not known.
pub(super) type Arguments = [Option<Argument>; 6];

#[derive(Debug)]
pub(super) struct Call {
    /// Its place in the question.
    pub wanted: usize,
    pub at: u64,
    pub arguments: Arguments,
}

#[derive(Clone, Copy, PartialEq)]
enum Machine {
    Amd64,
    Arm64,
}

struct Segment<'a> {
    address: u64,
    bytes: &'a [u8],
    /// Only the linker's own jumps to other libraries, which macOS has apart.
    is_stubs: bool,
}

pub(super) struct Code<'a> {
    machine: Machine,
    is_windows: bool,
    segments: Vec<Segment<'a>>,
    code: Vec<Segment<'a>>,
    /// The functions that the program names, by where each starts.
    functions: Vec<(u64, u64, &'a str)>,
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(*bytes.get(at..)?.first_chunk()?))
}

fn distance(bytes: &[u8], at: usize) -> Option<i64> {
    Some(i64::from(u32_at(bytes, at)? as i32))
}

impl<'a> Code<'a> {
    /// `None` for a processor whose instructions aren't known here.
    pub(super) fn read(object: &object::File<'a>, size: usize, budget: &Budget) -> Option<Self> {
        let machine = match object.architecture() {
            object::Architecture::X86_64 => Machine::Amd64,
            object::Architecture::Aarch64 => Machine::Arm64,
            _ => return None,
        };
        let segments: Vec<_> = object
            .segments()
            .take(MAX_SEGMENTS)
            .filter_map(|segment| {
                let bytes = segment.data().ok()?;
                let address = segment.address();
                address.checked_add(bytes.len() as u64)?;
                Some(Segment {
                    address,
                    bytes,
                    is_stubs: false,
                })
            })
            .collect();
        let code: Vec<_> = object
            .sections()
            .filter(|section| section.kind() == SectionKind::Text)
            .take(MAX_SEGMENTS)
            .filter_map(|section| {
                let bytes = section.data().ok()?;
                section.address().checked_add(bytes.len() as u64)?;
                Some(Segment {
                    address: section.address(),
                    bytes,
                    is_stubs: section.name() == Ok("__stubs"),
                })
            })
            .collect();
        let mut functions = Vec::new();
        for symbol in object.symbols().chain(object.dynamic_symbols()) {
            budget.spend(32)?;
            if symbol.kind() == SymbolKind::Text && symbol.is_definition() {
                let name = name(&symbol, size, budget)?;
                functions.push((symbol.address(), symbol.size(), name));
            }
        }
        functions.sort_unstable();
        if object.format() == object::BinaryFormat::MachO {
            budget.spend(functions.len() * (code.len() + 1))?;
            measure(&mut functions, &code);
        }
        Some(Self {
            machine,
            is_windows: object.format() == object::BinaryFormat::Pe,
            segments,
            code,
            functions,
        })
    }

    /// The function that this place is in.
    pub(super) fn function(&self, at: u64) -> Option<&'a str> {
        let after = self.functions.partition_point(|(start, ..)| *start <= at);
        let (start, size, name) = *self.functions[..after].last()?;
        (at - start < size && !name.is_empty()).then_some(name)
    }

    /// Text at this address, up to the zero that ends it.
    pub(super) fn text(&self, address: u64) -> Option<String> {
        let rest = self.data(address)?;
        let rest = &rest[..rest.len().min(MAX_TEXT)];
        let end = rest.iter().position(|byte| *byte == 0)?;
        let text = std::str::from_utf8(&rest[..end]).ok()?;
        text.bytes()
            .all(|b| b.is_ascii_graphic() || b == b' ')
            .then(|| text.to_owned())
    }

    /// The same in letters of two bytes.
    pub(super) fn wide_text(&self, address: u64) -> Option<String> {
        let rest = self.data(address)?;
        let mut out = String::new();
        for letter in rest.as_chunks::<2>().0.iter().take(MAX_TEXT) {
            match letter {
                [0, 0] => return Some(out),
                [letter @ 0x20..=0x7e, 0] => out.push(char::from(*letter)),
                _ => return None,
            }
        }
        None
    }

    fn data(&self, address: u64) -> Option<&'a [u8]> {
        self.segments.iter().find_map(|segment| {
            let at = usize::try_from(address.checked_sub(segment.address)?).ok()?;
            segment.bytes.get(at..).filter(|rest| !rest.is_empty())
        })
    }

    /// Every call of the functions behind these: `slots` are places that hold
    /// the address of one once the program is loaded, and `starts` are where one
    /// begins in the program itself. `None` if it takes too much work.
    pub(super) fn calls(
        &self,
        slots: &HashMap<u64, usize>,
        starts: HashMap<u64, usize>,
        budget: &Budget,
    ) -> Option<Vec<Call>> {
        let mut starts = starts;
        // Most calls go to a few instructions that jump to where a slot says.
        for part in &self.code {
            budget.spend(part.bytes.len())?;
            self.jumps(part, |from, slot| {
                if let Some(wanted) = slots.get(&slot) {
                    starts.insert(from, *wanted);
                }
            });
        }
        let mut found = Vec::new();
        for part in self.code.iter().filter(|part| !part.is_stubs) {
            budget.spend(part.bytes.len())?;
            self.each_call(part, |at, target, slot| {
                let wanted = match slot {
                    true => slots.get(&target),
                    false => starts.get(&target),
                };
                if let Some(wanted) = wanted {
                    found.push((at, *wanted));
                }
            });
            budget.spend(found.len() * REACH)?;
        }
        let mut calls = Vec::new();
        for (at, wanted) in found {
            let part = self.code.iter().find(|part| {
                at.checked_sub(part.address)
                    .is_some_and(|inside| inside < part.bytes.len() as u64)
            })?;
            budget.spend(REACH * 4)?;
            calls.push(Call {
                wanted,
                at,
                arguments: self.arguments(part, (at - part.address) as usize),
            });
        }
        Some(calls)
    }

    /// Whether the code takes the address of one of these functions, to call it later
    /// from a register or from elsewhere. Such calls aren't among [`Self::calls`].
    /// `None` if it takes too much work.
    pub(super) fn keeps(&self, slots: &HashSet<u64>, budget: &Budget) -> Option<bool> {
        let mut starts = HashSet::new();
        for part in &self.code {
            budget.spend(part.bytes.len())?;
            self.jumps(part, |from, slot| {
                if slots.contains(&slot) {
                    starts.insert(from);
                }
            });
        }
        // A table of functions, as SQLite has one, holds where the jump is.
        for part in &self.segments {
            budget.spend(part.bytes.len())?;
            let mut all = part.bytes.as_chunks::<8>().0.iter();
            if all.any(|bytes| starts.contains(&u64::from_le_bytes(*bytes))) {
                return Some(true);
            }
        }
        for part in &self.code {
            budget.spend(part.bytes.len())?;
            let is_kept = match self.machine {
                Machine::Amd64 => part.bytes.windows(6).enumerate().any(|(at, code)| {
                    let to = |far| (part.address + at as u64 + 6).wrapping_add_signed(far);
                    let far = distance(code, 2).filter(|_| code[1] & 0xc7 == 0x05);
                    far.is_some_and(|far| match code[0] {
                        // mov register, [rip + distance], and push
                        0x8b => slots.contains(&to(far)),
                        0xff => code[1] == 0x35 && slots.contains(&to(far)),
                        // lea register, [rip + distance]
                        0x8d => slots.contains(&to(far)) || starts.contains(&to(far)),
                        _ => false,
                    })
                }),
                Machine::Arm64 => self.arm64_keeps(part, slots, &starts),
            };
            if is_kept {
                return Some(true);
            }
        }
        Some(false)
    }

    /// A page can be set long before it is used, such as ahead of a loop. One that
    /// was changed since then only leads to names being read from the texts.
    fn arm64_keeps(&self, part: &Segment, slots: &HashSet<u64>, starts: &HashSet<u64>) -> bool {
        let mut pages = [None; 32];
        for at in (0..part.bytes.len().saturating_sub(3)).step_by(4) {
            let word = u32_at(part.bytes, at).unwrap_or(0);
            let (into, from) = ((word & 31) as usize, (word >> 5 & 31) as usize);
            let rest = u64::from(word >> 10 & 0xfff);
            if word & 0x9f00_0000 == 0x9000_0000 {
                pages[into] = Some(arm_page(word, part.address + at as u64));
            } else if word & 0xffc0_0000 == 0xf940_0000 {
                // ldr register, [page, rest]. The linker's own jumps use x16.
                let slot = pages[from].map(|page: u64| page.wrapping_add(rest * 8));
                if from != 16 && slot.is_some_and(|slot| slots.contains(&slot)) {
                    return true;
                }
            } else if word & 0xffc0_0000 == 0x9100_0000 {
                // add register, page, rest
                let to = pages[from].map(|page| page.wrapping_add(rest));
                if to.is_some_and(|to| slots.contains(&to) || starts.contains(&to)) {
                    return true;
                }
            }
        }
        false
    }

    /// Jumps through a slot, with where the code that does so begins.
    fn jumps(&self, part: &Segment, mut each: impl FnMut(u64, u64)) {
        let bytes = part.bytes;
        match self.machine {
            Machine::Amd64 => {
                for at in 0..bytes.len().saturating_sub(5) {
                    // jmp [rip + distance]
                    if bytes[at] != 0xff || bytes[at + 1] != 0x25 {
                        continue;
                    }
                    let here = part.address + at as u64;
                    let slot = (here + 6).wrapping_add_signed(distance(bytes, at + 2).unwrap_or(0));
                    each(here, slot);
                    // With `bnd` before it, and with `endbr64` before that.
                    let begins = at - usize::from(at > 0 && bytes[at - 1] == 0xf2);
                    each(part.address + begins as u64, slot);
                    if bytes[..begins].ends_with(&[0xf3, 0x0f, 0x1e, 0xfa]) {
                        each(part.address + begins as u64 - 4, slot);
                    }
                }
            }
            Machine::Arm64 => {
                let word = |at: usize| u32_at(bytes, at).unwrap_or(0);
                for at in (0..bytes.len().saturating_sub(7)).step_by(4) {
                    // adrp x16, page; ldr x17, [x16, rest]. On macOS both x16.
                    let (page, load) = (word(at), word(at + 4));
                    if page & 0x9f00_001f != 0x9000_0010 || load & 0xffc0_03fe != 0xf940_0210 {
                        continue;
                    }
                    let here = part.address + at as u64;
                    let rest = u64::from(load >> 10 & 0xfff) * 8;
                    let slot = arm_page(page, here).wrapping_add(rest);
                    each(here, slot);
                    // bti c
                    if at >= 4 && word(at - 4) == 0xd503_245f {
                        each(here - 4, slot);
                    }
                }
            }
        }
    }

    /// Where each call is, where it leads, and whether that is a slot.
    fn each_call(&self, part: &Segment, mut each: impl FnMut(u64, u64, bool)) {
        let bytes = part.bytes;
        match self.machine {
            Machine::Amd64 => {
                for at in 0..bytes.len().saturating_sub(4) {
                    let here = part.address + at as u64;
                    match bytes[at] {
                        // A jump at the end of a function is a call too.
                        0xe8 | 0xe9 => {
                            let far = distance(bytes, at + 1).unwrap_or(0);
                            each(here, (here + 5).wrapping_add_signed(far), false);
                        }
                        0xff if matches!(bytes[at + 1], 0x15 | 0x25) => {
                            let Some(far) = distance(bytes, at + 2) else {
                                continue;
                            };
                            // The jumps of the linker have no arguments before.
                            let is_stub = at >= 4 && bytes[at + 1] == 0x25 && {
                                let before = &bytes[..at - usize::from(bytes[at - 1] == 0xf2)];
                                before.ends_with(&[0xf3, 0x0f, 0x1e, 0xfa])
                                    || here.is_multiple_of(16)
                            };
                            if !is_stub {
                                each(here, (here + 6).wrapping_add_signed(far), true);
                            }
                        }
                        _ => {}
                    }
                }
            }
            Machine::Arm64 => {
                for at in (0..bytes.len().saturating_sub(3)).step_by(4) {
                    let word = u32_at(bytes, at).unwrap_or(0);
                    if word & 0x7c00_0000 == 0x1400_0000 {
                        let far = i64::from((word << 6) as i32 >> 4);
                        let here = part.address + at as u64;
                        each(here, here.wrapping_add_signed(far), false);
                    }
                }
            }
        }
    }

    fn arguments(&self, part: &Segment, call: usize) -> Arguments {
        let from = call.saturating_sub(REACH);
        let code = &part.bytes[..call];
        // By the number that each register has for the processor.
        let registers = match self.machine {
            Machine::Amd64 => self.amd64(code, from, part.address),
            Machine::Arm64 => arm64(code, from, part.address),
        };
        let order: [usize; 6] = match (self.machine, self.is_windows) {
            (Machine::Arm64, _) => [0, 1, 2, 3, 4, 5],
            (_, false) => [7, 6, 2, 1, 8, 9],
            // Only four of them; the others are in no register of this list.
            (_, true) => [1, 2, 8, 9, 4, 4],
        };
        order.map(|register| registers[register])
    }

    /// Instructions of this processor have no fixed length, and where one starts
    /// isn't known here. So only a few are told, by all of their bytes, and what
    /// one of them could have changed is forgotten.
    fn amd64(&self, code: &[u8], from: usize, base: u64) -> [Option<Argument>; 16] {
        let mut registers = [None; 16];
        let mut at = from;
        while at < code.len() {
            let (rex, first) = match code[at] {
                rex @ 0x40..=0x4f if at + 1 < code.len() => (rex, at + 1),
                _ => (0, at),
            };
            let high = |bit: u8, low: u8| usize::from(low & 7) + if rex & bit != 0 { 8 } else { 0 };
            let form = code.get(first + 1).copied().unwrap_or(0);
            let (into, other) = (high(4, form >> 3), high(1, form));
            let direct = form >= 0xc0;
            let next = match code[first] {
                // lea register, [rip + distance]
                0x8d if form & 0xc7 == 0x05 => {
                    let Some(far) = distance(code, first + 2) else {
                        break;
                    };
                    let next = base + first as u64 + 6;
                    registers[into] = Some(Argument::Address(next.wrapping_add_signed(far)));
                    first + 6
                }
                // mov register, number
                low @ 0xb8..=0xbf if rex & 8 == 0 => {
                    let Some(number) = distance(code, first + 1) else {
                        break;
                    };
                    registers[high(1, low)] = Some(Argument::Number(number));
                    first + 5
                }
                0xc7 if direct && form & 0x38 == 0 => {
                    let Some(number) = distance(code, first + 2) else {
                        break;
                    };
                    registers[other] = Some(Argument::Number(number));
                    first + 6
                }
                // xor register, register
                0x31 | 0x33 if direct && into == other => {
                    registers[into] = Some(Argument::Number(0));
                    first + 2
                }
                // mov register, register: without optimization, all arguments
                // come from another one.
                0x89 if direct && rex & 8 != 0 => {
                    registers[other] = registers[into];
                    first + 2
                }
                0x8b if direct && rex & 8 != 0 => {
                    registers[into] = registers[other];
                    first + 2
                }
                // mov register, [rip + distance]. The value loaded is unknown,
                // but all four bytes of the distance belong to this instruction.
                0x8b if form & 0xc7 == 0x05 => {
                    registers[into] = None;
                    if distance(code, first + 2).is_none() {
                        break;
                    }
                    first + 6
                }
                // mov, lea, and arithmetic, which change the register.
                0x89 | 0x01 | 0x29 | 0x31 | 0x09 | 0x21 if direct => {
                    registers[other] = None;
                    first + 2
                }
                0x8b | 0x8d | 0x03 | 0x2b | 0x33 | 0x0b | 0x23 | 0x63 => {
                    registers[into] = None;
                    first + 2
                }
                // cmov, and mov from a smaller size.
                0x0f if matches!(form, 0x40..=0x4f | 0xb6 | 0xb7 | 0xbe | 0xbf) => {
                    let form = code.get(first + 2).copied().unwrap_or(0);
                    registers[high(4, form >> 3)] = None;
                    first + 3
                }
                low @ 0x58..=0x5f => {
                    registers[high(1, low)] = None;
                    first + 1
                }
                // A call may change all that arguments are passed in.
                0xe8 if self.leads_to_code(code, first, base) => {
                    registers = [None; 16];
                    first + 5
                }
                0xff if form == 0x15 || matches!(form, 0xd0..=0xd7) => {
                    registers = [None; 16];
                    first + 2
                }
                _ => at + 1,
            };
            at = next;
        }
        registers
    }

    fn leads_to_code(&self, code: &[u8], at: usize, base: u64) -> bool {
        let Some(far) = distance(code, at + 1) else {
            return false;
        };
        let target = (base + at as u64 + 5).wrapping_add_signed(far);
        self.code.iter().any(|part| {
            target
                .checked_sub(part.address)
                .is_some_and(|inside| inside < part.bytes.len() as u64)
        })
    }
}

/// These files don't say how long a function is, so each goes on to the next,
/// and the last to the end of its part of the code.
fn measure(functions: &mut [(u64, u64, &str)], code: &[Segment]) {
    let mut next = u64::MAX;
    for index in (0..functions.len()).rev() {
        let start = functions[index].0;
        if let Some((after, ..)) = functions.get(index + 1).filter(|(at, ..)| *at > start) {
            next = *after;
        }
        let end = code
            .iter()
            .map(|part| (part.address, part.address + part.bytes.len() as u64))
            .find(|(from, to)| (*from..*to).contains(&start))
            .map_or(start, |(_, to)| to);
        functions[index].1 = end.min(next) - start;
    }
}

fn arm_page(word: u32, here: u64) -> u64 {
    let pages = (word >> 5 & 0x7_ffff) << 2 | word >> 29 & 3;
    let pages = i64::from((pages << 11) as i32 >> 11) << 12;
    (here & !0xfff).wrapping_add_signed(pages)
}

fn arm64(code: &[u8], from: usize, base: u64) -> [Option<Argument>; 16] {
    let mut registers: [Option<Argument>; 32] = [None; 32];
    for at in (from.next_multiple_of(4)..code.len().saturating_sub(3)).step_by(4) {
        let word = u32_at(code, at).unwrap_or(0);
        let (into, other) = ((word & 31) as usize, (word >> 5 & 31) as usize);
        let here = base + at as u64;
        if word & 0x9f00_0000 == 0x9000_0000 {
            registers[into] = Some(Argument::Address(arm_page(word, here)));
        } else if word & 0x9f00_0000 == 0x1000_0000 {
            // adr register, distance
            let far = (word >> 5 & 0x7_ffff) << 2 | word >> 29 & 3;
            let far = i64::from((far << 11) as i32 >> 11);
            registers[into] = Some(Argument::Address(here.wrapping_add_signed(far)));
        } else if word & 0xffc0_0000 == 0x9100_0000 {
            // add register, register, number
            let more = u64::from(word >> 10 & 0xfff);
            registers[into] = match registers[other] {
                Some(Argument::Address(page)) => Some(Argument::Address(page.wrapping_add(more))),
                _ => None,
            };
        } else if word & 0x7fe0_0000 == 0x5280_0000 {
            // movz register, number
            registers[into] = Some(Argument::Number(i64::from(word >> 5 & 0xffff)));
        } else if word & 0x7f80_0000 == 0x3200_0000 && other == 31 {
            // orr register, zero, bits in a row
            let ones = (word >> 10 & 63) + 1;
            let turned = word >> 16 & 63;
            let size = if word >> 22 & 1 == 1 { 64 } else { 32 };
            let one_bit = ones == 1 && turned > 0 && turned < size;
            registers[into] = one_bit.then(|| Argument::Number(1 << ((size - turned) % 63)));
        } else if word & 0x7fff_ffe0 == 0x2a1f_03e0 {
            // mov register, zero
            registers[into] = Some(Argument::Number(0));
        } else if word & 0xffe0_ffe0 == 0xaa00_03e0 {
            // mov register, register
            registers[into] = registers[(word >> 16 & 31) as usize];
        } else if word & 0xfc00_0000 == 0x9400_0000 || word & 0xffff_fc1f == 0xd63f_0000 {
            registers = [None; 32];
        } else if changes_first(word) {
            registers[into] = None;
        }
    }
    std::array::from_fn(|register| registers[register])
}

/// Whether the register in the lowest bits is one that this instruction writes.
/// Stores, compares and jumps have something else there.
fn changes_first(word: u32) -> bool {
    match word >> 25 & 15 {
        // Arithmetic on numbers and on registers.
        0b1000 | 0b1001 | 0b0101 | 0b1101 => true,
        // Loads, and not stores.
        0b0100 | 0b0110 | 0b1100 | 0b1110 => word >> 22 & 3 != 0,
        _ => false,
    }
}

/// What the AES instructions of the processor are used for.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub(super) enum Aes {
    None,
    /// Some are there. They also make a fast hash that keeps no secret.
    Unclear,
    /// Those that make the keys of the rounds, too, which nothing else needs.
    Encrypts,
}

/// `code` is where the file has its code.
pub(super) fn aes(object: &object::File, bytes: &[u8], code: &[std::ops::Range<usize>]) -> Aes {
    let parts = code.iter().filter_map(|range| bytes.get(range.clone()));
    let of = |part: &[u8]| match object.architecture() {
        object::Architecture::X86_64 | object::Architecture::I386 => aes_of_intel(part),
        object::Architecture::Aarch64 => {
            // aese register, register
            let words = part.as_chunks::<4>().0.iter();
            let mut words = words.map(|word| u32::from_le_bytes(*word));
            match words.any(|word| word & 0xffff_fc00 == 0x4e28_4800) {
                true => Aes::Unclear,
                false => Aes::None,
            }
        }
        _ => Aes::None,
    };
    parts.map(of).max().unwrap_or(Aes::None)
}

fn aes_of_intel(code: &[u8]) -> Aes {
    let (mut found, mut last) = (Aes::None, None);
    for at in 1..code.len().saturating_sub(4) {
        // Before the number of the instruction are 66, perhaps with a register
        // prefix, or the three bytes of the newer form, which end in what stands
        // for 66.
        let (map, rest) = match code[at] {
            0x0f => {
                let before = match code[at - 1] {
                    0x40..=0x4f if at > 1 => code[at - 2],
                    byte => byte,
                };
                if before != 0x66 {
                    continue;
                }
                (code[at + 1], at + 2)
            }
            0xc4 if code[at + 2] & 3 == 1 => match code[at + 1] & 0x1f {
                2 => (0x38, at + 3),
                3 => (0x3a, at + 3),
                _ => continue,
            },
            _ => continue,
        };
        match (map, code[rest]) {
            // aeskeygenassist
            (0x3a, 0xdf) if code[at] == 0x0f || code[at + 2] & 0x7f == 0x79 => {
                return Aes::Encrypts;
            }
            // aesenc, aesenclast, aesdec, aesdeclast. By chance the same bytes
            // are there once in a while, but not twice within a few instructions.
            (0x38, 0xdc..=0xdf) => {
                if last.is_some_and(|last| at - last < 40) {
                    found = Aes::Unclear;
                }
                last = Some(at);
            }
            _ => {}
        }
    }
    found
}

/// The name of a symbol in a file of this size, or nothing if it has none that can
/// be read. `None` if that takes too much work: many symbols can share a long name,
/// and one that can't be read has been gone through as well, up to the end.
pub(super) fn name<'a>(
    symbol: &impl ObjectSymbol<'a>,
    size: usize,
    budget: &Budget,
) -> Option<&'a str> {
    let name = symbol.name();
    budget.spend(name.map_or(size, str::len))?;
    Some(name.unwrap_or_default())
}

/// Where the addresses of these functions are put when the program is loaded.
pub(super) fn slots(
    object: &object::File,
    bytes: &[u8],
    wanted: &HashMap<String, usize>,
    budget: &Budget,
) -> Option<HashMap<u64, usize>> {
    let mut slots = HashMap::new();
    if object.format() == object::BinaryFormat::Pe {
        if let Ok(file) = PeFile::<object::pe::ImageNtHeaders64>::parse(bytes) {
            windows_slots(&file, wanted, budget, &mut slots)?;
        }
        return Some(slots);
    }
    if let object::File::MachO64(file) = object {
        apple_slots(file, wanted, budget, &mut slots)?;
        return Some(slots);
    }
    let table = object.dynamic_symbol_table();
    for (at, change) in object.dynamic_relocations().into_iter().flatten() {
        budget.spend(32)?;
        let RelocationTarget::Symbol(index) = change.target() else {
            continue;
        };
        let symbol = table
            .as_ref()
            .and_then(|table| table.symbol_by_index(index).ok());
        let Some(symbol) = symbol else {
            continue;
        };
        let name = name(&symbol, bytes.len(), budget)?;
        if let Some(index) = wanted.get(name) {
            slots.insert(at, *index);
        }
    }
    Some(slots)
}

fn apple_slots(
    file: &MachOFile64<object::Endianness>,
    wanted: &HashMap<String, usize>,
    budget: &Budget,
    slots: &mut HashMap<u64, usize>,
) -> Option<()> {
    let endian = file.endian();
    let Ok(mut commands) = file.macho_load_commands() else {
        return Some(());
    };
    let mut table = None;
    while let Ok(Some(command)) = commands.next() {
        budget.spend(16)?;
        if let Ok(Some(known)) = command.dysymtab() {
            table = known.indirect_symbols(endian, file.data()).ok();
        }
    }
    let Some(table) = table else {
        return Some(());
    };
    for section in file.sections().take(MAX_SEGMENTS) {
        let own = section.macho_section();
        // Stubs are code, which is read like all other.
        if section.kind() == SectionKind::Text {
            continue;
        }
        let entries = own.indirect_symbols(endian, table).unwrap_or_default();
        for (index, entry) in (0_u64..).zip(entries) {
            let at = section.address().wrapping_add(index * 8);
            budget.spend(32)?;
            let index = object::SymbolIndex(entry.get(endian).0 as usize);
            let Ok(symbol) = file.symbol_by_index(index) else {
                continue;
            };
            let name = name(&symbol, file.data().len(), budget)?;
            if let Some(index) = wanted.get(name.strip_prefix('_').unwrap_or(name)) {
                slots.insert(at, *index);
            }
        }
    }
    Some(())
}

pub(super) fn windows_loader_library(library: &[u8]) -> bool {
    const API_SET: &[u8] = b"api-ms-win-core-libraryloader-";
    library.eq_ignore_ascii_case(b"kernel32.dll")
        || library.eq_ignore_ascii_case(b"kernelbase.dll")
        || library
            .get(..API_SET.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(API_SET))
}

fn windows_slots<Pe: ImageNtHeaders>(
    file: &PeFile<Pe>,
    wanted: &HashMap<String, usize>,
    budget: &Budget,
    slots: &mut HashMap<u64, usize>,
) -> Option<()> {
    let Ok(Some(table)) = file.import_table() else {
        return Some(());
    };
    let Ok(mut descriptors) = table.descriptors() else {
        return Some(());
    };
    let look = 32 + 2 * file.section_table().len();
    while let Ok(Some(descriptor)) = descriptors.next() {
        budget.spend(32)?;
        let library = text_of_windows(file, descriptor.name.get(object::LittleEndian));
        let is_loader = library.is_some_and(windows_loader_library);
        let first = descriptor.first_thunk.get(object::LittleEndian);
        let named = descriptor.original_first_thunk.get(object::LittleEndian);
        let names = if named == 0 { first } else { named };
        let Ok(mut thunks) = table.thunks(names) else {
            continue;
        };
        let mut index = 0_u64;
        while let Ok(Some(thunk)) = thunks.next::<Pe>() {
            budget.spend(look)?;
            if !thunk.is_ordinal() {
                let name = thunk.address().checked_add(2);
                if let Some(name) = name.and_then(|name| text_of_windows(file, name)) {
                    budget.spend(name.len())?;
                    let name = std::str::from_utf8(name).unwrap_or_default();
                    let is_lookup = super::WINDOWS_LOADS
                        .iter()
                        .any(|(loader, ..)| *loader == name);
                    let is_cng = super::cng_selector(name).is_none_or(|(_, libraries)| {
                        library.is_some_and(|library| {
                            libraries
                                .iter()
                                .any(|dll| library.eq_ignore_ascii_case(dll))
                        })
                    });
                    if let Some(wanted) = wanted
                        .get(name)
                        .filter(|_| is_cng && (!is_lookup || is_loader))
                    {
                        let base = file.relative_address_base();
                        let at = u64::from(first).wrapping_add(index.wrapping_mul(8));
                        slots.insert(base.wrapping_add(at), *wanted);
                    }
                }
            }
            index += 1;
        }
    }
    Some(())
}

/// What a program for Windows takes from libraries: each library with the name of
/// a function of it, or `None` for one that is called by a number.
#[derive(Default)]
pub(super) struct Imports<'a> {
    pub libraries: Vec<&'a [u8]>,
    pub functions: Vec<Import<'a>>,
    /// Whether something of this could not be read.
    pub is_unclear: bool,
}

pub(super) struct Import<'a> {
    pub library: &'a [u8],
    pub name: Option<&'a [u8]>,
    pub delayed: bool,
}

/// Compilers make no longer ones.
const MAX_NAME: usize = 4_096;

/// A name at this address. Not as the tables here have it, which look for its end
/// as far as the file goes, each time.
fn text_of_windows<'a, Pe: ImageNtHeaders>(
    file: &PeFile<'a, Pe>,
    address: u32,
) -> Option<&'a [u8]> {
    let rest = file.section_table().pe_data_at(file.data(), address)?;
    let rest = &rest[..rest.len().min(MAX_NAME)];
    let end = rest.iter().position(|byte| *byte == 0)?;
    Some(&rest[..end]).filter(|text| !text.is_empty())
}

/// `None` if that takes too much work.
pub(super) fn imports<'a>(bytes: &'a [u8], budget: &Budget) -> Option<Imports<'a>> {
    let mut found = Imports::default();
    if let Ok(file) = PeFile::<object::pe::ImageNtHeaders64>::parse(bytes) {
        imports_of(&file, budget, &mut found)?;
    } else if let Ok(file) = PeFile::<object::pe::ImageNtHeaders32>::parse(bytes) {
        imports_of(&file, budget, &mut found)?;
    }
    Some(found)
}

fn imports_of<'a, Pe: ImageNtHeaders>(
    file: &PeFile<'a, Pe>,
    budget: &Budget,
    found: &mut Imports<'a>,
) -> Option<()> {
    const LE: object::LittleEndian = object::LittleEndian;
    let sections = file.section_table();
    let text = |address| text_of_windows(file, address);
    let look = 32 + 2 * sections.len();
    let mut tables: Vec<(&[u8], object::read::Result<ImportThunkList<'a>>, bool)> = Vec::new();
    // The usual ones, and those that are only loaded when they are needed.
    let usual = file.import_table();
    found.is_unclear |= usual.is_err();
    if let Ok(Some(table)) = usual {
        let mut all = table.descriptors();
        loop {
            budget.spend(look + MAX_NAME)?;
            let Ok(Ok(next)) = all.as_mut().map(|all| all.next()) else {
                found.is_unclear = true;
                break;
            };
            let Some(one) = next else { break };
            let names = match one.original_first_thunk.get(LE) {
                0 => one.first_thunk.get(LE),
                names => names,
            };
            match text(one.name.get(LE)) {
                Some(library) => tables.push((library, table.thunks(names), false)),
                None => found.is_unclear = true,
            }
        }
    }
    let late = file.delay_load_import_table();
    found.is_unclear |= late.is_err();
    if let Ok(Some(table)) = late {
        let mut all = table.descriptors();
        loop {
            budget.spend(look + MAX_NAME)?;
            let Ok(Ok(next)) = all.as_mut().map(|all| all.next()) else {
                found.is_unclear = true;
                break;
            };
            let Some(one) = next else { break };
            // Old compilers wrote other addresses, which nothing here knows.
            let is_known = one.attributes.get(LE) & 1 != 0;
            match text(one.dll_name_rva.get(LE)).filter(|_| is_known) {
                Some(library) => {
                    let names = one.import_name_table_rva.get(LE);
                    tables.push((library, table.thunks(names), true));
                }
                None => found.is_unclear = true,
            }
        }
    }
    for (library, thunks, delayed) in tables {
        found.libraries.push(library);
        let Ok(mut thunks) = thunks else {
            found.is_unclear = true;
            continue;
        };
        loop {
            budget.spend(look)?;
            let Ok(next) = thunks.next::<Pe>() else {
                found.is_unclear = true;
                break;
            };
            let Some(thunk) = next else { break };
            let name = if thunk.is_ordinal() {
                None
            } else {
                // A hint of two bytes comes first.
                let name = thunk.address().checked_add(2).and_then(text);
                budget.spend(name.map_or(MAX_NAME, <[u8]>::len))?;
                let Some(name) = name else {
                    found.is_unclear = true;
                    continue;
                };
                Some(name)
            };
            found.functions.push(Import {
                library,
                name,
                delayed,
            });
        }
    }
    Some(())
}
