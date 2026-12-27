//! Who calls whom in a Go program, from the tables that every Go program
//! carries for its stack traces. That tells the project's own use of an
//! algorithm from a dependency's, and from code that only came along.
//!
//! The layout is that of Go 1.18 and later (`runtime/symtab.go`). Whatever is
//! read here is checked before it is believed; without it a program is still
//! searched by name.

use crate::{text_at, Budget};
use object::{Object, ObjectSection, ObjectSegment, RelocationTarget, SectionKind};
use std::collections::HashMap;

/// The largest program has under a million functions.
const MAX_FUNCTIONS: usize = 4_000_000;
const MAX_LOADED: usize = 8_000_000;
/// Programs have under twenty.
const MAX_SEGMENTS: usize = 64;

#[derive(Clone, Copy, PartialEq)]
enum Machine {
    Amd64,
    Arm64,
}

struct Segment<'a> {
    address: u64,
    bytes: &'a [u8],
}

struct Function {
    start: u64,
    /// In the table of names.
    name: u32,
    /// Where its description is in the table of functions.
    about: usize,
}

pub(super) struct Program<'a> {
    budget: &'a Budget,
    machine: Machine,
    segments: Vec<Segment<'a>>,
    /// Addresses that are only written into the data when the program is
    /// loaded: where, and which. In order.
    loaded: Vec<(u64, u64)>,
    names: &'a [u8],
    /// Tables of positions, and the descriptions of functions.
    positions: &'a [u8],
    descriptions: &'a [u8],
    /// For each package, where the names of its files begin in the next.
    packages: &'a [u8],
    files: &'a [u8],
    functions: Vec<Function>,
    end: u64,
    /// The smallest step between instructions.
    step: u64,
    /// Where the lists of inlined functions are.
    inlined: Option<u64>,
    /// Where the descriptions of types begin.
    types: Vec<u64>,
}

/// The type of the settings of a connection with TLS, as the program has it.
struct Config {
    address: u64,
    /// Where `InsecureSkipVerify` is in it.
    unchecked: u32,
    curves: Option<u32>,
    /// `VerifyPeerCertificate` and `VerifyConnection`, functions of one's own
    /// that check.
    own_checks: Vec<u32>,
}

/// What is put into a field.
struct Put {
    /// In the code of the function.
    at: usize,
    /// The register that has the address of the object.
    object: u32,
    /// If it is a number.
    value: Option<i32>,
}

/// One use of a function that was asked about.
pub(super) struct Use<'a> {
    /// Its place in the question.
    pub wanted: usize,
    /// The function whose source has the call.
    pub caller: &'a str,
    /// Where in the program it is.
    pub at: u64,
    /// The name of the source's file and the line in it.
    pub source: Option<(&'a str, u32)>,
    /// The numbers the code sets up shortly before the call.
    pub numbers: Vec<(u8, i32)>,
}

pub(super) struct Uses<'a> {
    pub uses: Vec<Use<'a>>,
    /// Which of the functions are in tables, so that anything may call them.
    pub in_data: Vec<bool>,
}

#[derive(Default)]
pub(super) struct GroupChoices<'a> {
    pub complete: Vec<&'a str>,
    pub partial: Vec<&'a str>,
    pub omitted: usize,
    pub unread: bool,
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let value = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(value.try_into().ok()?))
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    let value = bytes.get(at..at.checked_add(8)?)?;
    Some(u64::from_le_bytes(value.try_into().ok()?))
}

fn size_at(bytes: &[u8], at: usize) -> Option<usize> {
    usize::try_from(u64_at(bytes, at)?).ok()
}

impl<'a> Program<'a> {
    pub(super) fn read(file: &'a [u8], budget: &'a Budget) -> Option<Self> {
        let object = object::File::parse(file).ok()?;
        let machine = match object.architecture() {
            object::Architecture::X86_64 => Machine::Amd64,
            object::Architecture::Aarch64 => Machine::Arm64,
            _ => return None,
        };
        let mut segments: Vec<_> = object
            .segments()
            .take(MAX_SEGMENTS + 1)
            .filter_map(|segment| {
                Some(Segment {
                    address: segment.address(),
                    bytes: segment.data().ok()?,
                })
            })
            .filter(|segment| !segment.bytes.is_empty())
            .collect();
        segments.sort_unstable_by_key(|segment| segment.address);
        // Those of a real program are apart, both in memory and in the file.
        let end = |segment: &Segment| segment.address.checked_add(segment.bytes.len() as u64);
        let apart = segments
            .windows(2)
            .all(|pair| end(&pair[0]).is_some_and(|end| end <= pair[1].address));
        let all: usize = segments.iter().map(|segment| segment.bytes.len()).sum();
        let last_ends = segments.last().is_some_and(|last| end(last).is_some());
        // Neighbours can share a page of the file.
        let most = file.len() + segments.len() * (64 << 10);
        if segments.len() > MAX_SEGMENTS || !apart || !last_ends || all > most {
            return None;
        }
        let mut loaded: Vec<_> = object
            .dynamic_relocations()
            .into_iter()
            .flatten()
            .filter(|(_, change)| change.target() == RelocationTarget::Absolute)
            .filter_map(|(at, change)| Some((at, u64::try_from(change.addend()).ok()?)))
            .take(MAX_LOADED)
            .collect();
        loaded.sort_unstable();
        // A program that is placed anywhere may have no address of its code in
        // it. The code then starts with its section, unless C code comes first.
        let code: Vec<_> = object
            .sections()
            .filter(|section| section.kind() == SectionKind::Text)
            .map(|section| section.address())
            .take(64)
            .collect();
        let step = if machine == Machine::Amd64 { 1 } else { 4 };
        for (index, table) in tables(&segments, step) {
            budget.spend(all / 4 + loaded.len())?;
            let program = Self::with(
                (machine, step, budget),
                &segments,
                (&loaded, &code),
                index,
                table,
            );
            if program.is_some() {
                return program;
            }
        }
        None
    }

    fn with(
        (machine, step, budget): (Machine, u8, &'a Budget),
        segments: &[Segment<'a>],
        (loaded, code): (&[(u64, u64)], &[u64]),
        index: usize,
        at: usize,
    ) -> Option<Self> {
        let table = &segments[index].bytes[at..];
        let count = size_at(table, 8).filter(|count| *count <= MAX_FUNCTIONS)?;
        let part = |field: usize| table.get(size_at(table, field)?..);
        let (names, positions, descriptions) = (part(32)?, part(56)?, part(64)?);
        let (packages, files) = (part(40).unwrap_or_default(), part(48).unwrap_or_default());
        let address = segments[index].address.checked_add(at as u64)?;
        let names_at = address.checked_add(u64_at(table, 32)?)?;
        let module = module(segments, loaded, address, names_at);
        let mut starts: Vec<u64> = vec![u64_at(table, 24)?];
        starts
            .extend(module.and_then(|module| word(segments, loaded, module.checked_add(22 * 8)?)));
        starts.extend(code);
        starts.extend(segments.iter().map(|segment| segment.address));
        // The table has eight bytes for each.
        budget.spend(count * 8)?;
        let mut offsets = Vec::with_capacity(count.min(descriptions.len() / 8));
        for row in 0..count {
            let about = u32_at(descriptions, row * 8 + 4)? as usize;
            offsets.push((u32_at(descriptions, row * 8)?, about));
        }
        if !offsets.is_sorted_by_key(|(offset, _)| *offset) {
            return None;
        }
        let last = u32_at(descriptions, count * 8)?;
        if offsets.last().is_none_or(|(offset, _)| *offset > last) {
            return None;
        }
        for start in starts {
            if start == 0 || start.checked_add(u64::from(last)).is_none() {
                continue;
            }
            budget.spend(count * 8 + loaded.len())?;
            let functions = offsets
                .iter()
                .map(|(offset, about)| {
                    Some(Function {
                        start: start + u64::from(*offset),
                        name: u32_at(descriptions, about.checked_add(4)?)?,
                        about: *about,
                    })
                })
                .collect::<Option<Vec<_>>>()?;
            let mut program = Self {
                budget,
                machine,
                segments: segments
                    .iter()
                    .map(|segment| Segment { ..*segment })
                    .collect(),
                loaded: loaded.to_vec(),
                names,
                positions,
                descriptions,
                packages,
                files,
                functions,
                end: start + u64::from(last),
                step: step.into(),
                inlined: None,
                types: Vec::new(),
            };
            if program.is_right() {
                program.inlined = program.find_inlined(module);
                // Go 1.20 put two fields before it.
                let types = [35, 37].iter().filter_map(|field| {
                    let at = module?.checked_add(field * 8)?;
                    word(&program.segments, &program.loaded, at)
                });
                program.types = types.collect();
                return Some(program);
            }
        }
        None
    }

    /// Calls lead to the start of a function only if the starts are right.
    fn is_right(&self) -> bool {
        let (mut calls, mut right) = (0, 0);
        for index in 0..self.functions.len() {
            let Some((start, code)) = self.code(index) else {
                continue;
            };
            // Jumps within the function look the same.
            let own = start..start + code.len() as u64;
            self.calls(start, code, |_, target| {
                let inside = (self.functions[0].start..self.end).contains(&target);
                if inside && !own.contains(&target) {
                    calls += 1;
                    right += usize::from(self.starting_at(target).is_some());
                }
            });
            if calls > 2_000 || self.budget.spend(code.len()).is_none() {
                break;
            }
        }
        calls > 100 && right * 10 > calls * 7
    }

    fn starting_at(&self, address: u64) -> Option<usize> {
        self.functions
            .binary_search_by_key(&address, |function| function.start)
            .ok()
    }

    fn data(&self, address: u64) -> Option<&'a [u8]> {
        data(&self.segments, address)
    }

    fn code(&self, index: usize) -> Option<(u64, &'a [u8])> {
        let start = self.functions[index].start;
        let next = self.functions.get(index + 1);
        let end = next.map_or(self.end, |next| next.start);
        let length = usize::try_from(end.checked_sub(start)?).ok()?;
        Some((start, self.data(start)?.get(..length)?))
    }

    fn name(&self, at: u32) -> Option<&'a str> {
        self.text(self.names, at)
    }

    /// A text of a table in which each one ends with a zero.
    fn text(&self, table: &'a [u8], at: u32) -> Option<&'a str> {
        let at = at as usize;
        // So the one before does too.
        if at > 0 && table.get(at - 1) != Some(&0) {
            return None;
        }
        text_at(table, at, 16 << 10, self.budget)
    }

    /// The file and line of a place in a function. For code that was taken into
    /// it from another one, these are the other one's.
    fn source(&self, lines: &Lines, place: u64) -> Option<(&'a str, u32)> {
        let at = |table: &Stretches| {
            let after = table.partition_point(|(end, _)| *end <= place);
            table.get(after).map(|(_, value)| *value)
        };
        let file = u32::try_from(at(&lines.files)?).ok()?;
        let file = usize::try_from(lines.package.checked_add(file)?).ok()?;
        let path = self.text(self.files, u32_at(self.packages, file.checked_mul(4)?)?)?;
        let line = u32::try_from(at(&lines.lines)?).ok()?;
        // Where it was built is nobody's business, and the package is known.
        Some((path.rsplit(['/', '\\']).next()?, line))
    }

    fn lines(&self, index: usize) -> Option<Lines> {
        let about = self.descriptions.get(self.functions[index].about..)?;
        let table = |field: usize| -> Option<Stretches> {
            let at = u32_at(about, field)? as usize;
            self.stretches(self.positions.get(at..).filter(|_| at > 0)?)
        };
        Some(Lines {
            files: table(20)?,
            lines: table(24)?,
            package: u32_at(about, 32)?,
        })
    }

    fn stretches(&self, table: &[u8]) -> Option<Stretches> {
        let mut stretches = Vec::new();
        for stretch in steps(table, self.step) {
            self.budget.spend(16)?;
            stretches.push(stretch);
        }
        Some(stretches)
    }

    /// Direct calls, as the place after the call begins and where it leads.
    fn calls(&self, start: u64, code: &[u8], mut each: impl FnMut(usize, u64)) {
        match self.machine {
            Machine::Amd64 => {
                for at in 0..code.len().saturating_sub(4) {
                    if matches!(code[at], 0xe8 | 0xe9) {
                        let distance = u32_at(code, at + 1).unwrap_or(0) as i32;
                        let next = start.wrapping_add(at as u64 + 5);
                        each(at, next.wrapping_add_signed(distance.into()));
                    }
                }
            }
            Machine::Arm64 => {
                for at in (0..code.len().saturating_sub(3)).step_by(4) {
                    let word = u32_at(code, at).unwrap_or(0);
                    if word & 0x7c00_0000 == 0x1400_0000 {
                        let distance = i64::from((word << 6) as i32 >> 4);
                        each(
                            at,
                            start.wrapping_add(at as u64).wrapping_add_signed(distance),
                        );
                    }
                }
            }
        }
    }

    /// Places in the data that code takes the address of.
    fn addresses(&self, start: u64, code: &[u8], mut each: impl FnMut(usize, u64)) {
        match self.machine {
            Machine::Amd64 => {
                for at in 0..code.len().saturating_sub(6) {
                    // lea register, [rip + distance]
                    if matches!(code[at], 0x48 | 0x4c)
                        && code[at + 1] == 0x8d
                        && code[at + 2] & 0xc7 == 0x05
                    {
                        let distance = u32_at(code, at + 3).unwrap_or(0) as i32;
                        let next = start.wrapping_add(at as u64 + 7);
                        each(at, next.wrapping_add_signed(distance.into()));
                    }
                }
            }
            Machine::Arm64 => {
                for at in (0..code.len().saturating_sub(7)).step_by(4) {
                    let page = u32_at(code, at).unwrap_or(0);
                    let add = u32_at(code, at + 4).unwrap_or(0);
                    // adrp register, page; add register, register, rest
                    if page & 0x9f00_0000 == 0x9000_0000
                        && add & 0xffc0_0000 == 0x9100_0000
                        && add >> 5 & 31 == page & 31
                    {
                        let pages = (page >> 5 & 0x7_ffff) << 2 | page >> 29 & 3;
                        let pages = i64::from((pages << 11) as i32 >> 11) << 12;
                        let here = start.wrapping_add(at as u64) & !0xfff;
                        let rest = u64::from(add >> 10 & 0xfff);
                        each(at, here.wrapping_add_signed(pages).wrapping_add(rest));
                    }
                }
            }
        }
    }

    /// The numbers put into registers just before a call.
    fn numbers(&self, code: &[u8], at: usize) -> Vec<(u8, i32)> {
        let from = at.saturating_sub(64);
        let mut found = Vec::new();
        match self.machine {
            Machine::Amd64 => {
                for at in from..at.saturating_sub(4) {
                    // mov register, number: the argument registers of Go.
                    if (0xb8..=0xbf).contains(&code[at]) {
                        let number = u32_at(code, at + 1).unwrap_or(0) as i32;
                        let argument = match code[at] & 7 {
                            0 => 0,
                            3 => 1,
                            1 => 2,
                            7 => 3,
                            6 => 4,
                            _ => continue,
                        };
                        found.push((argument, number));
                    }
                }
            }
            Machine::Arm64 => {
                for at in (from / 4 * 4..at).step_by(4) {
                    let word = u32_at(code, at).unwrap_or(0);
                    let register = (word & 31) as u8;
                    // movz register, number
                    if word & 0xffe0_0000 == 0xd280_0000 {
                        found.push((register, (word >> 5 & 0xffff) as i32));
                    }
                    // orr register, zero, one bit
                    if word & 0xffc0_ffe0 == 0xb240_03e0 {
                        let turned = word >> 16 & 63;
                        found.push((register, 1_i32.checked_shl((64 - turned) & 63).unwrap_or(0)));
                    }
                }
            }
        }
        found
    }

    /// Every use of these functions.
    pub(super) fn uses(&self, wanted: &[&str]) -> Uses<'a> {
        let by_name: HashMap<&str, usize> = wanted
            .iter()
            .enumerate()
            .map(|(index, name)| (*name, index))
            .collect();
        let known = |name: u32| -> Option<usize> {
            let name = self.name(name)?;
            let name = name.strip_prefix("vendor/").unwrap_or(name);
            // One that takes types has them behind its name.
            by_name.get(name.split('[').next()?).copied()
        };
        let mut starts: HashMap<u64, usize> = HashMap::new();
        for function in &self.functions {
            if let Some(index) = known(function.name) {
                starts.insert(function.start, index);
            }
        }
        // A function that is passed on is a place that holds its address.
        let values = self.places_of(&starts);
        let mut in_data = vec![false; wanted.len()];
        for index in self.places_of(&values).values() {
            in_data[*index] = true;
        }
        let mut uses = Vec::new();
        for index in 0..self.functions.len() {
            let Some((start, code)) = self.code(index) else {
                continue;
            };
            if self.budget.spend(code.len()).is_none() {
                break;
            }
            let mut at: Vec<(usize, usize)> = Vec::new();
            self.calls(start, code, |place, target| {
                at.extend(starts.get(&target).map(|wanted| (place, *wanted)));
            });
            self.addresses(start, code, |place, target| {
                at.extend(values.get(&target).map(|wanted| (place, *wanted)));
            });
            let outer = self.name(self.functions[index].name).unwrap_or("?");
            let inlined = self.inlined(index);
            let inside = inlined.calls.iter().filter_map(|(name, parent)| {
                let wanted = known(*name)?;
                Some((usize::try_from(*parent).ok()?, wanted, false))
            });
            let at = at.into_iter().map(|(place, wanted)| (place, wanted, true));
            let at: Vec<_> = at.chain(inside).collect();
            if at.is_empty() {
                continue;
            }
            // What each of them keeps is larger than what it stands for.
            if self.budget.spend(at.len() * 256).is_none() {
                break;
            }
            let lines = self.lines(index);
            for (place, wanted, is_call) in at {
                let caller = inlined.at(place as u64);
                let numbers = is_call.then(|| self.numbers(code, place));
                uses.push(Use {
                    wanted,
                    caller: caller.and_then(|name| self.name(name)).unwrap_or(outer),
                    at: start + place as u64,
                    source: lines
                        .as_ref()
                        .and_then(|lines| self.source(lines, place as u64)),
                    numbers: numbers.unwrap_or_default(),
                });
            }
        }
        Uses { uses, in_data }
    }

    /// The types that are called `tls.Config`. Others make their own of the
    /// one in the standard library.
    fn configs(&self) -> Vec<Config> {
        static NAME: [u8; 12] = crate::turned(b"\x0b*tls.Config");
        const MOST: usize = 4;
        let mut found: Vec<Config> = Vec::new();
        for types in &self.types {
            let Some(data) = self.data(*types) else {
                continue;
            };
            if self.budget.spend(data.len() / 4).is_none() {
                break;
            }
            let Ok(search) = aho_corasick::AhoCorasick::new([crate::mark(&NAME)]) else {
                break;
            };
            // What kind of name it is comes first.
            let names = search
                .find_iter(data)
                .filter_map(|name| u32::try_from(name.start().checked_sub(1)?).ok());
            let names: Vec<u32> = names.take(MOST).collect();
            if names.is_empty() {
                continue;
            }
            let skip = (types.wrapping_neg() % 8) as usize;
            let words = data.get(skip..).unwrap_or_default().as_chunks::<8>().0;
            for (index, word) in words.iter().enumerate() {
                let [a, b, c, d, ..] = *word;
                if !names.contains(&u32::from_le_bytes([a, b, c, d])) {
                    continue;
                }
                // The name comes after five others.
                let at = types.checked_add((skip + index * 8) as u64);
                let config = at.and_then(|at| self.config(at.checked_sub(40)?));
                found.extend(config);
                if found.len() >= MOST {
                    return found;
                }
            }
        }
        found
    }

    /// The description of a type (`internal/abi/type.go`), if it has a field by
    /// the right name.
    fn config(&self, address: u64) -> Option<Config> {
        const STRUCT: u8 = 25;
        const MOST: u64 = 100;
        if self.data(address)?.get(23)? & 31 != STRUCT {
            return None;
        }
        let word = |at: u64| word(&self.segments, &self.loaded, at);
        let fields = word(address.checked_add(56)?)?;
        let count = word(address.checked_add(64)?)?;
        let (mut unchecked, mut curves, mut own_checks) = (None, None, Vec::new());
        static CURVES: [u8; 17] = crate::turned(b"\x10CurvePreferences");
        let curve_mark = crate::mark(&CURVES);
        for index in 0..count.min(MOST) {
            let field = fields.checked_add(index * 24)?;
            let name = self.data(word(field)?.checked_add(1)?)?;
            let at = u32::try_from(word(field.checked_add(16)?)?).ok()?;
            if name.starts_with(b"\x12InsecureSkipVerify") {
                unchecked = Some(at);
            } else if name.starts_with(&curve_mark) {
                curves = Some(at);
            } else if name.starts_with(b"\x15VerifyPeerCertificate")
                || name.starts_with(b"\x10VerifyConnection")
            {
                own_checks.push(at);
            }
        }
        Some(Config {
            address,
            // As far as the instructions that are known here reach.
            unchecked: unchecked.filter(|at| (128..4096).contains(at))?,
            curves,
            own_checks,
        })
    }

    /// Where code puts a byte that is no zero into the field of an object where
    /// `InsecureSkipVerify` would be.
    fn puts(&self, code: &[u8], unchecked: u32) -> Vec<Put> {
        let mut found = Vec::new();
        match self.machine {
            Machine::Amd64 => {
                let distance = unchecked.to_le_bytes();
                for at in 0..code.len().saturating_sub(5) {
                    let place = at + 2;
                    if code[place] != distance[0] || code[place..place + 4] != distance {
                        continue;
                    }
                    let (instruction, how) = (code[at], u32::from(code[at + 1]));
                    // The address is a register and this distance, and it isn't
                    // that of something on the stack.
                    if how >> 6 != 2 || how & 7 == 4 {
                        continue;
                    }
                    let value = match (instruction, how >> 3 & 7) {
                        // mov byte [register + distance], number
                        (0xc6, 0) => code.get(place + 4).map(|value| i32::from(*value)),
                        // mov [register + distance], register
                        (0x88, _) => None,
                        // setg byte [register + distance], and others like it
                        (0x90..=0x9f, _) if at > 0 && code[at - 1] == 0x0f => None,
                        _ => continue,
                    };
                    if value != Some(0) {
                        found.push(Put {
                            at,
                            object: how & 7,
                            value,
                        });
                    }
                }
            }
            Machine::Arm64 => {
                for at in (0..code.len().saturating_sub(3)).step_by(4) {
                    let word = u32_at(code, at).unwrap_or(0);
                    let (from, object) = (word & 31, word >> 5 & 31);
                    // strb register, [register, distance]
                    if word >> 10 != 0x39 << 14 | unchecked || from == 31 || object == 31 {
                        continue;
                    }
                    let (value, steps) = number_in(&code[..at], from);
                    if self.budget.spend(steps).is_none() {
                        break;
                    }
                    if value != Some(0) {
                        found.push(Put { at, object, value });
                    }
                }
            }
        }
        found
    }

    /// Whether the same object gets a function that checks in this code.
    fn has_own_check(&self, near: &[u8], put: &Put, own_checks: &[u32]) -> bool {
        match self.machine {
            // mov [register + distance], register
            Machine::Amd64 => near.windows(7).any(|code| {
                let distance = match code[2] >> 6 {
                    1 => code[3].into(),
                    _ => u32_at(code, 3).unwrap_or(0),
                };
                code[0] & 0xf8 == 0x48
                    && code[1] == 0x89
                    && matches!(code[2] >> 6, 1 | 2)
                    && u32::from(code[2] & 7) == put.object
                    && own_checks.contains(&distance)
            }),
            // str register, [register, distance]
            Machine::Arm64 => near.as_chunks::<4>().0.iter().any(|code| {
                let word = u32::from_le_bytes(*code);
                word >> 22 == 0x3e4
                    && word >> 5 & 31 == put.object
                    && own_checks.contains(&((word >> 10 & 0xfff) * 8))
            }),
        }
    }

    /// Names possible slice assignments whose function or direct caller uses the Config type.
    pub(super) fn tls_group_choices(&self, app: impl Fn(&str) -> bool) -> GroupChoices<'a> {
        const MOST: usize = 4;
        let configs = self.configs();
        let offsets: Vec<_> = configs.iter().filter_map(|config| config.curves).collect();
        let mut choices = GroupChoices::default();
        if offsets.is_empty() {
            choices.unread = true;
            return choices;
        }
        const MAX_TYPED_FUNCTIONS: usize = 4096;
        let mut typed = std::collections::BTreeMap::new();
        for (index, function) in self.functions.iter().enumerate() {
            let Some(function) = self.name(function.name) else {
                choices.unread = true;
                continue;
            };
            if !app(function) {
                continue;
            }
            let Some((start, code)) = self.code(index) else {
                choices.unread = true;
                continue;
            };
            if self.budget.spend(code.len()).is_none() {
                choices.unread = true;
                break;
            }
            let mut config_at = None;
            self.addresses(start, code, |at, target| {
                if config_at.is_none() && configs.iter().any(|config| config.address == target) {
                    config_at = Some(at);
                }
            });
            let Some(at) = config_at else {
                continue;
            };
            if typed.len() >= MAX_TYPED_FUNCTIONS && !typed.contains_key(&index) {
                choices.unread = true;
                continue;
            }
            typed.insert(index, Some(at));
            if self.budget.spend(code.len()).is_none() {
                choices.unread = true;
                break;
            }
            self.calls(start, code, |_, target| {
                if self.budget.spend(8).is_none() {
                    choices.unread = true;
                    return;
                }
                if let Ok(callee) = self
                    .functions
                    .binary_search_by_key(&target, |one| one.start)
                {
                    if typed.len() < MAX_TYPED_FUNCTIONS {
                        typed.entry(callee).or_insert(None);
                    } else if !typed.contains_key(&callee) {
                        choices.unread = true;
                    }
                }
            });
        }
        for (index, config_at) in typed {
            let Some(function) = self.name(self.functions[index].name) else {
                choices.unread = true;
                continue;
            };
            if !app(function) {
                continue;
            }
            let Some((_, code)) = self.code(index) else {
                choices.unread = true;
                continue;
            };
            if self.budget.spend(code.len() * offsets.len()).is_none() {
                choices.unread = true;
                break;
            }
            let mut partial = false;
            for &offset in &offsets {
                let (writes, slice) = self.writes_slice(code, offset, config_at);
                if let Some(empty) = slice {
                    if !empty {
                        choices.complete.push(function);
                    }
                    partial = false;
                    break;
                }
                partial |= writes;
            }
            if partial {
                choices.partial.push(function);
            }
        }
        for names in [&mut choices.complete, &mut choices.partial] {
            names.sort_unstable();
            names.dedup();
            choices.omitted += names.len().saturating_sub(MOST);
            names.truncate(MOST);
        }
        choices
    }

    /// A complete header is a pointer, a length and a capacity on the same base.
    /// A known zero length still selects the upstream default.
    fn writes_slice(
        &self,
        code: &[u8],
        offset: u32,
        config_at: Option<usize>,
    ) -> (bool, Option<bool>) {
        const NEAR: usize = 128;
        let mut seen = false;
        let mut empty = false;
        let mut fields = [[None; 3]; 32];
        let mut write = |at: usize, base: usize, displacement: u32, is_zero: bool| {
            let part = displacement.checked_sub(offset)?;
            if !matches!(part, 0 | 8 | 16) {
                return None;
            }
            // Stores before the local type reference can be to a different object.
            seen |= config_at.is_some_and(|start| at >= start);
            let fields = &mut fields[base];
            fields[(part / 8) as usize] = Some((at, is_zero));
            if fields
                .iter()
                .all(|place| place.is_some_and(|(place, _)| at - place <= NEAR))
            {
                Some(fields[1].is_some_and(|(_, zero)| zero))
            } else {
                None
            }
        };
        let mut store = |at, base, displacement: u32, zero, pair: Option<bool>| {
            let first = write(at, base, displacement, zero);
            let second = pair
                .zip(displacement.checked_add(8))
                .and_then(|(zero, next)| write(at, base, next, zero));
            if first == Some(false) || second == Some(false) {
                return true;
            }
            empty |= first == Some(true) || second == Some(true);
            false
        };
        match self.machine {
            Machine::Amd64 => {
                for at in 0..code.len().saturating_sub(6) {
                    let Some(GroupStore {
                        base,
                        distance,
                        source,
                        pair,
                    }) = amd64_group_store(&code[at..])
                    else {
                        continue;
                    };
                    let zero = match source {
                        Some((register, immediate)) => immediate.unwrap_or_else(|| {
                            distance == offset.saturating_add(8)
                                && amd64_zero(&code[at.saturating_sub(48)..at], register)
                        }),
                        None => false,
                    };
                    if store(at, base, distance, zero, pair.then_some(false)) {
                        return (true, Some(false));
                    }
                }
            }
            Machine::Arm64 => {
                for (at, word) in code.as_chunks::<4>().0.iter().enumerate() {
                    let word = u32::from_le_bytes(*word);
                    let base = (word >> 5 & 31) as usize;
                    if base == 31 {
                        continue;
                    }
                    let zero = |register| register == 31;
                    if word >> 22 == 0x3e4 {
                        let distance = (word >> 10 & 0xfff) * 8;
                        let register = word & 31;
                        let zero = zero(register)
                            || (distance == offset.saturating_add(8)
                                && number_in(&code[at.saturating_sub(16) * 4..at * 4], register).0
                                    == Some(0));
                        if store(at * 4, base, distance, zero, None) {
                            return (true, Some(false));
                        }
                    } else if word & 0xffc0_0000 == 0xa900_0000 && word & (1 << 21) == 0 {
                        let distance = (word >> 15 & 63) * 8;
                        if store(
                            at * 4,
                            base,
                            distance,
                            zero(word & 31),
                            Some(zero(word >> 10 & 31)),
                        ) {
                            return (true, Some(false));
                        }
                    }
                }
            }
        }
        (seen, empty.then_some(true))
    }

    /// Where a connection is set up without a check of the certificate, and
    /// whether that is certain.
    pub(super) fn unchecked(&self) -> Vec<(Use<'a>, bool)> {
        let mut found = Vec::new();
        for config in self.configs() {
            self.unchecked_of(&config, &mut found);
        }
        found
    }

    fn unchecked_of(&self, config: &Config, found: &mut Vec<(Use<'a>, bool)>) {
        const NEAR: usize = 1 << 10;
        for index in 0..self.functions.len() {
            let Some((start, code)) = self.code(index) else {
                continue;
            };
            if self.budget.spend(code.len() / 2).is_none() {
                break;
            }
            let puts = self.puts(code, config.unchecked);
            if puts.is_empty() || self.budget.spend(code.len() + puts.len() * 512).is_none() {
                continue;
            }
            // Only what is made here is known to be of this type.
            let mut made = Vec::new();
            self.addresses(start, code, |place, target| {
                if target == config.address {
                    made.push(place);
                }
            });
            if made.is_empty() {
                continue;
            }
            let outer = self.name(self.functions[index].name).unwrap_or("?");
            let inlined = self.inlined(index);
            let lines = self.lines(index);
            for put in puts {
                // From where it is made up to the next one.
                let next = made.partition_point(|made| *made < put.at);
                let Some(from) = next.checked_sub(1).map(|last| made[last]) else {
                    continue;
                };
                let until = made.get(next).copied().unwrap_or(code.len());
                let near = &code[from..until.min(put.at + NEAR)];
                if self.budget.spend(near.len()).is_none() {
                    break;
                }
                let caller = inlined.at(put.at as u64);
                let used = Use {
                    wanted: 0,
                    caller: caller.and_then(|name| self.name(name)).unwrap_or(outer),
                    at: start + put.at as u64,
                    source: lines
                        .as_ref()
                        .and_then(|lines| self.source(lines, put.at as u64)),
                    numbers: Vec::new(),
                };
                let is_certain =
                    put.value == Some(1) && !self.has_own_check(near, &put, &config.own_checks);
                found.push((used, is_certain));
            }
        }
    }

    /// Where the data has any of these addresses.
    fn places_of(&self, addresses: &HashMap<u64, usize>) -> HashMap<u64, usize> {
        let mut places = HashMap::new();
        let (Some(low), Some(high)) = (addresses.keys().min(), addresses.keys().max()) else {
            return places;
        };
        for segment in &self.segments {
            let skip = (8 - segment.address % 8) % 8;
            let Some(aligned) = segment.bytes.get(skip as usize..) else {
                continue;
            };
            for (index, value) in aligned.as_chunks::<8>().0.iter().enumerate() {
                let value = u64::from_le_bytes(*value);
                if value < *low || value > *high {
                    continue;
                }
                if let Some(wanted) = addresses.get(&value) {
                    let at = segment.address.checked_add(skip + index as u64 * 8);
                    places.extend(at.map(|at| (at, *wanted)));
                }
            }
        }
        for (at, value) in &self.loaded {
            if let Some(wanted) = addresses.get(value) {
                places.insert(*at, *wanted);
            }
        }
        places
    }

    /// Names of all functions, also of those that only exist inside others.
    pub(super) fn functions(&self) -> impl Iterator<Item = &'a str> + '_ {
        self.functions
            .iter()
            .filter_map(|function| self.name(function.name))
    }

    /// The list of inlined functions is found from a field that has moved
    /// between versions of Go, so each place is tried on the functions.
    fn find_inlined(&mut self, module: Option<u64>) -> Option<u64> {
        let module = module?;
        let mut best = (0, None);
        for field in 38..=46 {
            let base = module
                .checked_add(field * 8)
                .and_then(|at| word(&self.segments, &self.loaded, at));
            let Some(base) = base.filter(|base| *base != 0) else {
                continue;
            };
            self.inlined = Some(base);
            let (mut right, mut wrong) = (0, 0);
            for index in 0..self.functions.len() {
                for (name, _) in self.inlined(index).calls {
                    if self.name(name).is_some_and(|name| name.contains('.')) {
                        right += 1;
                    } else {
                        wrong += 1;
                    }
                }
                if right + wrong > 1_000 {
                    break;
                }
            }
            if right > wrong * 20 && right > best.0 {
                best = (right, Some(base));
            }
        }
        best.1
    }

    fn inlined(&self, index: usize) -> Inlined {
        self.read_inlined(index).unwrap_or_default()
    }

    fn read_inlined(&self, index: usize) -> Option<Inlined> {
        const POSITIONS: usize = 2;
        const TREE: usize = 3;
        let base = self.inlined?;
        let about = self.descriptions.get(self.functions[index].about..)?;
        let tables = u32_at(about, 28)? as usize;
        let lists = usize::from(*about.get(43)?);
        if tables <= POSITIONS || lists <= TREE || tables > 64 {
            return None;
        }
        let positions = u32_at(about, 44 + POSITIONS * 4)? as usize;
        let tree = u32_at(about, 44 + tables * 4 + TREE * 4)?;
        if positions == 0 || tree == u32::MAX {
            return None;
        }
        let positions = self.positions.get(positions..)?;
        let tree = self.data(base.checked_add(tree.into())?)?;
        let stretches = self.stretches(positions)?;
        let count = stretches.iter().map(|(_, value)| *value).max()? + 1;
        // Many functions can lead to the same list.
        self.budget.spend(usize::try_from(count).ok()? * 64)?;
        let calls = (0..usize::try_from(count).ok()?)
            .map(|index| {
                let at = index * 16;
                Some((u32_at(tree, at + 4)?, u32_at(tree, at + 8)?))
            })
            .collect::<Option<_>>()?;
        Some(Inlined { stretches, calls })
    }
}

struct GroupStore {
    base: usize,
    distance: u32,
    source: Option<(u8, Option<bool>)>,
    pair: bool,
}

/// MOVQ register/immediate, MOVUPS or MOVDQU into a fixed offset of a register.
fn amd64_group_store(code: &[u8]) -> Option<GroupStore> {
    let mut at = 0;
    let mut rex = 0;
    let sse_prefix = code.first() == Some(&0xf3);
    if sse_prefix {
        at += 1;
    }
    if *code.get(at)? & 0xf0 == 0x40 {
        rex = code[at];
        at += 1;
    }
    let opcode = *code.get(at)?;
    at += 1;
    let pair = opcode == 0x0f && {
        let opcode = *code.get(at)?;
        at += 1;
        matches!((sse_prefix, opcode), (false, 0x11) | (true, 0x7f))
    };
    if !pair && !(rex & 8 != 0 && matches!(opcode, 0x89 | 0xc7)) {
        return None;
    }
    let mode = *code.get(at)?;
    at += 1;
    if mode >> 6 != 2 || (opcode == 0xc7 && mode >> 3 & 7 != 0) {
        return None;
    }
    let base = (rex & 1) << 3 | mode & 7;
    if mode & 7 == 4 {
        // Only [r12+offset], without an index or the stack register.
        if base != 12 || rex & 2 != 0 || *code.get(at)? != 0x24 {
            return None;
        }
        at += 1;
    }
    let displacement = u32_at(code, at)?;
    let source = if pair {
        None
    } else if opcode == 0xc7 {
        Some((0, Some(u32_at(code, at + 4)? == 0)))
    } else {
        Some(((rex & 4) << 1 | mode >> 3 & 7, None))
    };
    Some(GroupStore {
        base: usize::from(base),
        distance: displacement,
        source,
        pair,
    })
}

fn amd64_zero(code: &[u8], register: u8) -> bool {
    // A branch can bypass the zero write. A load or a call can also change it.
    for at in (0..code.len().saturating_sub(1)).rev() {
        let opcode = code[at];
        let mode = code[at + 1];
        let rex = at.checked_sub(1).map_or(0, |before| code[before]);
        let rex = if rex & 0xf0 == 0x40 { rex } else { 0 };
        let reg = (rex & 4) << 1 | mode >> 3 & 7;
        let rm = (rex & 1) << 3 | mode & 7;
        if opcode == 0x31 && mode >> 6 == 3 && reg == register && rm == register {
            return true;
        }
        if matches!(opcode, 0xe8 | 0xe9 | 0xeb | 0x70..=0x7f)
            || (matches!(opcode, 0x8b | 0x8d) && reg == register)
            || (matches!(opcode, 0x89 | 0x31) && mode >> 6 == 3 && rm == register)
        {
            return false;
        }
    }
    false
}

/// The number that code for Arm has in a register at its end, if it puts one in
/// it not far before, and how many instructions were looked at.
fn number_in(code: &[u8], register: u32) -> (Option<i32>, usize) {
    const FAR: usize = 256;
    let near = code.as_chunks::<4>().0.iter().rev().take(FAR);
    for (steps, word) in near.enumerate() {
        let word = u32::from_le_bytes(*word);
        let (is_branch, is_memory) = (word >> 26 & 7 == 5, word >> 25 & 5 == 4);
        // Whoever is called can use every register.
        if word >> 26 == 0x25 || word >> 10 == 0xd63f_0000 >> 10 {
            return (None, steps);
        }
        // One that is only read from, and put into memory.
        let is_kept = is_memory && word >> 22 & 1 == 0;
        if is_branch || is_kept || word & 31 != register {
            continue;
        }
        let value = match word {
            // movz register, number
            _ if word & 0xffe0_0000 == 0xd280_0000 => Some((word >> 5 & 0xffff) as i32),
            // orr register, zero, 1
            _ if word & 0xffff_ffe0 == 0xb240_03e0 => Some(1),
            _ => None,
        };
        return (value, steps);
    }
    (None, FAR)
}

/// Where each stretch of a function's code ends, and a value for it.
type Stretches = Vec<(u64, i64)>;

/// Where the code of a function comes from.
struct Lines {
    /// Counted from the first one of the package.
    files: Stretches,
    lines: Stretches,
    package: u32,
}

/// The functions whose code is inside another one.
#[derive(Default)]
struct Inlined {
    /// Where each stretch of the code ends, and which function it is from.
    stretches: Stretches,
    /// The name of each, and from where in the outer function it was called.
    calls: Vec<(u32, u32)>,
}

impl Inlined {
    /// The name of the inlined function that this place belongs to.
    fn at(&self, place: u64) -> Option<u32> {
        let after = self.stretches.partition_point(|(end, _)| *end <= place);
        let (_, index) = self.stretches.get(after)?;
        let call = self.calls.get(usize::try_from(*index).ok()?)?;
        Some(call.0)
    }
}

/// A table of a value for each stretch of code: where the stretch ends, and
/// the value.
fn steps(table: &[u8], step: u64) -> impl Iterator<Item = (u64, i64)> + '_ {
    let mut at = 0;
    let (mut end, mut value) = (0_u64, -1_i64);
    std::iter::from_fn(move || {
        let change = number(table, &mut at)?;
        if change == 0 && end != 0 {
            return None;
        }
        let change = i64::from((change >> 1) as i32) ^ -i64::from(change & 1);
        value = value.checked_add(change)?;
        end = end.checked_add(u64::from(number(table, &mut at)?).checked_mul(step)?)?;
        // The table can't describe more than a function can hold.
        (end <= 1 << 32 && value < 1 << 20).then_some((end, value))
    })
}

fn number(table: &[u8], at: &mut usize) -> Option<u32> {
    let mut value = 0_u32;
    for shift in (0..35).step_by(7) {
        let byte = *table.get(*at)?;
        *at += 1;
        value |= u32::from(byte & 0x7f).checked_shl(shift)?;
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

/// Places that look like the table of functions, by their first eight bytes.
fn tables(segments: &[Segment], step: u8) -> Vec<(usize, usize)> {
    let marks = [0xf0_u8, 0xf1].map(|version| [version, 0xff, 0xff, 0xff, 0, 0, step, 8]);
    let search = aho_corasick::AhoCorasick::new(marks).expect("two fixed marks");
    let mut found = Vec::new();
    for (index, segment) in segments.iter().enumerate() {
        let places = search.find_iter(segment.bytes).take(16);
        found.extend(places.map(|place| (index, place.start())));
    }
    found
}

fn data<'a>(segments: &[Segment<'a>], address: u64) -> Option<&'a [u8]> {
    segments.iter().find_map(|segment| {
        let at = usize::try_from(address.checked_sub(segment.address)?).ok()?;
        segment.bytes.get(at..).filter(|rest| !rest.is_empty())
    })
}

/// Eight bytes of data, as they are once the program is loaded.
fn word(segments: &[Segment], loaded: &[(u64, u64)], address: u64) -> Option<u64> {
    match loaded.binary_search_by_key(&address, |(at, _)| *at) {
        Ok(index) => Some(loaded[index].1),
        Err(_) => u64_at(data(segments, address)?, 0),
    }
}

/// The address of the runtime's description of the program, which begins with
/// that of the table of functions.
fn module(segments: &[Segment], loaded: &[(u64, u64)], table: u64, names: u64) -> Option<u64> {
    // The table of names follows, with its length twice. The headers of the
    // program can have the first address too, with other things behind it.
    let is_right = |module: &u64| {
        let field = |at: u64| word(segments, loaded, module.checked_add(at)?);
        field(8) == Some(names)
            && field(16).is_some()
            && field(16) == field(24)
            && field(400).is_some()
    };
    let search = aho_corasick::AhoCorasick::new([table.to_le_bytes()]).ok()?;
    let written = segments.iter().flat_map(|segment| {
        let places = search.find_iter(segment.bytes);
        places.map(|place| segment.address.wrapping_add(place.start() as u64))
    });
    let later = loaded.iter().filter(|(_, value)| *value == table);
    let mut all = written.chain(later.map(|(at, _)| *at));
    all.find(is_right)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_headers_of_a_program_are_not_its_module() {
        let (table, names) = (0x10_0000_u64, 0x10_0048_u64);
        let mut words = vec![0_u64; 128];
        // A section with its address, its place in the file and its size.
        words[3..7].copy_from_slice(&[table, 0xf_0000, 0x500, 0x500]);
        words[64..68].copy_from_slice(&[table, names, 0x500, 0x500]);
        let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let segments = [Segment {
            address: 0x40_0000,
            bytes: &bytes,
        }];
        let found = module(&segments, &[], table, names);
        assert_eq!(found, Some(0x40_0000 + 64 * 8));
    }
}
