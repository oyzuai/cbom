use crate::{mark, turned, Budget, SPENT};
use flate2::{Decompress, FlushDecompress, Status};
use std::{borrow::Cow, str};

pub(super) const MAX_ROWS: usize = 1 << 18;
const MAX_LITERALS: usize = 16 << 20;

static FORM: [u8; 4] = turned(b"FOR1");
static BEAM: [u8; 4] = turned(b"BEAM");
static LOADER_CHUNKS: [[u8; 4]; 8] = [
    turned(b"AtU8"),
    turned(b"Atom"),
    turned(b"Code"),
    turned(b"ImpT"),
    turned(b"LitT"),
    turned(b"FunT"),
    turned(b"Line"),
    turned(b"Type"),
];

pub(in crate::crypto) fn is_beam(bytes: &[u8]) -> bool {
    bytes.starts_with(&mark(&FORM)) && bytes.get(8..12) == Some(&mark(&BEAM))
}

pub(in crate::crypto) fn release_manifest(extension: &str, bytes: &[u8]) -> bool {
    static APPLICATION: [u8; 11] = turned(b"application");
    static RELEASE: [u8; 7] = turned(b"release");
    let prefix = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    let start = prefix
        .split(|&byte| byte == b'\n')
        .map(<[u8]>::trim_ascii_start)
        .find(|line| !line.is_empty() && !line.starts_with(b"%"));
    let Some(start) = start.and_then(|line| line.strip_prefix(b"{")) else {
        return false;
    };
    let start = start.trim_ascii_start();
    // An application can come with settings, and those can be about TLS.
    if extension == "app" && has_settings(prefix) {
        return false;
    }
    let rest = match extension {
        "app" => start.strip_prefix(mark(&APPLICATION).as_slice()),
        "rel" => start.strip_prefix(mark(&RELEASE).as_slice()),
        _ => None,
    };
    rest.is_some_and(|rest| rest.trim_ascii_start().starts_with(b","))
}

/// Whether `{env, [..]}` of an application, however it is spaced, has anything in it.
fn has_settings(bytes: &[u8]) -> bool {
    static ENV: [u8; 3] = turned(b"env");
    let env = mark(&ENV);
    let quoted = |byte: Option<&u8>| byte == Some(&b'\'');
    bytes.windows(env.len()).enumerate().any(|(at, word)| {
        if word != env {
            return false;
        }
        let (mut before, mut after) = (&bytes[..at], &bytes[at + env.len()..]);
        if quoted(before.last()) && quoted(after.first()) {
            (before, after) = (&before[..before.len() - 1], &after[1..]);
        }
        opens(before)
            && !after
                .trim_ascii_start()
                .strip_prefix(b",")
                .and_then(|rest| rest.trim_ascii_start().strip_prefix(b"["))
                .is_some_and(|rest| rest.trim_ascii_start().starts_with(b"]"))
    })
}

/// Whether a tuple starts at the end of this, or could, before a comment.
fn opens(bytes: &[u8]) -> bool {
    const LINE: usize = 256;
    let trimmed = bytes.trim_ascii_end();
    if trimmed.ends_with(b"{") {
        return true;
    }
    if !bytes[trimmed.len()..].contains(&b'\n') {
        return false;
    }
    let end = trimmed.iter().rev().take(LINE);
    match end.copied().find(|byte| matches!(byte, b'%' | b'\n')) {
        Some(byte) => byte == b'%',
        None => trimmed.len() > LINE,
    }
}

pub(in crate::crypto) fn release_boot(bytes: &[u8]) -> bool {
    static SCRIPT: [u8; 6] = turned(b"script");
    let mut bytes = Bytes(bytes);
    if bytes.byte() != Some(131) {
        return false;
    }
    let arity = match bytes.byte() {
        Some(104) => bytes.byte().map(usize::from),
        Some(105) => bytes.word(),
        _ => None,
    };
    if arity != Some(3) {
        return false;
    }
    let length = match bytes.byte() {
        Some(100 | 118) => bytes.short(),
        Some(115 | 119) => bytes.byte().map(usize::from),
        _ => None,
    };
    length == Some(SCRIPT.len()) && bytes.take(SCRIPT.len()) == Some(&mark(&SCRIPT))
}

pub(super) struct Bytes<'a>(pub &'a [u8]);

impl<'a> Bytes<'a> {
    pub fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let (one, rest) = self.0.split_at_checked(count)?;
        self.0 = rest;
        Some(one)
    }

    pub fn byte(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    pub fn short(&mut self) -> Option<usize> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?).into())
    }

    pub fn word(&mut self) -> Option<usize> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?) as usize)
    }

    pub fn sized(&mut self) -> Option<&'a [u8]> {
        let size = self.word()?;
        self.take(size)
    }

    pub fn compact(&mut self) -> Option<Arg> {
        let first = self.byte()?;
        let tag = first & 7;
        let value = if first & 8 == 0 {
            usize::from(first >> 4)
        } else if first & 16 == 0 {
            (usize::from(first >> 5) << 8) | usize::from(self.byte()?)
        } else {
            let length = match first >> 5 {
                7 => {
                    // A size prefix is itself compact, but the VM forbids a
                    // long size prefix inside another.
                    if *self.0.first()? & 0xf8 == 0xf8 {
                        return None;
                    }
                    self.compact()?.as_unsigned()?.checked_add(9)?
                }
                size => usize::from(size) + 2,
            };
            let bytes = self.take(length)?;
            if tag == 1 && (bytes[0] >= 128 || length > size_of::<usize>()) {
                return Some(Arg::OTHER); // Negative and bignum literals have no name.
            }
            bytes.iter().try_fold(0_usize, |word, &byte| {
                word.checked_mul(256)?.checked_add(byte.into())
            })?
        };
        Some(Arg { tag, value })
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Arg {
    pub tag: u8,
    pub value: usize,
}

impl Arg {
    pub const OTHER: Self = Self { tag: 255, value: 0 };

    pub fn as_unsigned(self) -> Option<usize> {
        (self.tag == 0).then_some(self.value)
    }

    pub fn as_atom(self) -> Option<usize> {
        (self.tag == 2 && self.value != 0).then_some(self.value)
    }

    pub fn register(self) -> Option<(u8, usize)> {
        matches!(self.tag, 3 | 4).then_some((self.tag, self.value))
    }
}

// Format 0 generic opcode arities, up through OTP 28. The numbers are specified
// in lib/compiler/src/genop.tab. Zero at index 0 is never an instruction.
const ARITIES: &[u8] = &[
    0, 1, 3, 0, 2, 3, 2, 2, 3, 2, 4, 5, 2, 3, 2, 3, 2, 1, 1, 0, 0, 0, 0, 2, 1, 1, 2, 4, 4, 4, 4, 4,
    4, 4, 4, 4, 4, 4, 3, 3, 3, 3, 3, 3, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 3, 3, 1, 2, 1,
    2, 3, 3, 3, 3, 3, 2, 1, 1, 0, 1, 1, 3, 2, 2, 2, 5, 5, 5, 4, 2, 1, 1, 2, 2, 5, 5, 5, 2, 1, 0, 1,
    2, 2, 4, 4, 4, 4, 3, 1, 2, 1, 1, 1, 2, 6, 3, 5, 1, 2, 2, 3, 5, 7, 7, 7, 5, 3, 2, 2, 5, 6, 2, 2,
    2, 2, 1, 3, 4, 0, 8, 6, 2, 6, 5, 4, 5, 4, 5, 4, 3, 3, 3, 3, 3, 0, 1, 1, 7, 1, 5, 5, 2, 3, 3, 4,
    0, 0, 2, 2, 2, 3, 4, 3, 2, 2, 4, 3, 1, 2, 1, 1, 1, 6, 3, 0, 1, 5, 3, 2, 4,
];

pub(super) struct Instruction {
    pub opcode: u8,
    pub args: [Arg; 8],
    pub extra: Option<Vec<Arg>>,
}

impl Instruction {
    pub fn read(
        code: &mut Bytes<'_>,
        module: &Module<'_>,
        literals: usize,
        budget: &Budget,
    ) -> Result<Self, &'static str> {
        const BAD: &str = "has a malformed BEAM instruction operand";
        let opcode = code.byte().ok_or(BAD)?;
        let count = ARITIES
            .get(usize::from(opcode))
            .copied()
            .filter(|_| opcode != 0 && usize::from(opcode) <= module.last_opcode)
            .ok_or("has an unsupported BEAM opcode")? as usize;
        let mut args = [Arg::OTHER; 8];
        let mut extra = None;
        for (at, arg) in args[..count].iter_mut().enumerate() {
            let raw = code.compact().ok_or(BAD)?;
            if raw.tag == 7 && raw.value == 1 {
                if at + 1 != count {
                    return Err(BAD);
                }
                let extra_count = code.compact().and_then(Arg::as_unsigned).ok_or(BAD)?;
                if extra_count > code.0.len() {
                    return Err(BAD);
                }
                budget.spend(extra_count).ok_or(SPENT)?;
                if matches!(opcode, 154 | 155 | 164 | 171 | 172 | 181) {
                    if extra_count > MAX_ROWS {
                        return Err("has too many BEAM operands to follow");
                    }
                    extra = Some(Vec::with_capacity(extra_count));
                }
                for _ in 0..extra_count {
                    let raw = code.compact().ok_or(BAD)?;
                    let value = module.operand(code, raw, literals, budget).ok_or(BAD)?;
                    if let Some(operands) = &mut extra {
                        operands.push(value);
                    }
                }
            } else {
                *arg = module.operand(code, raw, literals, budget).ok_or(BAD)?;
            }
        }
        Ok(Self {
            opcode,
            args,
            extra,
        })
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Target<'a> {
    pub module: &'a str,
    pub function: &'a str,
    pub arity: usize,
}

#[derive(Clone, Copy, Default)]
pub(super) struct Line<'a> {
    pub number: Option<u32>,
    pub source: Option<&'a str>,
}

pub(super) struct Module<'a> {
    pub atoms: Vec<Cow<'a, str>>,
    pub imports: Vec<(usize, usize, usize)>,
    pub code: &'a [u8],
    pub literal_chunk: Option<&'a [u8]>,
    pub labels: usize,
    pub functions: usize,
    pub last_opcode: usize,
    pub lines: Vec<Line<'a>>,
    pub funs: Vec<usize>,
    types: Option<usize>,
}

impl<'a> Module<'a> {
    pub fn read(bytes: &'a [u8], budget: &Budget) -> Result<Self, &'static str> {
        const BAD: &str = "is not a complete BEAM file";
        let mut form = Bytes(bytes.get(4..).ok_or(BAD)?);
        let mut chunks = Bytes(form.sized().ok_or(BAD)?);
        if !is_beam(bytes) || chunks.take(4).is_none() || !form.0.is_empty() {
            return Err(BAD);
        }
        let mut known = [None; LOADER_CHUNKS.len()];
        while !chunks.0.is_empty() {
            budget.spend(1).ok_or(SPENT)?;
            let tag = chunks.take(4).ok_or(BAD)?;
            let chunk = chunks.sized().ok_or(BAD)?;
            chunks.take(chunk.len().wrapping_neg() & 3).ok_or(BAD)?;
            // Only loader chunks shape the instructions or their operands.
            if let Some(index) = LOADER_CHUNKS.iter().position(|name| tag == mark(name)) {
                if known[index].replace(chunk).is_some() {
                    return Err("has a duplicate BEAM chunk");
                }
            }
        }
        let [utf8, latin1, code, imports, literal_chunk, funs, lines, types] = known;
        let atoms = match (utf8, latin1) {
            (Some(bytes), None) => read_atoms(bytes, true, budget),
            (None, Some(bytes)) => read_atoms(bytes, false, budget),
            _ => None,
        }
        .ok_or("has an unreadable BEAM atom table")?;
        let mut code = Bytes(code.ok_or(BAD)?);
        let mut header = Bytes(code.sized().ok_or(BAD)?);
        if header.0.len() != 16 || header.word() != Some(0) {
            return Err("uses an unsupported BEAM instruction set");
        }
        let last_opcode = header.word().ok_or(BAD)?;
        let labels = header.word().ok_or(BAD)?;
        let functions = header.word().ok_or(BAD)?;
        if last_opcode >= ARITIES.len() {
            return Err("uses an unsupported BEAM opcode range");
        }
        if labels > MAX_ROWS || functions > MAX_ROWS {
            return Err("has too many BEAM functions or labels to read");
        }
        let imports = read_rows(imports.ok_or(BAD)?, 12, budget, |row| {
            let (module, function, arity) = (row.word()?, row.word()?, row.word()?);
            (module != 0
                && module < atoms.len()
                && function != 0
                && function < atoms.len()
                && arity <= 255)
                .then_some((module, function, arity))
        })
        .ok_or("has an unreadable BEAM import table")?;
        let funs = match funs {
            Some(bytes) => read_rows(bytes, 24, budget, |row| {
                let name = row.word()?;
                let arity = row.word()?;
                let label = row.word()?;
                row.take(12)?;
                (name != 0 && name < atoms.len() && arity <= 255 && label != 0 && label < labels)
                    .then_some(label)
            })
            .ok_or("has an unreadable BEAM fun table")?,
            None => Vec::new(),
        };
        let lines = match lines {
            Some(bytes) => read_lines(bytes, budget)
                .ok_or("has an unsupported or malformed BEAM line table")?,
            None => Vec::new(),
        };
        let types = match types {
            Some(bytes) => {
                let mut bytes = Bytes(bytes);
                let version = bytes.word().ok_or(BAD)?;
                let count = bytes.word().ok_or(BAD)?;
                if !(1..=3).contains(&version) || count == 0 || count > bytes.0.len() / 2 {
                    return Err("has an unsupported or malformed BEAM type table");
                }
                Some(count)
            }
            None => None,
        };
        Ok(Self {
            atoms,
            imports,
            code: code.0,
            literal_chunk,
            labels,
            functions,
            last_opcode,
            lines,
            funs,
            types,
        })
    }

    pub fn atom(&self, index: usize) -> Option<&str> {
        if index == 0 {
            None
        } else {
            self.atoms.get(index).map(Cow::as_ref)
        }
    }

    pub fn import(&self, operand: Arg, arity: usize) -> Option<Target<'_>> {
        let &(module, function, expected) = self.imports.get(operand.as_unsigned()?)?;
        (arity == expected).then_some(Target {
            module: self.atom(module)?,
            function: self.atom(function)?,
            arity,
        })
    }

    fn operand(
        &self,
        code: &mut Bytes<'_>,
        raw: Arg,
        literals: usize,
        budget: &Budget,
    ) -> Option<Arg> {
        match raw.tag {
            0 | 1 | 255 => Some(raw),
            6 => (raw.value <= u16::MAX.into()).then_some(raw),
            2 => (raw.value < self.atoms.len()).then_some(raw),
            3 | 4 => (raw.value < 1024).then_some(raw),
            5 => (raw.value == 0 || raw.value < self.labels).then_some(raw),
            7 => match raw.value {
                2 => (code.compact()?.as_unsigned()? < 1024).then_some(Arg::OTHER),
                3 => {
                    let count = code.compact()?.as_unsigned()?;
                    if count > code.0.len() / 2 {
                        return None;
                    }
                    budget.spend(count)?;
                    for _ in 0..count {
                        if code.compact()?.as_unsigned()? > 2 {
                            return None;
                        }
                        code.compact()?.as_unsigned()?;
                    }
                    Some(Arg::OTHER)
                }
                4 => {
                    let value = code.compact()?.as_unsigned()?;
                    (value < literals).then_some(Arg { tag: 8, value })
                }
                5 => {
                    let register = code.compact()?;
                    register.register().filter(|&(_, index)| index < 1024)?;
                    let hint = code.compact()?.as_unsigned()?;
                    self.types
                        .is_none_or(|count| hint < count)
                        .then_some(register)
                }
                _ => None,
            },
            _ => None,
        }
    }
}

fn read_rows<T>(
    bytes: &[u8],
    width: usize,
    budget: &Budget,
    mut one: impl FnMut(&mut Bytes<'_>) -> Option<T>,
) -> Option<Vec<T>> {
    let mut bytes = Bytes(bytes);
    let count = bytes.word()?;
    if count > MAX_ROWS || count.checked_mul(width)? != bytes.0.len() {
        return None;
    }
    budget.spend(count)?;
    (0..count).map(|_| one(&mut bytes)).collect()
}

fn read_atoms<'a>(bytes: &'a [u8], utf8: bool, budget: &Budget) -> Option<Vec<Cow<'a, str>>> {
    let mut bytes = Bytes(bytes);
    let count = bytes.word()? as u32 as i32;
    let count_abs = count.unsigned_abs() as usize;
    if count_abs == 0 || count_abs > MAX_ROWS || count_abs > bytes.0.len() || !utf8 && count < 0 {
        return None;
    }
    budget.spend(count_abs)?;
    let mut atoms = Vec::with_capacity(count_abs + 1);
    atoms.push(Cow::Borrowed(""));
    for _ in 0..count_abs {
        let len = if count < 0 {
            bytes.compact()?.as_unsigned()?
        } else {
            bytes.byte()?.into()
        };
        // The VM allows at most 255 Unicode characters in an atom.
        if len > 4 * 255 {
            return None;
        }
        let text = bytes.take(len)?;
        let atom = if utf8 || text.is_ascii() {
            Cow::Borrowed(str::from_utf8(text).ok()?)
        } else {
            Cow::Owned(text.iter().copied().map(char::from).collect())
        };
        atoms.push(atom);
    }
    bytes.0.is_empty().then_some(atoms)
}

fn read_lines<'a>(bytes: &'a [u8], budget: &Budget) -> Option<Vec<Line<'a>>> {
    let mut bytes = Bytes(bytes);
    if bytes.word()? != 0 || bytes.word()? & !3 != 0 {
        return None;
    }
    bytes.word()?; // Number of line instructions, including repeated ones.
    let row_count = bytes.word()?;
    let file_count = bytes.word()?;
    let rows = row_count.checked_add(file_count)?;
    if rows > MAX_ROWS || rows > bytes.0.len() {
        return None;
    }
    budget.spend(rows)?;
    let mut raw = Vec::with_capacity(row_count);
    let mut current = 0;
    while raw.len() < row_count {
        budget.spend(1)?;
        let item = bytes.compact()?;
        match item.tag {
            2 if item.value <= file_count => current = item.value,
            1 => raw.push((current, u32::try_from(item.value).ok()?)),
            _ => return None,
        }
    }
    let mut files = vec![None];
    for _ in 0..file_count {
        let len = bytes.short()?;
        files.push(Some(str::from_utf8(bytes.take(len)?).ok()?));
    }
    if !bytes.0.is_empty() {
        return None;
    }
    let mut lines = Vec::with_capacity(row_count + 1);
    lines.push(Line::default());
    lines.extend(raw.into_iter().map(|(file, number)| Line {
        source: files[file],
        number: Some(number),
    }));
    Some(lines)
}

pub(super) fn literal_data<'a>(
    chunk: Option<&'a [u8]>,
    budget: &Budget,
) -> Result<Cow<'a, [u8]>, &'static str> {
    const BAD: &str = "has a malformed BEAM literal table";
    let Some(chunk) = chunk else {
        return Ok(Cow::Borrowed(&[0; 4]));
    };
    let mut packed = Bytes(chunk);
    let size = packed.word().ok_or(BAD)?;
    if size == 0 {
        if packed.0.len() > MAX_LITERALS {
            return Err("has a BEAM literal table that is too large");
        }
        return Ok(Cow::Borrowed(packed.0));
    }
    if size > MAX_LITERALS {
        return Err("has a BEAM literal table that is too large");
    }
    budget.spend(size + packed.0.len()).ok_or(SPENT)?;
    let mut bytes = vec![0; size + 1];
    let mut inflater = Decompress::new(true);
    let status = inflater
        .decompress(packed.0, &mut bytes, FlushDecompress::Finish)
        .map_err(|_| BAD)?;
    if status != Status::StreamEnd
        || inflater.total_out() != size as u64
        || inflater.total_in() != packed.0.len() as u64
    {
        return Err(BAD);
    }
    bytes.truncate(size);
    Ok(Cow::Owned(bytes))
}
