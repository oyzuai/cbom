//! Android's form of Java classes: one file with all of them, whose code works on
//! registers (Dalvik executable format, versions 035 to 041). Each class is put
//! into the form that a class file has, and is then followed like any other.

mod flow;

use super::class::{Class, Code, Member};
use super::flow::{Flow, Source, Value};
use super::{is_of_tink, libraries::has_constants, mapping::Libraries};
use crate::Budget;
use std::{borrow::Cow, collections::BTreeSet};

pub(super) use flow::{follow, ways_past};

/// All types of methods as Java writes them, in bytes. Large apps have a tenth.
const MAX_KINDS: usize = 64 << 20;
const MANY: &str = "has more types of methods than can be kept";
/// The lines of one method. No real one has a tenth of that.
const MAX_LINES: usize = 1 << 18;
/// No name that means anything here is longer.
const MAX_TEXT: usize = 200;
/// Of names with letters that Android writes in its own way, which need a copy.
const MAX_OTHER: usize = 1 << 16;
const NONE: u32 = u32::MAX;
const HEADER: usize = 0x70;

/// Whether the bytes begin like one of these files.
pub(in crate::crypto) fn is_dex(bytes: &[u8]) -> bool {
    bytes.starts_with(b"dex\n")
}

/// Reads little-endian values; `None` once the bytes run out.
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8], at: usize) -> Self {
        Self { bytes, at }
    }

    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let taken = self.bytes.get(self.at..self.at.checked_add(count)?)?;
        self.at += count;
        Some(taken)
    }

    fn u1(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    fn u2(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.take(2)?.try_into().ok()?))
    }

    fn u4(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    fn size(&mut self) -> Option<usize> {
        usize::try_from(self.u4()?).ok()
    }

    /// A number in as few bytes as it needs, and how many bits those have.
    fn leb(&mut self) -> Option<(u32, u32)> {
        let (mut number, mut bits) = (0, 0);
        loop {
            let byte = self.u1()?;
            number |= u32::from(byte & 0x7f) << bits;
            bits += 7;
            if byte & 0x80 == 0 {
                return Some((number, bits));
            }
            if bits >= 35 {
                return None;
            }
        }
    }

    fn uleb(&mut self) -> Option<u32> {
        Some(self.leb()?.0)
    }

    fn sleb(&mut self) -> Option<i32> {
        let (number, bits) = self.leb()?;
        let unused = 32_u32.saturating_sub(bits);
        Some((number << unused) as i32 >> unused)
    }
}

/// A list in the file: how many entries, and where they start.
#[derive(Clone, Copy)]
struct List {
    count: usize,
    at: usize,
}

/// Text as Android writes it: a letter of more than two bytes in UTF-16 is two
/// halves of three bytes each, and a zero takes two bytes.
fn decode(bytes: &[u8]) -> String {
    let mut units = Vec::with_capacity(bytes.len());
    let mut rest = bytes;
    while let Some(first) = rest.first() {
        let more = |at: usize| match rest.get(at) {
            Some(byte) if byte & 0xc0 == 0x80 => Some(u16::from(byte & 0x3f)),
            _ => None,
        };
        let first = u16::from(*first);
        let (unit, size) = match (first, more(1), more(2)) {
            (0..=0x7f, ..) => (first, 1),
            (0xc0..=0xdf, Some(second), _) => ((first & 0x1f) << 6 | second, 2),
            (0xe0..=0xef, Some(second), Some(third)) => {
                ((first & 0xf) << 12 | second << 6 | third, 3)
            }
            _ => (0xfffd, 1),
        };
        units.push(unit);
        rest = &rest[size..];
    }
    String::from_utf16_lossy(&units)
}

/// The lists that all classes of a file share.
pub(super) struct Tables<'a> {
    bytes: &'a [u8],
    budget: &'a Budget,
    texts: Vec<Option<Cow<'a, str>>>,
    /// By the number of their text.
    types: Vec<u32>,
    /// The types of methods as Java writes them: `(ILjava/lang/String;)V`.
    kinds: Vec<String>,
    fields: List,
    methods: List,
    classes: List,
    sites: List,
    handles: List,
}

/// Why a file can't be read, where it is none that is damaged.
pub(super) const SEVERAL: &str = "is several Android files in one, which is not read yet";

impl<'a> Tables<'a> {
    pub(super) fn read(bytes: &'a [u8], budget: &'a Budget) -> Result<Self, Option<&'static str>> {
        let head = |at: usize| Reader::new(bytes, at).size().ok_or(None);
        // Since version 041 a file can go on behind this one with the next.
        if head(0x24)? > HEADER && (head(0x70)? != head(0x20)? || head(0x74)? != 0) {
            return Err(Some(SEVERAL));
        }
        if head(0x20)? != bytes.len() {
            return Err(Some("does not end where it says it does"));
        }
        let mut why = None;
        Self::lists(bytes, budget, &mut why).ok_or(why)
    }

    fn lists(bytes: &'a [u8], budget: &'a Budget, why: &mut Option<&'static str>) -> Option<Self> {
        let mut reader = Reader::new(bytes, 0x28);
        if reader.u4()? != 0x1234_5678 {
            return None;
        }
        let none = List { count: 0, at: 0 };
        let list = |at: usize, size: usize| {
            let mut reader = Reader::new(bytes, at);
            let (count, at) = (reader.size()?, reader.size()?);
            let end = at.checked_add(count.checked_mul(size)?)?;
            (count == 0 || end <= bytes.len()).then_some(List { count, at })
        };
        let mut tables = Self {
            bytes,
            budget,
            texts: Vec::new(),
            types: Vec::new(),
            kinds: Vec::new(),
            fields: list(0x50, 8)?,
            methods: list(0x58, 8)?,
            classes: list(0x60, 32)?,
            sites: none,
            handles: none,
        };
        let texts = list(0x38, 4)?;
        for index in 0..texts.count {
            let at = Reader::new(bytes, texts.at + 4 * index).size()?;
            let mut reader = Reader::new(bytes, at);
            reader.uleb()?;
            let text = bytes.get(reader.at..)?;
            let mut length = 0;
            // Many can be the same long one.
            for part in text.chunks(256) {
                budget.spend(1 + part.len() / 4)?;
                if part.contains(&0) {
                    length += part.iter().take_while(|byte| **byte != 0).count();
                    break;
                }
                length += part.len();
            }
            let text = &text[..length];
            tables.texts.push(match std::str::from_utf8(text) {
                Ok(text) => Some(text.into()),
                Err(_) if length > MAX_OTHER => None,
                Err(_) => {
                    budget.spend(32 * length)?;
                    Some(decode(text).into())
                }
            });
        }
        let types = list(0x40, 4)?;
        let mut reader = Reader::new(bytes, types.at);
        for _ in 0..types.count {
            tables.types.push(reader.u4()?);
        }
        let kinds = list(0x48, 12)?;
        let mut kept = 0;
        for index in 0..kinds.count {
            let mut reader = Reader::new(bytes, kinds.at + 12 * index);
            reader.u4()?;
            let back = tables.descriptor(reader.u4()?)?;
            let mut kind = String::from("(");
            for of in tables.type_list(reader.u4()?)? {
                let one = tables.descriptor(of.into())?;
                kept += one.len();
                if kept > MAX_KINDS {
                    *why = Some(MANY);
                    return None;
                }
                kind.push_str(one);
            }
            kept += back.len() + 32;
            if kept > MAX_KINDS {
                *why = Some(MANY);
                return None;
            }
            kind.push(')');
            kind.push_str(back);
            tables.kinds.push(kind);
        }
        tables.map()?;
        Some(tables)
    }

    /// The number of the mapping file that belongs to it, which the shrinker
    /// writes into each file among other things it says of itself.
    pub(super) fn ids(&'a self) -> Vec<&'a str> {
        let texts = self.texts.iter().flatten();
        let own = texts.filter(|text| text.starts_with("~~R8{") && text.len() < 4096);
        own.filter_map(|text| {
            let (_, id) = text.split_once("\"pg-map-id\":\"")?;
            Some(id.split_once('"')?.0)
        })
        .take(16)
        .collect()
    }

    /// The names of all classes, without what is in them.
    pub(super) fn names(&'a self) -> Option<Vec<&'a str>> {
        let mut names = Vec::new();
        for index in 0..self.classes.count {
            let mut entry = self.entry(self.classes, u32::try_from(index).ok()?, 32)?;
            names.push(self.class(entry.u4()?)?);
        }
        Some(names)
    }

    /// Two of the lists are only named in the list of lists.
    fn map(&mut self) -> Option<()> {
        let mut reader = Reader::new(self.bytes, Reader::new(self.bytes, 0x34).size()?);
        for _ in 0..reader.u4()? {
            self.budget.spend(1)?;
            let what = reader.u2()?;
            reader.u2()?;
            let (count, at) = (reader.size()?, reader.size()?);
            match what {
                7 => self.sites = List { count, at },
                8 => self.handles = List { count, at },
                _ => {}
            }
        }
        Some(())
    }

    /// Any number of things can have the same long text, so each time it is
    /// asked for counts as work.
    fn text(&'a self, index: u32) -> Option<&'a str> {
        let text = self.text_of(index)?;
        Some(text)
    }

    fn text_of(&self, index: u32) -> Option<&str> {
        let text = self.texts.get(usize::try_from(index).ok()?)?.as_deref()?;
        self.budget.spend(1 + text.len() / 4)?;
        Some(text)
    }

    /// `Ljava/lang/String;`, `[I`
    fn descriptor(&'a self, index: u32) -> Option<&'a str> {
        self.text(*self.types.get(usize::try_from(index).ok()?)?)
    }

    /// The name of a class as class files have it: `java/lang/String`. An array
    /// goes by its whole type.
    fn class(&'a self, index: u32) -> Option<&'a str> {
        let whole = self.descriptor(index)?;
        let name = whole.strip_prefix('L');
        Some(
            name.and_then(|name| name.strip_suffix(';'))
                .unwrap_or(whole),
        )
    }

    fn type_list(&self, at: u32) -> Option<Vec<u16>> {
        let mut found = Vec::new();
        if at != 0 {
            let mut reader = Reader::new(self.bytes, usize::try_from(at).ok()?);
            for _ in 0..reader.u4()? {
                self.budget.spend(1)?;
                found.push(reader.u2()?);
            }
        }
        Some(found)
    }

    fn entry(&self, list: List, index: u32, size: usize) -> Option<Reader<'a>> {
        let index = usize::try_from(index).ok()?;
        let at = list.at.checked_add(index.checked_mul(size)?)?;
        (index < list.count).then(|| Reader::new(self.bytes, at))
    }

    /// The class, name and type of a field.
    fn field(&'a self, index: u32) -> Option<(&'a str, &'a str, &'a str)> {
        let mut entry = self.entry(self.fields, index, 8)?;
        let (class, kind) = (entry.u2()?, entry.u2()?);
        let name = self.text(entry.u4()?)?;
        Some((
            self.class(class.into())?,
            name,
            self.descriptor(kind.into())?,
        ))
    }

    /// The same for a method.
    fn method(&'a self, index: u32) -> Option<(&'a str, &'a str, &'a str)> {
        let mut entry = self.entry(self.methods, index, 8)?;
        let (class, kind) = (entry.u2()?, entry.u2()?);
        let name = self.text(entry.u4()?)?;
        Some((self.class(class.into())?, name, self.kind(kind)?))
    }

    fn kind(&'a self, index: u16) -> Option<&'a str> {
        let kind = self.kinds.get(usize::from(index))?;
        self.budget.spend(1 + kind.len() / 4)?;
        Some(kind)
    }

    /// The name and type of a call that is only bound when it runs.
    fn site(&'a self, index: u32) -> Option<(&'a str, &'a str)> {
        let at = self.entry(self.sites, index, 4)?.size()?;
        let mut reader = Reader::new(self.bytes, at);
        let count = reader.uleb()?;
        if count < 3 {
            return None;
        }
        let values = [
            self.value(&mut reader, 0)?,
            self.value(&mut reader, 0)?,
            self.value(&mut reader, 0)?,
        ];
        match values {
            [_, Constant::Text(name), Constant::Kind(kind)] => Some((name, self.kind(kind)?)),
            _ => None,
        }
    }

    /// One value in the form that lists of constants have.
    fn value(&'a self, reader: &mut Reader<'a>, depth: usize) -> Option<Constant<'a>> {
        self.budget.spend(1)?;
        let head = reader.u1()?;
        let (what, extra) = (head & 0x1f, usize::from(head >> 5));
        let mut number = |count: usize| {
            let bytes = reader.take(count)?.iter().rev();
            Some(bytes.fold(0_u64, |all, byte| all << 8 | u64::from(*byte)))
        };
        Some(match what {
            0x00 | 0x02..=0x04 | 0x06 | 0x10 | 0x11 | 0x16 | 0x18..=0x1b => {
                number(extra + 1)?;
                Constant::Other
            }
            0x15 => Constant::Kind(u16::try_from(number(extra + 1)?).ok()?),
            0x17 => {
                let text = u32::try_from(number(extra + 1)?).ok()?;
                self.text(text).map_or(Constant::Other, Constant::Text)
            }
            // An array, which only annotations have.
            0x1c if depth < 8 => {
                for _ in 0..reader.uleb()? {
                    self.value(reader, depth + 1)?;
                }
                Constant::Other
            }
            0x1d if depth < 8 => {
                reader.uleb()?;
                for _ in 0..reader.uleb()? {
                    reader.uleb()?;
                    self.value(reader, depth + 1)?;
                }
                Constant::Other
            }
            0x1e => Constant::Nothing,
            0x1f => Constant::Other,
            _ => return None,
        })
    }

    /// Methods and fields that are passed on as values.
    pub(super) fn handles(&'a self) -> Option<Vec<(&'a str, &'a str, &'a str)>> {
        let mut found = Vec::new();
        for index in 0..self.handles.count {
            let mut entry = self.entry(self.handles, u32::try_from(index).ok()?, 8)?;
            let what = entry.u2()?;
            entry.u2()?;
            // The first four are fields.
            if what > 3 {
                found.push(self.method(entry.u2()?.into())?);
            }
        }
        Some(found)
    }

    pub(super) fn count(&self) -> usize {
        self.classes.count
    }

    /// One class with its methods, and what its fields are at the start.
    pub(super) fn read_class(&'a self, index: usize) -> Option<(Class<'a>, Vec<Start<'a>>)> {
        let mut entry = self.entry(self.classes, u32::try_from(index).ok()?, 32)?;
        let name = self.class(entry.u4()?)?;
        entry.u4()?;
        let mut above = Vec::new();
        let over = entry.u4()?;
        if over != NONE {
            above.push(self.class(over)?);
        }
        for interface in self.type_list(entry.u4()?)? {
            above.push(self.class(interface.into())?);
        }
        let file = entry.u4()?;
        entry.u4()?;
        let (data, values) = (entry.size()?, entry.size()?);
        let mut class = Class::outside(self.budget);
        class.name = name;
        class.above = above;
        class.named.source = self.source(name, file);
        let mut starts = Vec::new();
        if data == 0 {
            return Some((class, starts));
        }
        let mut reader = Reader::new(self.bytes, data);
        let mut counts = [0; 4];
        for count in &mut counts {
            *count = reader.uleb()?;
        }
        let mut statics = Vec::new();
        for (list, count) in counts[..2].iter().enumerate() {
            let mut index = 0_u32;
            for _ in 0..*count {
                index = index.checked_add(reader.uleb()?)?;
                let flags = reader.uleb()? as u16;
                let (_, name, kind) = self.field(index)?;
                if list == 0 {
                    statics.push((name, kind));
                }
                class.fields.push(Member {
                    flags,
                    name,
                    kind,
                    code: None,
                });
            }
        }
        for count in &counts[2..] {
            let mut index = 0_u32;
            for _ in 0..*count {
                index = index.checked_add(reader.uleb()?)?;
                let flags = reader.uleb()? as u16;
                let (_, name, kind) = self.method(index)?;
                let code = match usize::try_from(reader.uleb()?).ok()? {
                    0 => None,
                    // The rest is read when the code is followed. Many methods can
                    // have the same code, so nothing of it is kept before.
                    at => Some(Code {
                        bytes: self.bytes.get(at..)?,
                        locals: 0,
                        handlers: Vec::new(),
                        lines: Vec::new(),
                    }),
                };
                class.methods.push(Member {
                    flags,
                    name,
                    kind,
                    code,
                });
            }
        }
        if values != 0 {
            let mut reader = Reader::new(self.bytes, values);
            for (_, (name, kind)) in (0..reader.uleb()?).zip(statics) {
                let value = self.value(&mut reader, 0)?;
                starts.push(Start { name, kind, value });
            }
        }
        Some((class, starts))
    }

    /// The path of the source from its root, unless the name was taken out.
    fn source(&self, class: &str, file: u32) -> Option<String> {
        const ENDS: &[&str] = &[".java", ".kt", ".scala", ".groovy"];
        let file = self.text(file)?;
        if file.len() > 200 || !ENDS.iter().any(|end| file.ends_with(end)) {
            return None;
        }
        Some(match class.rsplit_once('/') {
            Some((folder, _)) if folder.len() < 1000 => format!("{folder}/{file}"),
            _ => file.to_owned(),
        })
    }

    /// The code of a method with its lines.
    pub(super) fn code(&self, code: &Code<'a>) -> Option<Code<'a>> {
        Some(Code {
            bytes: code.bytes,
            locals: 0,
            handlers: Vec::new(),
            lines: self.lines(code.bytes)?,
        })
    }

    /// Where each line of the source starts in this code.
    fn lines(&self, code: &[u8]) -> Option<Vec<(u32, u32)>> {
        let mut lines = Vec::new();
        let at = Reader::new(code, 8).size()?;
        if at == 0 {
            return Some(lines);
        }
        let mut reader = Reader::new(self.bytes, at);
        let mut line = reader.uleb()?;
        for _ in 0..reader.uleb()? {
            self.budget.spend(1)?;
            reader.uleb()?;
        }
        let mut place = 0_u32;
        loop {
            self.budget.spend(1)?;
            match reader.u1()? {
                0 => return Some(lines),
                _ if lines.len() > MAX_LINES => return Some(lines),
                1 => place = place.checked_add(reader.uleb()?)?,
                2 => line = line.wrapping_add_signed(reader.sleb()?),
                what @ (3 | 4) => {
                    for _ in 0..what {
                        reader.uleb()?;
                    }
                }
                5 | 6 | 9 => {
                    reader.uleb()?;
                }
                7 | 8 => {}
                both => {
                    let both = both - 10;
                    place = place.checked_add(u32::from(both / 15))?;
                    line = line.wrapping_add_signed(i32::from(both % 15) - 4);
                    lines.push((place, line));
                }
            }
        }
    }
}

/// What a static field is from the start.
pub(super) struct Start<'a> {
    pub name: &'a str,
    pub kind: &'a str,
    pub value: Constant<'a>,
}

/// The same as what a method would do that puts them there.
pub(super) fn starts<'a>(
    class: &'a str,
    starts: Vec<Start<'a>>,
    names: &mut Names<'a>,
) -> (Member<'a>, Code<'a>, Flow<'a>) {
    let mut flow = Flow::default();
    for start in starts {
        let value = match start.value {
            Constant::Text(text) if text.len() < MAX_TEXT => {
                names.texts.insert(text);
                Source::Text(text)
            }
            Constant::Text(text) => Source::Text(text),
            Constant::Nothing => Source::Nothing,
            Constant::Kind(_) | Constant::Other => Source::Unknown,
        };
        let field = (class, start.name, start.kind);
        flow.fields.insert(field, Value::One(value));
    }
    let method = Member {
        flags: 0x8,
        name: "<clinit>",
        kind: "()V",
        code: None,
    };
    let code = Code {
        bytes: &[],
        locals: 0,
        handlers: Vec::new(),
        lines: Vec::new(),
    };
    (method, code, flow)
}

#[derive(Clone, Copy)]
pub(super) enum Constant<'a> {
    Text(&'a str),
    /// The number of a method's type.
    Kind(u16),
    Nothing,
    Other,
}

/// What the code of a class names, gathered while it is followed.
#[derive(Default)]
pub(super) struct Names<'a> {
    libraries: Option<&'a Libraries<'a>>,
    pub texts: BTreeSet<&'a str>,
    pub classes: BTreeSet<&'a str>,
    pub constants: BTreeSet<(&'a str, &'a str)>,
}

impl<'a> Names<'a> {
    pub(super) fn new(libraries: Option<&'a Libraries<'a>>) -> Self {
        Self {
            libraries,
            ..Self::default()
        }
    }

    /// Fields whose names say which algorithm is meant.
    fn constant(&mut self, class: &'a str, name: &'a str) {
        let original = self.libraries.and_then(|known| known.class(class));
        let original = original.as_deref().unwrap_or(class);
        if name.len() < MAX_TEXT && (is_of_tink(original) || has_constants(original)) {
            self.constants.insert((class, name));
        }
    }
}
