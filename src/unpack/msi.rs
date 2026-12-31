//! Installers of Windows (msi, msm, msp): compound files with tables, which say where
//! each file of the cabinets goes and what is run on the way. Other compound files
//! give their streams as they are.

use super::{
    cab::{self, Names},
    damaged,
    disk::{u16_at, u32_at, Disk, Pieces},
    ole::{Ole, Spread, Stream},
    signature, Out,
};
use std::{
    collections::HashMap,
    fmt::Write,
    io::{self, Read},
};

const MAX_DEPTH: usize = 64;
/// What it costs to read a row.
const ROW: usize = 128;

pub fn read(disk: &dyn Disk, out: &mut dyn Out) -> io::Result<()> {
    out.hold(disk.size() / 64)?;
    let ole = Ole::new(disk, &out.meter())?;
    let mut tables = Vec::new();
    let mut others = Vec::new();
    for stream in &ole.streams {
        out.hold(256)?;
        let name = match &ole.path(stream)[..] {
            [name] => decoded(name),
            // The tables of a change are in a folder. They are given as they are.
            path => {
                let names: Vec<_> = path.iter().map(|name| decoded(name)).collect();
                names.join("/")
            }
        };
        match name.strip_prefix(TABLE) {
            Some(table) => tables.push((table.to_owned(), stream)),
            None => others.push((name, stream)),
        }
    }
    let mut names = Names::new();
    if tables.iter().any(|(name, _)| name == "_StringPool") {
        let tables = Tables::new(&ole, &tables, out)?;
        tables.others(out)?;
        names = tables.names(out)?;
        tables.scripts(out)?;
    } else {
        for (name, stream) in tables {
            let content = Spread::new(&ole, stream)?;
            out.file(&format!("(tables)/{name}"), &mut Pieces::whole(&content));
        }
    }
    let expected = !names.is_empty();
    for (name, stream) in others {
        let content = Spread::new(&ole, stream)?;
        if cab::is_cab(&content) {
            cab::read(&content, &mut names, out)?;
            continue;
        }
        if name == "\u{5}DigitalSignature" {
            signature::file("(signature)/DigitalSignature", &content, false, out)?;
            continue;
        }
        let name = match name.strip_prefix('\u{5}') {
            Some(name) if name.contains("Signature") => format!("(signature)/{name}"),
            Some(name) => name.to_owned(),
            None => name.replacen('.', "/", 1),
        };
        out.file(&name, &mut Pieces::whole(&content));
    }
    if expected {
        for name in names.into_values() {
            out.missed(&name, "is not in this file, but beside it or on a server");
        }
    }
    ole.rest(out)
}

/// What the name of a table begins with once it is decoded.
const TABLE: char = '\u{4840}';

/// Two letters are packed into one, for which others would never be used.
fn decoded(name: &[u16]) -> String {
    const LETTERS: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._";
    let mut units = Vec::new();
    let letter = |index: u16| u16::from(LETTERS[usize::from(index & 0x3f)]);
    for unit in name {
        match unit {
            0x3800..0x4800 => units.extend([letter(unit - 0x3800), letter((unit - 0x3800) >> 6)]),
            0x4800..0x4840 => units.push(letter(unit - 0x4800)),
            _ => units.push(*unit),
        }
    }
    String::from_utf16_lossy(&units)
}

#[derive(Clone, Copy)]
enum Column {
    Text,
    Number { nullable: bool },
    LongNumber { nullable: bool },
}

struct Tables {
    content: HashMap<String, Vec<u8>>,
    strings: Vec<u8>,
    /// Where each of them is, by its number.
    places: Vec<(usize, usize)>,
    /// How many bytes such a number has.
    wide: usize,
    columns: HashMap<String, Vec<(String, Column)>>,
}

type Row<'a> = HashMap<&'a str, Cell<'a>>;

enum Cell<'a> {
    Text(&'a [u8]),
    Number(i64),
}

impl Tables {
    fn new(ole: &Ole, tables: &[(String, &Stream)], out: &mut dyn Out) -> io::Result<Self> {
        let mut content = HashMap::new();
        for (name, stream) in tables {
            out.hold(stream.size.min(ole.disk.size()))?;
            out.pay(stream.size.min(ole.disk.size()) as usize)?;
            let mut bytes = Vec::new();
            ole.open(stream)?.read_to_end(&mut bytes)?;
            content.insert(name.clone(), bytes);
        }
        let pool = content.remove("_StringPool").ok_or_else(damaged)?;
        let strings = content.remove("_StringData").ok_or_else(damaged)?;
        out.hold(4 * pool.len() as u64)?;
        let mut places = vec![(0, 0)];
        let mut at = 0_usize;
        let mut entries = pool.as_chunks::<4>().0.iter().skip(1);
        while let Some(entry) = entries.next() {
            let (size, uses) = (u16_at(entry, 0), u16_at(entry, 2));
            // A size that needs more than two bytes has the next entry for itself.
            let size = match (size, uses) {
                (0, 1..) => u32_at(entries.next().ok_or_else(damaged)?, 0) as usize,
                _ => size.into(),
            };
            let end = at.checked_add(size).ok_or_else(damaged)?;
            places.push((at, end));
            at = end;
        }
        if at > strings.len() {
            return Err(damaged());
        }
        let mut tables = Self {
            wide: if u32_at(&pool, 0) >> 31 == 1 { 3 } else { 2 },
            content,
            strings,
            places,
            columns: HashMap::new(),
        };
        const COLUMNS: [(&str, Column); 4] = [
            ("Table", Column::Text),
            ("Number", Column::Number { nullable: false }),
            ("Name", Column::Text),
            ("Type", Column::Number { nullable: false }),
        ];
        let own = COLUMNS.map(|(name, kind)| (name.to_owned(), kind));
        tables.columns.insert("_Columns".into(), own.to_vec());
        let name = ("Name".to_owned(), Column::Text);
        tables.columns.insert("_Tables".into(), vec![name]);
        let mut columns: HashMap<String, Vec<_>> = HashMap::new();
        let mut unusual = false;
        let parsed = tables.rows("_Columns", out, &mut |row, _| {
            let table = super::text(text(&row, "Table"));
            let kind = number(&row, "Type");
            let position = number(&row, "Number");
            // Even tables with no stream can have definitions. MSI allows 32
            // columns, numbered from one. Only strings have a variable width.
            unusual |= table.is_empty()
                || text(&row, "Name").is_empty()
                || !(1..=32).contains(&position)
                || !(0..0x4000).contains(&kind)
                || kind & 0x100 == 0
                || !matches!(kind & 0xfff, 0x104 | 0x502 | 0x900 | 0xd00..=0xfff);
            // Those that aren't there would only take room.
            if tables.content.contains_key(&table) && !tables.columns.contains_key(&table) {
                let nullable = kind & 0x1000 != 0;
                let column = match (kind & 0xfff, kind & 0xff) {
                    (0x900, _) => Column::Number { nullable },
                    (kind, _) if kind & 0x800 != 0 => Column::Text,
                    (_, 4) => Column::LongNumber { nullable },
                    _ => Column::Number { nullable },
                };
                let name = String::from_utf8_lossy(text(&row, "Name")).into_owned();
                let columns = columns.entry(table).or_default();
                columns.push((position, name, column));
            }
            Ok(())
        });
        for (table, mut all) in columns {
            all.sort_by_key(|(number, _, _)| *number);
            unusual |= all
                .iter()
                .enumerate()
                .any(|(i, (n, _, _))| *n != i as i64 + 1);
            let all = all.into_iter().map(|(_, name, kind)| (name, kind));
            tables.columns.insert(table, all.collect());
        }
        if unusual || parsed.is_err() {
            if let Some(bytes) = tables.content.get("_Columns") {
                out.file("(tables)/_Columns", &mut &bytes[..]);
            }
        }
        parsed?;
        Ok(tables)
    }

    /// Tables whose columns or values are not accounted for.
    fn others(&self, out: &mut dyn Out) -> io::Result<()> {
        let mut others: Vec<_> = self.content.iter().collect();
        others.sort_unstable();
        for (name, content) in others {
            if name == "_Columns" || content.is_empty() {
                continue;
            }
            out.pay(content.len())?;
            if !self.usual(name, content) {
                out.file(&format!("(tables)/{name}"), &mut &content[..]);
            }
        }
        // Behind the last of the texts.
        let end = self.places.last().map_or(0, |(_, end)| *end);
        let rest = self.strings.get(end..).unwrap_or_default();
        if rest.iter().any(|byte| *byte != 0) {
            out.file("(tables)/(behind the end)", &mut &rest[..]);
        }
        Ok(())
    }

    /// Columns are contiguous, so validating them doesn't require copying a
    /// row or expanding repeated references to the same string.
    fn usual(&self, table: &str, content: &[u8]) -> bool {
        let Some(columns) = self.columns.get(table) else {
            return false;
        };
        let row: usize = columns.iter().map(|(_, column)| self.size(*column)).sum();
        if row == 0 || !content.len().is_multiple_of(row) {
            return false;
        }
        let count = content.len() / row;
        let mut rest = content;
        for (name, column) in columns {
            let width = self.size(*column);
            let (values, next) = rest.split_at(count * width);
            rest = next;
            let mut values = values.chunks_exact(width);
            let (Column::Number { nullable } | Column::LongNumber { nullable }) = column else {
                if values.any(|bytes| {
                    let mut reference = [0; 4];
                    reference[..width].copy_from_slice(bytes);
                    u32::from_le_bytes(reference) as usize >= self.places.len()
                }) {
                    return false;
                }
                continue;
            };
            let Some(range) = numeric_range(table, name, width) else {
                return false;
            };
            if values.any(|bytes| {
                let value = match column {
                    Column::LongNumber { .. } => i64::from(u32_at(bytes, 0)) - 0x8000_0000,
                    _ => i64::from(u16_at(bytes, 0)) - 0x8000,
                };
                // All-zero fields represent null.
                if bytes.iter().all(|&byte| byte == 0) {
                    !nullable
                } else {
                    !range.contains(&value)
                }
            }) {
                return false;
            }
        }
        true
    }

    fn size(&self, column: Column) -> usize {
        match column {
            Column::Text => self.wide,
            Column::Number { .. } => 2,
            Column::LongNumber { .. } => 4,
        }
    }

    /// All of the first column come first, then all of the second.
    fn rows(
        &self,
        table: &str,
        out: &mut dyn Out,
        each: &mut dyn FnMut(Row, &mut dyn Out) -> io::Result<()>,
    ) -> io::Result<()> {
        let (Some(content), Some(columns)) = (self.content.get(table), self.columns.get(table))
        else {
            return Ok(());
        };
        let row: usize = columns.iter().map(|(_, column)| self.size(*column)).sum();
        if row == 0 || content.len() % row != 0 {
            return Err(damaged());
        }
        let count = content.len() / row;
        for index in 0..count {
            out.pay(ROW)?;
            let mut start = 0;
            let mut cells = Row::new();
            for (name, column) in columns {
                let size = self.size(*column);
                let mut value = [0; 4];
                let at = start * count + index * size;
                value[..size].copy_from_slice(&content[at..at + size]);
                let value = u32::from_le_bytes(value);
                start += size;
                let cell = match column {
                    Column::Text => {
                        let place = self.places.get(value as usize).ok_or_else(damaged)?;
                        // Many can name the same text, and whoever gets it may keep it.
                        out.pay(place.1 - place.0)?;
                        out.hold((place.1 - place.0) as u64 + 64)?;
                        Cell::Text(&self.strings[place.0..place.1])
                    }
                    Column::Number { .. } => Cell::Number(i64::from(value) - 0x8000),
                    Column::LongNumber { .. } => Cell::Number(i64::from(value) - 0x8000_0000),
                };
                cells.insert(name, cell);
            }
            each(cells, out)?;
        }
        Ok(())
    }

    /// Where each file goes, by its name in the cabinets.
    fn names(&self, out: &mut dyn Out) -> io::Result<Names> {
        let mut folders: HashMap<Vec<u8>, (Vec<u8>, String)> = HashMap::new();
        self.rows("Directory", out, &mut |row, _| {
            let name = text(&row, "DefaultDir");
            // Where it goes, and where it comes from if that is another place.
            let name = name.split(|byte| *byte == b':').next().unwrap_or_default();
            let parent = text(&row, "Directory_Parent").to_vec();
            folders.insert(text(&row, "Directory").to_vec(), (parent, long(name)));
            Ok(())
        })?;
        let mut parts: HashMap<Vec<u8>, String> = HashMap::new();
        self.rows("Component", out, &mut |row, out| {
            let mut folder = text(&row, "Directory_");
            let mut path = Vec::new();
            while let Some((parent, name)) = folders.get(folder) {
                out.pay(ROW)?;
                if path.len() >= MAX_DEPTH {
                    return Err(damaged());
                }
                let is_top = parent.is_empty() || parent == folder;
                // What is on top is where the installer itself is.
                if !is_top && name != "." {
                    path.push(&name[..]);
                }
                if is_top {
                    break;
                }
                folder = parent;
            }
            path.reverse();
            out.pay(path.iter().map(|name| name.len()).sum())?;
            let path = path.join("/");
            out.hold(path.len() as u64 + 64)?;
            parts.insert(text(&row, "Component").to_vec(), path);
            Ok(())
        })?;
        let mut names = Names::new();
        self.rows("File", out, &mut |row, out| {
            let name = long(text(&row, "FileName"));
            let path = match parts.get(text(&row, "Component_")) {
                Some(path) if !path.is_empty() => format!("{path}/{name}"),
                _ => name,
            };
            out.hold(path.len() as u64 + 128)?;
            let key = String::from_utf8_lossy(text(&row, "File")).into_owned();
            names.insert(key, path);
            Ok(())
        })?;
        Ok(names)
    }

    /// Scripts that are in the tables, and everything else that is written in them.
    fn scripts(&self, out: &mut dyn Out) -> io::Result<()> {
        let mut values: HashMap<Vec<u8>, Vec<u8>> = HashMap::new();
        self.rows("Property", out, &mut |row, _| {
            let (name, value) = (text(&row, "Property"), text(&row, "Value"));
            values.insert(name.to_vec(), value.to_vec());
            Ok(())
        })?;
        self.rows("CustomAction", out, &mut |row, out| {
            let source = text(&row, "Source");
            let (script, kind) = match number(&row, "Type") & 0x3f {
                37 => (text(&row, "Target"), "js"),
                38 => (text(&row, "Target"), "vbs"),
                53 => (values.get(source).map_or(&[][..], |value| value), "js"),
                54 => (values.get(source).map_or(&[][..], |value| value), "vbs"),
                _ => return Ok(()),
            };
            let name = String::from_utf8_lossy(text(&row, "Action")).into_owned();
            out.file(&format!("(scripts)/{name}.{kind}"), &mut &script[..]);
            Ok(())
        })?;
        out.hold(2 * self.strings.len() as u64)?;
        let mut all = String::new();
        for (start, end) in &self.places {
            let text = super::text(&self.strings[*start..*end]);
            if !text.is_empty() {
                writeln!(all, "{text}").expect("it is written to memory");
            }
        }
        out.file("(tables).txt", &mut all.as_bytes());
        Ok(())
    }
}

/// Integer fields of the Windows Installer tables. A custom table or
/// unfamiliar column has no known range, so its bytes go to the file reader.
fn numeric_range(table: &str, column: &str, width: usize) -> Option<std::ops::RangeInclusive<i64>> {
    Some(match (table, column, width) {
        ("File", "FileSize", 4) => 0..=0x7fff_ffff,
        ("File", "Sequence", 2 | 4) | ("Media", "LastSequence", 2 | 4) => 0..=0x7fff_ffff,
        ("Media", "DiskId", 2) => 1..=0x7fff,
        ("File", "Attributes", 2) => 0..=0x7fff,
        ("Component", "Attributes", 2) => 0..=0x7ff,
        ("Feature", "Attributes", 2) => 0..=0x3f,
        ("Feature", "Display" | "Level", 2) => 0..=0x7fff,
        ("CustomAction", "Type", 2) => 0..=0x7fff,
        ("CustomAction", "ExtendedType", 4) => 0..=1,
        ("MsiFileHash", "Options", 2) => 0..=0,
        ("MsiFileHash", "HashPart1" | "HashPart2" | "HashPart3" | "HashPart4", 4) => {
            -0x7fff_ffff..=0x7fff_ffff
        }
        ("Registry" | "RemoveRegistry" | "RegLocator", "Root", 2) => -1..=3,
        (
            "AdminUISequence"
            | "AdminExecuteSequence"
            | "InstallUISequence"
            | "InstallExecuteSequence"
            | "AdvtExecuteSequence",
            "Sequence",
            2,
        ) => -4..=0x7fff,
        _ => return None,
    })
}

fn text<'a>(row: &Row<'a>, column: &str) -> &'a [u8] {
    match row.get(column) {
        Some(Cell::Text(text)) => text,
        _ => &[],
    }
}

fn number(row: &Row, column: &str) -> i64 {
    match row.get(column) {
        Some(Cell::Number(number)) => *number,
        _ => 0,
    }
}

/// The long one of two names, of which the first is for old programs.
fn long(name: &[u8]) -> String {
    let name = name.rsplit(|byte| *byte == b'|').next().unwrap_or_default();
    super::text(name).replace(['/', '\\'], "_")
}
