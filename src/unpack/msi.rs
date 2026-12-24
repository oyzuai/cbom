//! Installers of Windows (msi, msm, msp): compound files with tables, which say where
//! each file of the cabinets goes and what is run on the way. Other compound files
//! give their streams as they are.

use super::{
    cab::{self, Names},
    damaged,
    disk::{u16_at, u32_at, Disk, Pieces},
    ole::{Ole, Stream},
    Out,
};
use std::{
    collections::HashMap,
    fmt::Write,
    io::{self, Read},
};

const MAX_DEPTH: usize = 64;
/// What it costs to read a row.
const ROW: usize = 128;

/// It returns where the file ends.
pub fn read(disk: &dyn Disk, out: &mut dyn Out) -> io::Result<u64> {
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
        names = tables.names(out)?;
        tables.scripts(out)?;
    }
    let expected = !names.is_empty();
    for (name, stream) in others {
        // Title, author and dates of the file itself.
        if name == "\u{5}SummaryInformation" {
            continue;
        }
        let content = Spread::new(&ole, stream)?;
        if cab::is_cab(&content) {
            cab::read(&content, &mut names, out)?;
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
    Ok(ole.end())
}

/// A stream, to be read here and there.
struct Spread<'a> {
    disk: &'a dyn Disk,
    /// Where each run starts in the stream, and where it is.
    runs: Vec<(u64, u64)>,
    size: u64,
}

impl<'a> Spread<'a> {
    fn new(ole: &Ole<'a>, stream: &Stream) -> io::Result<Self> {
        let mut at = 0;
        let mut runs = Vec::new();
        for (place, size) in ole.runs(stream)? {
            runs.push((at, place));
            at += size;
        }
        Ok(Self {
            disk: ole.disk,
            runs,
            size: stream.size.min(at),
        })
    }
}

impl Disk for Spread<'_> {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_at(&self, mut at: u64, mut into: &mut [u8]) -> io::Result<()> {
        let end = at.checked_add(into.len() as u64);
        if end.is_none_or(|end| end > self.size) {
            return Err(damaged());
        }
        while !into.is_empty() {
            let run = self.runs.partition_point(|(start, _)| *start <= at) - 1;
            let (start, place) = self.runs[run];
            let next = self.runs.get(run + 1).map_or(self.size, |next| next.0);
            let count = (next - at).min(into.len() as u64);
            let (now, rest) = into.split_at_mut(count as usize);
            self.disk.read_at(place + at - start, now)?;
            at += count;
            into = rest;
        }
        Ok(())
    }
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
    Number,
    LongNumber,
}

struct Tables<'a> {
    content: HashMap<String, Vec<u8>>,
    strings: Vec<u8>,
    /// Where each of them is, by its number.
    places: Vec<(usize, usize)>,
    /// How many bytes such a number has.
    wide: usize,
    columns: HashMap<&'a str, Vec<(String, Column)>>,
}

type Row<'a> = HashMap<&'a str, Cell<'a>>;

enum Cell<'a> {
    Text(&'a [u8]),
    Number(i64),
}

impl<'a> Tables<'a> {
    fn new(ole: &Ole, tables: &'a [(String, &Stream)], out: &mut dyn Out) -> io::Result<Self> {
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
        let (mut at, mut high) = (0, 0);
        for entry in pool.as_chunks::<4>().0.iter().skip(1) {
            let (size, uses) = (u16_at(entry, 0), u16_at(entry, 2));
            // The first half of a size that needs more than two bytes.
            if size == 0 && uses != 0 && high == 0 {
                high = usize::from(uses) << 16;
                continue;
            }
            let end = at + high + usize::from(size);
            places.push((at, end));
            (at, high) = (end, 0);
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
            ("Number", Column::Number),
            ("Name", Column::Text),
            ("Type", Column::Number),
        ];
        let own = COLUMNS.map(|(name, kind)| (name.to_owned(), kind));
        tables.columns.insert("_Columns", own.to_vec());
        const WANTED: [&str; 5] = ["File", "Component", "Directory", "CustomAction", "Property"];
        let mut columns: HashMap<&str, Vec<_>> = HashMap::new();
        tables.rows("_Columns", out, &mut |row, _| {
            let table = WANTED
                .into_iter()
                .find(|name| name.as_bytes() == text(&row, "Table"));
            if let Some(table) = table {
                let kind = number(&row, "Type");
                let column = match (kind & 0xfff, kind & 0xff) {
                    (0x900, _) => Column::Number,
                    (kind, _) if kind & 0x800 != 0 => Column::Text,
                    (_, 4) => Column::LongNumber,
                    _ => Column::Number,
                };
                let name = String::from_utf8_lossy(text(&row, "Name")).into_owned();
                let columns = columns.entry(table).or_default();
                columns.push((number(&row, "Number"), name, column));
            }
            Ok(())
        })?;
        for (table, mut all) in columns {
            all.sort_by_key(|(number, _, _)| *number);
            let all = all.into_iter().map(|(_, name, kind)| (name, kind));
            tables.columns.insert(table, all.collect());
        }
        Ok(tables)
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
        let size = |column: &Column| match column {
            Column::Text => self.wide,
            Column::Number => 2,
            Column::LongNumber => 4,
        };
        let row: usize = columns.iter().map(|(_, column)| size(column)).sum();
        if row == 0 || content.len() % row != 0 {
            return Err(damaged());
        }
        let count = content.len() / row;
        for index in 0..count {
            out.pay(ROW)?;
            let mut start = 0;
            let mut cells = Row::new();
            for (name, column) in columns {
                let size = size(column);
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
                    Column::Number => Cell::Number(i64::from(value) - 0x8000),
                    Column::LongNumber => Cell::Number(i64::from(value) - 0x8000_0000),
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
