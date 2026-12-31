//! TOML 1.0. Read a document to its end before using any assignment in it.

use super::meaning::{lists_packages, Reader, SettingPath, BROKEN, OPEN, OPEN_NAMED, TOO_MUCH};
use crate::Budget;
use std::{borrow::Cow, collections::BTreeMap};

const MAX_TEXT: usize = 4 << 20;
const MAX_ITEMS: usize = 1 << 16;
const MAX_DEPTH: usize = 64;

type Read<T> = Result<T, &'static str>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Made {
    Implicit,
    Dotted,
    Header,
}

enum Node<'a> {
    Table(usize, Made),
    Tables(Vec<usize>),
    Value(Value<'a>, u32),
}

enum Value<'a> {
    Scalar(Cow<'a, str>),
    Array(Vec<Value<'a>>),
    Inline(usize),
}

#[derive(Default)]
struct Table<'a> {
    depth: usize,
    entries: BTreeMap<String, Node<'a>>,
}

struct Toml<'a, 'b> {
    rest: &'a str,
    line: u32,
    items: usize,
    budget: &'b Budget,
    tables: Vec<Table<'a>>,
}

pub(super) fn read(reader: &mut Reader, text: &str) {
    if text.len() > MAX_TEXT || reader.file.budget.spend(3 * text.len()).is_none() {
        return reader.missed("", 1, TOO_MUCH);
    }
    // CRLF is normalized before this reader is called. Escapes are checked by
    // the string reader and may represent characters forbidden in the source.
    if text.bytes().any(|b| matches!(b, 0..=8 | 11..=31 | 127)) {
        return reader.missed("", 1, BROKEN);
    }
    let mut toml = Toml {
        rest: text,
        line: 1,
        items: 0,
        budget: reader.file.budget,
        tables: vec![Table::default()],
    };
    match toml.document() {
        Ok(()) => {
            if reader.is_project() {
                toml.leave_packages(reader.file.name(), 0, &mut Vec::new());
            }
            toml.report(reader, 0, SettingPath::default());
        }
        Err(why) => reader.missed("", toml.line, why),
    }
}

impl<'a> Toml<'a, '_> {
    fn document(&mut self) -> Read<()> {
        let mut table = 0;
        self.layout();
        while !self.rest.is_empty() {
            if self.take('[') {
                let array = self.take('[');
                let (parent, name) = self.key(0, Made::Implicit)?;
                self.expect(']')?;
                if array {
                    self.expect(']')?;
                    table = self.array_table(parent, name)?;
                } else {
                    table = self.child(parent, name, Made::Header)?;
                }
            } else {
                self.assignment(table)?;
            }
            self.space();
            self.comment();
            if !self.rest.is_empty() {
                self.expect('\n')?;
            }
            self.layout();
        }
        Ok(())
    }

    fn assignment(&mut self, table: usize) -> Read<()> {
        let line = self.line;
        let (table, name) = self.key(table, Made::Dotted)?;
        self.expect('=')?;
        let value = self.value(self.tables[table].depth + 1)?;
        match self.tables[table].entries.entry(name) {
            std::collections::btree_map::Entry::Vacant(slot) => {
                slot.insert(Node::Value(value, line));
                Ok(())
            }
            std::collections::btree_map::Entry::Occupied(_) => Err(BROKEN),
        }
    }

    fn key(&mut self, mut table: usize, made: Made) -> Read<(usize, String)> {
        loop {
            self.space();
            let name = match self.rest.as_bytes().first() {
                Some(b'"' | b'\'') => self.string(false)?,
                _ => {
                    let end = self
                        .rest
                        .find(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
                        .unwrap_or(self.rest.len());
                    if end == 0 {
                        return Err(BROKEN);
                    }
                    if end > super::super::MAX_NAME {
                        return Err(TOO_MUCH);
                    }
                    let name = &self.rest[..end];
                    self.rest = &self.rest[end..];
                    name.to_owned()
                }
            };
            if name.len() > super::super::MAX_NAME {
                return Err(TOO_MUCH);
            }
            self.item(64 + 16 * name.len())?;
            let name = super::super::name(&name);
            self.space();
            if !self.take('.') {
                return Ok((table, name));
            }
            table = self.child(table, name, made)?;
        }
    }

    fn child(&mut self, parent: usize, name: String, made: Made) -> Read<usize> {
        if let Some(node) = self.tables[parent].entries.get_mut(&name) {
            return match (node, made) {
                (Node::Table(id, _), Made::Implicit) => Ok(*id),
                (Node::Table(id, Made::Dotted), Made::Dotted) => Ok(*id),
                (Node::Table(id, status @ Made::Implicit), Made::Header | Made::Dotted) => {
                    *status = made;
                    Ok(*id)
                }
                (Node::Tables(ids), Made::Implicit) => ids.last().copied().ok_or(BROKEN),
                _ => Err(BROKEN),
            };
        }
        let id = self.table(self.tables[parent].depth + 1)?;
        self.tables[parent]
            .entries
            .insert(name, Node::Table(id, made));
        Ok(id)
    }

    fn array_table(&mut self, parent: usize, name: String) -> Read<usize> {
        let id = self.table(self.tables[parent].depth + 1)?;
        let node = self.tables[parent]
            .entries
            .entry(name)
            .or_insert_with(|| Node::Tables(Vec::new()));
        match node {
            Node::Tables(tables) => {
                tables.push(id);
                Ok(id)
            }
            _ => Err(BROKEN),
        }
    }

    fn table(&mut self, depth: usize) -> Read<usize> {
        if depth > MAX_DEPTH {
            return Err(TOO_MUCH);
        }
        let id = self.tables.len();
        self.tables.push(Table {
            depth,
            entries: BTreeMap::new(),
        });
        Ok(id)
    }

    fn value(&mut self, depth: usize) -> Read<Value<'a>> {
        if depth > MAX_DEPTH {
            return Err(TOO_MUCH);
        }
        self.item(32)?;
        self.space();
        match self.rest.as_bytes().first() {
            Some(b'"' | b'\'') => self.string(true).map(|value| Value::Scalar(value.into())),
            Some(b'[') => {
                self.take('[');
                let mut values = Vec::new();
                self.layout();
                while !self.take(']') {
                    values.push(self.value(depth + 1)?);
                    self.layout();
                    if self.take(']') {
                        break;
                    }
                    self.expect(',')?;
                    self.layout();
                }
                Ok(Value::Array(values))
            }
            Some(b'{') => {
                self.take('{');
                let id = self.table(depth)?;
                self.space();
                if !self.take('}') {
                    loop {
                        self.assignment(id)?;
                        self.space();
                        if self.take('}') {
                            break;
                        }
                        self.expect(',')?;
                    }
                }
                Ok(Value::Inline(id))
            }
            _ => self.bare().map(|value| Value::Scalar(value.into())),
        }
    }

    fn bare(&mut self) -> Read<&'a str> {
        let end = |text: &str| {
            text.find([' ', '\t', '\n', ',', ']', '}', '#'])
                .unwrap_or(text.len())
        };
        let at = end(self.rest);
        let mut token = &self.rest[..at];
        let mut rest = &self.rest[at..];
        // Date and time may be separated by one space instead of T.
        if date(token) {
            if let Some(time) = rest.strip_prefix(' ') {
                let width = end(time);
                if clock(&time[..width], true) {
                    token = &self.rest[..at + 1 + width];
                    rest = &time[width..];
                }
            }
        }
        if !(matches!(
            token,
            "true" | "false" | "inf" | "+inf" | "-inf" | "nan" | "+nan" | "-nan"
        ) || number(token)
            || date(token)
            || clock(token, false)
            || token
                .split_once(['T', 't', ' '])
                .is_some_and(|(day, time)| date(day) && clock(time, true)))
        {
            return Err(BROKEN);
        }
        self.rest = rest;
        Ok(token)
    }

    fn string(&mut self, allow_multiline: bool) -> Read<String> {
        let quote = self.rest.chars().next().ok_or(BROKEN)?;
        self.take(quote);
        let multiline = allow_multiline
            && self
                .rest
                .starts_with(if quote == '"' { "\"\"" } else { "''" });
        if multiline {
            self.rest = &self.rest[2..];
            self.take('\n');
        }
        let mut value = String::new();
        loop {
            if !allow_multiline && value.len() > super::super::MAX_NAME {
                return Err(TOO_MUCH);
            }
            let c = self.rest.chars().next().ok_or(BROKEN)?;
            self.take(c);
            if c == quote {
                if !multiline {
                    return Ok(value);
                }
                let run = 1 + self
                    .rest
                    .bytes()
                    .take(5)
                    .take_while(|b| *b == quote as u8)
                    .count();
                if run >= 6 {
                    return Err(BROKEN);
                }
                self.rest = &self.rest[run - 1..];
                if run >= 3 {
                    value.extend(std::iter::repeat_n(c, run - 3));
                    return Ok(value);
                }
                value.extend(std::iter::repeat_n(c, run));
            } else if c == '\n' && !multiline {
                return Err(BROKEN);
            } else if c == '\\' && quote == '"' {
                if multiline && self.rest.starts_with([' ', '\t', '\n']) {
                    self.space();
                    self.expect('\n')?;
                    self.whitespace();
                } else {
                    value.push(self.escape()?);
                }
            } else {
                value.push(c);
            }
        }
    }

    fn escape(&mut self) -> Read<char> {
        let c = self.rest.chars().next().ok_or(BROKEN)?;
        self.take(c);
        match c {
            'b' => Ok('\u{8}'),
            't' => Ok('\t'),
            'n' => Ok('\n'),
            'f' => Ok('\u{c}'),
            'r' => Ok('\r'),
            '"' | '\\' => Ok(c),
            'u' | 'U' => {
                let width = if c == 'u' { 4 } else { 8 };
                let code = self
                    .rest
                    .get(..width)
                    .filter(|code| code.bytes().all(|c| c.is_ascii_hexdigit()))
                    .ok_or(BROKEN)?;
                self.rest = &self.rest[width..];
                u32::from_str_radix(code, 16)
                    .ok()
                    .and_then(char::from_u32)
                    .map(|c| match c {
                        // These stand for a variable here, and TOML has none.
                        OPEN | OPEN_NAMED => char::REPLACEMENT_CHARACTER,
                        c => c,
                    })
                    .ok_or(BROKEN)
            }
            _ => Err(BROKEN),
        }
    }

    fn item(&mut self, work: usize) -> Read<()> {
        self.items += 1;
        if self.items > MAX_ITEMS || self.budget.spend(work).is_none() {
            return Err(TOO_MUCH);
        }
        Ok(())
    }

    fn take(&mut self, c: char) -> bool {
        let Some(rest) = self.rest.strip_prefix(c) else {
            return false;
        };
        self.rest = rest;
        self.line += u32::from(c == '\n');
        true
    }

    fn expect(&mut self, c: char) -> Read<()> {
        self.take(c).then_some(()).ok_or(BROKEN)
    }

    fn space(&mut self) {
        self.rest = self.rest.trim_start_matches([' ', '\t']);
    }

    fn whitespace(&mut self) {
        self.space();
        while self.take('\n') {
            self.space();
        }
    }

    fn comment(&mut self) {
        if self.rest.starts_with('#') {
            self.rest = self.rest.find('\n').map_or("", |at| &self.rest[at..]);
        }
    }

    fn layout(&mut self) {
        loop {
            self.whitespace();
            if !self.rest.starts_with('#') {
                break;
            }
            self.comment();
        }
    }

    /// Which version of a package is needed, or where it comes from, as Pipenv
    /// has it. Any table in its file can be a group of them.
    fn is_package(&self, node: &Node) -> bool {
        const KEYS: &[&str] = &[
            "version", "git", "path", "file", "ref", "editable", "extras",
        ];
        match node {
            Node::Value(Value::Scalar(text), _) => text.starts_with(['*', '=', '<', '>', '!', '~']),
            Node::Value(Value::Inline(table), _) | Node::Table(table, _) => {
                let entries = &self.tables[*table].entries;
                KEYS.iter().any(|key| entries.contains_key(*key))
            }
            _ => false,
        }
    }

    /// Takes out what only lists packages. No such place is deeper than this.
    fn leave_packages(&mut self, file: &str, table: usize, path: &mut Vec<String>) {
        const DEPTH: usize = 6;
        let entries = std::mem::take(&mut self.tables[table].entries);
        for (name, node) in entries {
            path.push(name);
            let is_left = lists_packages(file, path.iter().map(String::as_str))
                && (!file.eq_ignore_ascii_case("pipfile") || self.is_package(&node));
            if !is_left {
                if let Node::Table(inner, _) = &node {
                    if path.len() < DEPTH {
                        self.leave_packages(file, *inner, path);
                    }
                }
                let name = path.last().cloned().unwrap_or_default();
                self.tables[table].entries.insert(name, node);
            }
            path.pop();
        }
    }

    fn report(&self, reader: &mut Reader, table: usize, path: SettingPath<'_>) {
        for (name, node) in &self.tables[table].entries {
            match node {
                Node::Table(table, _) => self.report(reader, *table, path.inside(name)),
                Node::Tables(tables) => {
                    for table in tables {
                        self.report(reader, *table, path.inside(name));
                    }
                }
                Node::Value(value, line) => self.report_value(reader, path, name, value, *line),
            }
        }
    }

    fn report_value(
        &self,
        reader: &mut Reader,
        path: SettingPath<'_>,
        name: &str,
        value: &Value<'_>,
        line: u32,
    ) {
        match value {
            Value::Scalar(value) => {
                let is_kept = value.contains(['$', '{'])
                    && reader.password_hash(value, &path.shown(name), line);
                if !is_kept {
                    let said = reader.said;
                    reader.generic(path, name, value, line);
                    reader.unknown_password(said, value, &path.shown(name), line);
                }
            }
            Value::Array(values) => {
                if path.selects_groups(name) {
                    let words: Option<Vec<_>> = values
                        .iter()
                        .map(|value| match value {
                            Value::Scalar(word) => Some(word.as_ref()),
                            _ => None,
                        })
                        .collect();
                    if let Some(words) = words {
                        reader.generic(path, name, &words.join(" "), line);
                        return;
                    }
                }
                for value in values {
                    self.report_value(reader, path, name, value, line);
                }
            }
            Value::Inline(table) => self.report(reader, *table, path.inside(name)),
        }
    }
}

fn digits(text: &str, base: u32) -> bool {
    text.split('_')
        .all(|run| !run.is_empty() && run.chars().all(|c| c.is_digit(base)))
}

fn number(text: &str) -> bool {
    if let Some((base, text)) = [("0x", 16), ("0o", 8), ("0b", 2)]
        .into_iter()
        .find_map(|(start, base)| text.strip_prefix(start).map(|text| (base, text)))
    {
        return digits(text, base) && i64::from_str_radix(&text.replace('_', ""), base).is_ok();
    }
    let unsigned = text.strip_prefix(['+', '-']).unwrap_or(text);
    let (mantissa, exponent) = unsigned
        .split_once(['e', 'E'])
        .map_or((unsigned, None), |(m, e)| (m, Some(e)));
    let (integer, fraction) = mantissa
        .split_once('.')
        .map_or((mantissa, None), |(m, f)| (m, Some(f)));
    if integer.starts_with('0') && integer.len() != 1 || !digits(integer, 10) {
        return false;
    }
    if fraction.is_none() && exponent.is_none() {
        return text.replace('_', "").parse::<i64>().is_ok();
    }
    fraction.is_none_or(|f| digits(f, 10))
        && exponent.is_none_or(|e| digits(e.strip_prefix(['+', '-']).unwrap_or(e), 10))
}

fn decimal(text: &[u8]) -> Option<u16> {
    text.iter().try_fold(0u16, |num, b| {
        b.is_ascii_digit().then(|| 10 * num + u16::from(b - b'0'))
    })
}

fn date(text: &str) -> bool {
    let [y @ .., b'-', m1, m2, b'-', d1, d2] = text.as_bytes() else {
        return false;
    };
    if y.len() != 4 {
        return false;
    }
    let (Some(year), Some(month), Some(day)) =
        (decimal(y), decimal(&[*m1, *m2]), decimal(&[*d1, *d2]))
    else {
        return false;
    };
    let last = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) => {
            29
        }
        2 => 28,
        _ => 0,
    };
    (1..=last).contains(&day)
}

fn clock(text: &str, offset: bool) -> bool {
    let Some([h1, h2, b':', m1, m2, b':', s1, s2]) = text.as_bytes().first_chunk::<8>() else {
        return false;
    };
    if !decimal(&[*h1, *h2]).is_some_and(|h| h < 24)
        || !decimal(&[*m1, *m2]).is_some_and(|m| m < 60)
        || !decimal(&[*s1, *s2]).is_some_and(|s| s <= 60)
    {
        return false;
    }
    let mut rest = &text[8..];
    if let Some(fraction) = rest.strip_prefix('.') {
        let width = fraction.bytes().take_while(u8::is_ascii_digit).count();
        if width == 0 {
            return false;
        }
        rest = &fraction[width..];
    }
    match rest.as_bytes() {
        [] => true,
        [b'Z' | b'z'] => offset,
        [b'+' | b'-', h1, h2, b':', m1, m2] => {
            offset
                && decimal(&[*h1, *h2]).is_some_and(|h| h < 24)
                && decimal(&[*m1, *m2]).is_some_and(|m| m < 60)
        }
        _ => false,
    }
}
