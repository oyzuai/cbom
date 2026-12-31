//! YAML, and JSON, which is a part of it. Only what settings are written in is
//! read. Whatever else there is ends the reading, and that is reported.

use super::{
    meaning::{names_any, Reader, BROKEN, CHOSEN, OPEN, OPEN_NAMED, TOO_MUCH, UNKNOWN},
    template,
    tree::{function, Thing, Tree},
};
use crate::Budget;
use std::collections::BTreeMap;

/// Brackets in brackets, which nobody writes this deep.
const MAX_DEEP: u16 = 200;

enum Stop {
    /// It isn't written as it should be, from this line on.
    Broken(u32),
    TooMuch(u32),
}

type Read<T> = Result<T, Stop>;

/// A key, or an item of a list, that others can be in.
struct Entry {
    indent: usize,
    /// Where items and settings in it go.
    level: usize,
    /// For an item: its own settings, once it has any.
    own: Option<Option<usize>>,
}

#[derive(Clone, Copy, Default)]
struct Properties<'t> {
    function: Option<&'static str>,
    anchor: Option<&'t str>,
    tag: Option<&'t str>,
}

struct CheckedList {
    field: bool,
    line: u32,
    sequence: bool,
    malformed: bool,
    supported_groups: bool,
    items: usize,
    texts: usize,
    saved: Option<Vec<String>>,
    cost: usize,
}

impl CheckedList {
    fn new(field: bool, line: u32, anchored: bool) -> Self {
        Self {
            field,
            line,
            sequence: false,
            malformed: false,
            supported_groups: true,
            items: 0,
            texts: 0,
            saved: anchored.then(Vec::new),
            cost: 0,
        }
    }

    fn text(&mut self, value: &str) {
        self.texts += 1;
        self.supported_groups &= super::tls_groups::envoy_groups_supported(value);
        if let Some(saved) = &mut self.saved {
            self.cost += value.len() + size_of::<String>();
            saved.push(value.trim_end().to_owned());
        }
    }
}

struct Yaml<'t> {
    text: &'t str,
    at: usize,
    line: u32,
    tree: Tree,
    open: Vec<Entry>,
    /// The level of each document, and where its settings begin.
    documents: Vec<(usize, usize)>,
    first_document: Option<usize>,
    /// Lines that a template fills.
    filled: Vec<u32>,
    /// Lines that are neither, which only templates have.
    odd: Vec<u32>,
    lists: BTreeMap<usize, CheckedList>,
    anchors: BTreeMap<&'t str, usize>,
    envoy_scalars: Vec<(usize, u32)>,
    non_text: Vec<(usize, usize)>,
    is_template: bool,
    budget: &'t Budget,
    /// Brackets in brackets.
    deep: u16,
}

pub(super) fn read(reader: &mut Reader, text: &str) {
    let is_template = text.contains("{{") || text.contains("{%");
    let filled;
    let text = match is_template.then(|| template::fill(reader, text, false, None)) {
        Some(Some(text)) => {
            filled = text;
            &filled
        }
        // Texts in JSON can have the same letters in them, without a meaning.
        Some(None) if !text.trim_start().starts_with('{') => {
            return reader.missed("", 1, BROKEN);
        }
        _ => text,
    };
    let is_template = is_template || text.contains([OPEN, OPEN_NAMED]);
    let mut yaml = Yaml::new(reader.file.budget, text, is_template);
    match yaml.all() {
        Ok(()) => {}
        Err(Stop::Broken(line)) => reader.missed("", line, BROKEN),
        Err(Stop::TooMuch(line)) => reader.missed("", line, TOO_MUCH),
    }
    for line in yaml.filled {
        reader.missed("template", line, CHOSEN);
    }
    for line in yaml.odd {
        reader.missed("template", line, UNKNOWN);
    }
    let types = yaml.tree.envoy_types();
    let document = if matches!(
        reader.file.name(),
        "envoy.yaml" | "envoy.yml" | "envoy.json"
    ) {
        yaml.first_document
    } else {
        None
    };
    for (level, list) in yaml.lists {
        if !list.field || !yaml.tree.envoy_field(level, &types, document) {
            continue;
        }
        if list.malformed || !list.sequence || list.items != list.texts {
            if list.malformed || !list.sequence {
                yaml.tree.skip_level(level);
            } else {
                yaml.tree.keep_envoy_group_inventory(level);
            }
            reader.missed_at(
                &yaml.tree.field_location(level),
                list.line,
                "has a TLS list that could not be read completely",
            );
        } else if !list.supported_groups && yaml.tree.keep_envoy_group_inventory(level) {
            reader.missed_at(
                &yaml.tree.field_location(level),
                list.line,
                "names groups that the TLS backend does not recognize",
            );
        }
    }
    for (level, line) in yaml.envoy_scalars {
        if yaml.tree.envoy_field(level, &types, document) {
            yaml.tree.skip_level(level);
            reader.missed_at(
                &yaml.tree.field_location(level),
                line,
                "must be a list of strings in Envoy TLS parameters",
            );
        }
    }
    for (field, item) in yaml.non_text {
        if yaml.tree.envoy_field(field, &types, document) {
            yaml.tree.skip_level(item);
        }
    }
    yaml.tree.documents(&yaml.documents);
    yaml.tree.cloudformation(&yaml.documents);
    yaml.tree.azure(&yaml.documents);
    yaml.tree.pulumi(&yaml.documents, reader.file.path);
    yaml.tree.ansible(&yaml.documents);
    yaml.tree.plan();
    yaml.tree.tell(reader);
}

/// Whether a text that nothing says it of is written like this.
pub(super) fn fits(budget: &Budget, text: &str) -> bool {
    text.contains("{{") || Yaml::new(budget, text, false).all().is_ok()
}

impl<'t> Yaml<'t> {
    fn new(budget: &'t Budget, text: &'t str, is_template: bool) -> Self {
        Self {
            text: text.trim_start_matches('\u{feff}'),
            at: 0,
            line: 1,
            tree: Tree::new(),
            open: Vec::new(),
            documents: Vec::new(),
            first_document: None,
            filled: Vec::new(),
            odd: Vec::new(),
            lists: BTreeMap::new(),
            anchors: BTreeMap::new(),
            envoy_scalars: Vec::new(),
            non_text: Vec::new(),
            is_template,
            budget,
            deep: 0,
        }
    }

    fn rest(&self) -> &'t str {
        &self.text[self.at..]
    }

    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    /// The rest of this line, without its end.
    fn row(&self) -> &'t str {
        let rest = self.rest();
        let end = rest.find('\n').unwrap_or(rest.len());
        rest[..end].trim_end_matches('\r')
    }

    fn next_line(&mut self) {
        match self.rest().find('\n') {
            Some(end) => {
                self.at += end + 1;
                self.line += 1;
            }
            None => self.at = self.text.len(),
        }
    }

    fn broken<T>(&self) -> Read<T> {
        Err(Stop::Broken(self.line))
    }

    fn full<T>(&self, made: Option<T>) -> Read<T> {
        made.ok_or(Stop::TooMuch(self.line))
    }

    fn document(&mut self) -> Read<()> {
        let level = self.tree.thing(0, Thing::default());
        let level = self.full(level)?;
        self.documents.push((level, self.tree.len()));
        self.open.clear();
        self.anchors.clear();
        Ok(())
    }

    fn all(&mut self) -> Read<()> {
        self.document()?;
        while self.at < self.text.len() {
            let row = self.row();
            let trimmed = row.trim_start_matches(' ');
            let indent = row.len() - trimmed.len();
            if is_empty(trimmed) {
                if trimmed.contains(OPEN_NAMED) {
                    self.filled.push(self.line);
                }
                self.next_line();
            } else if row == "---" || row.starts_with("--- ") {
                self.document()?;
                self.at += 3;
                if is_empty(row[3..].trim_start()) {
                    self.next_line();
                } else {
                    let skip = row[3..].len() - row[3..].trim_start().len();
                    self.at += skip;
                    self.content(3 + skip)?;
                }
            } else if row == "..." || indent == 0 && row.starts_with('%') {
                self.next_line();
            } else if trimmed.starts_with('\t') {
                return self.broken();
            } else {
                self.at += indent;
                self.content(indent)?;
            }
        }
        Ok(())
    }

    /// What begins at this column, to the end of its line or value.
    fn content(&mut self, mut column: usize) -> Read<()> {
        let document = self.documents.last().expect("one was begun").0;
        self.first_document.get_or_insert(document);
        while self.row() == "-" || self.row().starts_with("- ") {
            while self
                .open
                .last()
                .is_some_and(|top| top.indent > column || top.indent == column && top.own.is_some())
            {
                self.open.pop();
            }
            let level = self.level()?;
            if let Some(list) = self.lists.get_mut(&level) {
                list.sequence = true;
                list.items += 1;
            }
            self.open.push(Entry {
                indent: column,
                level,
                own: Some(None),
            });
            let row = self.row();
            let skip = 1 + (row.len() - 1 - row[1..].trim_start_matches(' ').len());
            self.at += skip;
            column += skip;
            if is_empty(self.row()) {
                self.next_line();
                return Ok(());
            }
        }
        let properties = self.properties()?;
        let start = self.at;
        if self.row().starts_with("? ") {
            return self.broken();
        }
        if let Some(key) = self.key()? {
            while self.open.last().is_some_and(|top| top.indent >= column) {
                self.open.pop();
            }
            let level = self.level()?;
            return self.value(level, Some(&key), column, Properties::default());
        }
        self.at = start;
        let item = self.open.last().filter(|top| top.own.is_some());
        match item.map(|item| (item.level, item.indent)) {
            Some((level, indent)) if indent < column => self.value(level, None, indent, properties),
            // JSON begins without any name.
            _ if matches!(self.peek(), Some(b'{' | b'[')) && self.open.is_empty() => {
                let level = self.documents.last().expect("one was begun").0;
                self.flow(level, None, properties)?;
                if !is_empty(self.row().trim_start()) {
                    return self.broken();
                }
                self.next_line();
                Ok(())
            }
            // The value of a key in the line before.
            _ if matches!(self.peek(), Some(b'{' | b'[')) && !self.is_template => {
                let above = self.open.last().filter(|top| top.own.is_none());
                let Some(level) = above.filter(|top| top.indent < column).map(|top| top.level)
                else {
                    return self.broken();
                };
                self.flow(level, None, properties)?;
                if !is_empty(self.row().trim_start()) {
                    return self.broken();
                }
                self.next_line();
                Ok(())
            }
            _ if self.is_template => {
                if names_any(self.row()) {
                    self.odd.push(self.line);
                }
                self.next_line();
                Ok(())
            }
            // So is a text.
            _ => {
                let above = self.open.last().filter(|top| top.own.is_none());
                match above.filter(|top| top.indent < column) {
                    Some(&Entry { level, indent, .. }) => {
                        self.value(level, None, indent, properties)
                    }
                    None => self.broken(),
                }
            }
        }
    }

    /// Where settings go that are in the innermost open entry.
    fn level(&mut self) -> Read<usize> {
        let document = self.documents.last().expect("one was begun").0;
        let Some(top) = self.open.last_mut() else {
            return Ok(document);
        };
        match &mut top.own {
            None => Ok(top.level),
            Some(Some(own)) => Ok(*own),
            Some(own) => {
                let made = self.tree.inside(top.level, None);
                if let Some(level) =
                    made.filter(|_| self.lists.get(&top.level).is_some_and(|list| list.field))
                {
                    self.non_text.push((top.level, level));
                }
                *own = made;
                made.ok_or(Stop::TooMuch(self.line))
            }
        }
    }

    /// Goes past anchors and types. A function that makes the value is written
    /// like a type.
    fn properties(&mut self) -> Read<Properties<'t>> {
        let mut properties = Properties::default();
        while matches!(self.peek(), Some(b'&' | b'!')) {
            let row = self.row();
            self.full(self.budget.spend(row.len()))?;
            let end = row
                .find([' ', '\t', ',', '[', ']', '{', '}'])
                .unwrap_or(row.len());
            let token = &row[..end];
            if let Some(anchor) = token.strip_prefix('&').filter(|name| !name.is_empty()) {
                self.anchors.remove(anchor);
                properties.anchor = Some(anchor);
            } else {
                properties.tag = Some(token);
                properties.function = function(token);
            }
            self.at += end;
            self.at += self.row().len() - self.row().trim_start_matches([' ', '\t']).len();
        }
        Ok(properties)
    }

    /// The key that begins here, and goes behind its colon. The place is not
    /// kept if there is none.
    fn key(&mut self) -> Read<Option<String>> {
        let row = self.row();
        if let Some(quote @ (b'"' | b'\'')) = self.peek() {
            let line = self.line;
            let (key, _) = self.quoted(quote)?;
            let after = self.row();
            let spaces = after.len() - after.trim_start_matches(' ').len();
            let after = &after[spaces..];
            if self.line == line && (after == ":" || after.starts_with(": ")) {
                self.at += spaces + 1;
                return Ok(Some(key));
            }
            self.line = line;
            return Ok(None);
        }
        if row.starts_with(['{', '[', '|', '>', '#']) {
            return Ok(None);
        }
        let bytes = row.as_bytes();
        for (at, byte) in bytes.iter().enumerate() {
            match byte {
                b':' if matches!(bytes.get(at + 1), None | Some(b' ' | b'\t')) => {
                    self.at += at + 1;
                    return Ok(Some(row[..at].trim_end().to_owned()));
                }
                b'#' if at > 0 && bytes[at - 1] == b' ' => return Ok(None),
                _ => {}
            }
        }
        Ok(None)
    }

    /// The value behind a key, or of an item. `indent` is that of the key or
    /// the dash: what is further in belongs to it.
    fn value(
        &mut self,
        level: usize,
        key: Option<&str>,
        indent: usize,
        before: Properties<'t>,
    ) -> Read<()> {
        self.at += self.row().len() - self.row().trim_start().len();
        let field = Tree::envoy_list(key);
        let field_line = self.line;
        let after = self.properties()?;
        let properties = Properties {
            function: before.function.or(after.function),
            anchor: after.anchor.or(before.anchor),
            tag: after.tag.or(before.tag),
        };
        let (level, key) = if field || self.lists.get(&level).is_some_and(|list| list.field) {
            (level, key)
        } else {
            self.made(level, key, properties.function)?
        };
        let row = self.row();
        let line = self.line;
        if is_comment(row) {
            // What it has follows in the next lines.
            if let Some(key) = key {
                let made = self.tree.inside(level, Some(key));
                let inner = self.full(made)?;
                self.start_list(inner, field, field_line, properties);
                if self.lists.get(&level).is_some_and(|list| list.field) {
                    self.non_text.push((level, inner));
                }
                self.open.push(Entry {
                    indent,
                    level: inner,
                    own: None,
                });
            }
            self.next_line();
            return Ok(());
        }
        let alias = uncommented(row).trim().strip_prefix('*');
        let quoted = matches!(row.as_bytes()[0], b'"' | b'\'' | b'|' | b'>');
        let (mut value, line, flat) = match row.as_bytes()[0] {
            b'|' | b'>' if is_header(row) => {
                self.next_line();
                let line = self.line;
                (self.block(indent), line, false)
            }
            b'{' | b'[' => {
                self.flow(level, key, properties)?;
                if !is_empty(self.row().trim_start()) {
                    return self.broken();
                }
                self.next_line();
                return Ok(());
            }
            quote @ (b'"' | b'\'') => {
                let start = self.at;
                let (value, flat) = self.quoted(quote)?;
                if is_empty(self.row().trim_start()) {
                    self.next_line();
                    (value, line, flat)
                } else if self.is_template {
                    // The quotes are part of something larger.
                    self.at = start;
                    self.line = line;
                    let value = self.plain(indent);
                    (value, line, false)
                } else {
                    return self.broken();
                }
            }
            // The same as somewhere else in the file, where it is read.
            b'*' => {
                self.next_line();
                (OPEN.to_string(), line, false)
            }
            _ => (self.plain(indent), line, false),
        };
        if field {
            let inner = self.tree.inside(level, key);
            let inner = self.full(inner)?;
            return self.field_value(inner, alias, value, field_line, flat);
        }
        let item = key.is_none()
            && self
                .open
                .last()
                .is_some_and(|item| item.own.is_some() && item.level == level);
        if key.is_none()
            && !item
            && self
                .lists
                .get(&level)
                .is_some_and(|list| list.field && !list.sequence)
        {
            let line = self.lists.remove(&level).map_or(line, |list| list.line);
            return self.field_value(level, alias, value, line, flat);
        }
        let mut line = line;
        let mut level = level;
        if let Some(list) = self.lists.get_mut(&level) {
            let readable = item && envoy_text(&value, quoted, properties.tag);
            if readable {
                let strip = row.starts_with(['|', '>'])
                    && is_header(row)
                    && row
                        .split_whitespace()
                        .next()
                        .is_some_and(|header| header.contains('-'));
                list.text(if strip {
                    value.trim_end_matches('\n')
                } else {
                    &value
                });
                if list.field {
                    value.truncate(value.trim_end().len());
                    line = list.line;
                }
            } else if list.field {
                list.items += usize::from(!item);
                level = self.non_text_item(level)?;
            } else if !item {
                list.items += 1;
            }
        }
        let added = self.tree.add(level, key, value, line, flat);
        self.full(added)
    }

    /// Where the value of a function goes: `a: !Sub b` is `a: {"Fn::Sub": b}`.
    fn made<'k>(
        &mut self,
        level: usize,
        key: Option<&'k str>,
        made: Option<&'static str>,
    ) -> Read<(usize, Option<&'k str>)> {
        match made {
            Some(function) => {
                let inner = self.tree.inside(level, key);
                Ok((self.full(inner)?, Some(function)))
            }
            None => Ok((level, key)),
        }
    }

    /// Lines that are further in than what they belong to.
    fn block(&mut self, indent: usize) -> String {
        let mut lines = Vec::new();
        while self.at < self.text.len() {
            let row = self.row();
            let spaces = row.len() - row.trim_start_matches(' ').len();
            let is_blank = row.trim_matches([' ', '\t', OPEN, OPEN_NAMED]).is_empty();
            if !is_blank && spaces <= indent {
                break;
            }
            lines.push((spaces, is_blank, row));
            self.next_line();
        }
        let written = lines.iter().filter(|(_, is_blank, _)| !is_blank);
        let least = written.map(|(spaces, ..)| *spaces).min().unwrap_or(0);
        let mut out = String::new();
        for (spaces, _, row) in lines {
            out.push_str(&row[least.min(spaces)..]);
            out.push('\n');
        }
        out
    }

    /// Text without quotes, which can go on in lines that are further in.
    fn plain(&mut self, indent: usize) -> String {
        let row = self.row();
        let mut value = uncommented(row).to_owned();
        self.next_line();
        while self.at < self.text.len() {
            let row = self.row();
            let trimmed = row.trim_start_matches(' ');
            let start = (self.at, self.line);
            let goes_on = row.len() - trimmed.len() > indent
                && !is_empty(trimmed)
                && !trimmed.starts_with("- ")
                && {
                    self.at += row.len() - trimmed.len();
                    let is_key = !matches!(self.key(), Ok(None));
                    (self.at, self.line) = start;
                    !is_key
                };
            if !goes_on {
                break;
            }
            value.push(' ');
            value.push_str(uncommented(trimmed));
            self.next_line();
        }
        value
    }

    /// A text in quotes, and whether line ends are written in it as `\n`.
    fn quoted(&mut self, quote: u8) -> Read<(String, bool)> {
        let start = self.line;
        self.at += 1;
        let (mut out, mut flat) = (String::new(), false);
        loop {
            let rest = self.rest();
            let stop = |c: char| c == char::from(quote) || c == '\n' || quote == b'"' && c == '\\';
            let Some(at) = rest.find(stop) else {
                return Err(Stop::Broken(start));
            };
            out.push_str(&rest[..at]);
            self.at += at + 1;
            match rest.as_bytes()[at] {
                b'\n' => {
                    self.line += 1;
                    out.push(' ');
                    let row = self.row();
                    self.at += row.len() - row.trim_start().len();
                }
                b'\\' => {
                    let Some(next) = self.rest().chars().next() else {
                        return Err(Stop::Broken(start));
                    };
                    self.at += next.len_utf8();
                    match next {
                        'n' => {
                            flat = true;
                            out.push('\n');
                        }
                        't' => out.push('\t'),
                        'r' | '0' | 'a' | 'b' | 'e' | 'f' | 'v' => out.push(' '),
                        '\n' => self.line += 1,
                        'x' | 'u' | 'U' => {
                            let length = match next {
                                'x' => 2,
                                'u' => 4,
                                _ => 8,
                            };
                            let digits = self.rest().get(..length);
                            let Some(digits) = digits else {
                                return Err(Stop::Broken(start));
                            };
                            let letter = u32::from_str_radix(digits, 16).ok();
                            let letter = letter.and_then(char::from_u32);
                            // Half of a pair, or a letter that has a meaning here.
                            out.push(letter.filter(|c| !c.is_control()).unwrap_or(' '));
                            self.at += length;
                        }
                        other => out.push(other),
                    }
                }
                _ if quote == b'\'' && self.peek() == Some(b'\'') => {
                    self.at += 1;
                    out.push('\'');
                }
                _ => return Ok((out, flat)),
            }
        }
    }

    /// Goes past spaces, line ends and comments between the parts of a list.
    fn gap(&mut self) {
        loop {
            match self.peek() {
                Some(b'\n') => {
                    self.at += 1;
                    self.line += 1;
                }
                Some(b' ' | b'\t' | b'\r') => self.at += 1,
                Some(b'#') => self.at += self.row().len(),
                _ => return,
            }
        }
    }

    fn start_list(&mut self, level: usize, field: bool, line: u32, properties: Properties<'t>) {
        if field || properties.anchor.is_some() || self.lists.contains_key(&level) {
            let list = self
                .lists
                .entry(level)
                .or_insert_with(|| CheckedList::new(field, line, properties.anchor.is_some()));
            if let Some(anchor) = properties.anchor {
                self.anchors.insert(anchor, level);
                list.saved.get_or_insert_with(Vec::new);
            }
            list.items += usize::from(properties.tag.is_some_and(|tag| tag != "!!seq"));
        }
    }

    fn field_value(
        &mut self,
        level: usize,
        alias: Option<&str>,
        value: String,
        line: u32,
        flat: bool,
    ) -> Read<()> {
        let Some(alias) = alias else {
            self.envoy_scalars.push((level, line));
            let added = self.tree.add(level, None, value, line, flat);
            return self.full(added);
        };
        let mut list = CheckedList::new(true, line, false);
        list.sequence = true;
        list.items = 1;
        if let Some(found) = self
            .anchors
            .get(alias)
            .and_then(|level| self.lists.get(level))
            .filter(|list| list.sequence)
        {
            if let Some(words) = &found.saved {
                self.full(self.budget.spend(found.cost))?;
                list.malformed = found.malformed;
                list.supported_groups = found.supported_groups;
                list.items = found.items;
                list.texts = found.texts;
                for word in words {
                    let added = self.tree.add(level, None, word.clone(), line, false);
                    self.full(added)?;
                }
            }
        }
        if list.items != list.texts && list.texts == 0 {
            let item = self.non_text_item(level)?;
            let added = self.tree.add(item, None, OPEN.to_string(), line, false);
            self.full(added)?;
        }
        self.lists.insert(level, list);
        Ok(())
    }

    fn non_text_item(&mut self, field: usize) -> Read<usize> {
        let item = self.tree.inside(field, None);
        let item = self.full(item)?;
        self.non_text.push((field, item));
        Ok(item)
    }

    /// `[a, b]` or `{a: b}` as the value of a key or an item.
    fn flow(&mut self, level: usize, key: Option<&str>, properties: Properties<'t>) -> Read<()> {
        let is_list = self.peek() == Some(b'[');
        let deferred = key.is_none() && self.lists.get(&level).is_some_and(|list| !list.sequence);
        self.deep += 1;
        if self.deep > MAX_DEEP {
            return Err(Stop::TooMuch(self.line));
        }
        // A document itself has no name, and what is in it is right in it.
        let inner = match key {
            None if deferred => Some(level),
            None if self.documents.last().is_some_and(|(top, _)| *top == level) => {
                // Top-level items share one level, but their fields must
                // not combine to identify a single inventory document.
                if is_list || !self.open.is_empty() {
                    self.tree.list_document(level);
                }
                Some(level)
            }
            _ => self.tree.inside(level, key),
        };
        let inner = self.full(inner)?;
        let field = Tree::envoy_list(key);
        if inner != level && self.lists.get(&level).is_some_and(|list| list.field) {
            self.non_text.push((level, inner));
        }
        self.start_list(inner, field, self.line, properties);
        if let Some(list) = self.lists.get_mut(&inner) {
            list.sequence = is_list;
        }
        self.at += 1;
        let mut after_item = false;
        loop {
            self.gap();
            match self.peek() {
                None => return self.broken(),
                Some(b',') => {
                    if is_list && !after_item {
                        if let Some(list) = self.lists.get_mut(&inner) {
                            list.malformed = true;
                        }
                    }
                    after_item = false;
                    self.at += 1;
                }
                Some(b']') if is_list => break,
                Some(b'}') if !is_list => break,
                Some(b']' | b'}') => return self.broken(),
                _ if is_list => {
                    if let Some(list) = self.lists.get_mut(&inner) {
                        list.malformed |= after_item;
                        list.items += 1;
                    }
                    after_item = true;
                    self.part(inner, None)?;
                }
                Some(_) => {
                    let key = match self.peek() {
                        Some(quote @ (b'"' | b'\'')) => self.quoted(quote)?.0,
                        _ => self.word(true),
                    };
                    self.gap();
                    if self.peek() == Some(b':') {
                        self.at += 1;
                        self.gap();
                        self.part(inner, Some(&key))?;
                    } else if key.is_empty() {
                        return self.broken();
                    }
                }
            }
        }
        self.at += 1;
        self.deep -= 1;
        Ok(())
    }

    fn part(&mut self, level: usize, key: Option<&str>) -> Read<()> {
        let field = Tree::envoy_list(key);
        let properties = self.properties()?;
        let (level, key) = if field || self.lists.get(&level).is_some_and(|list| list.field) {
            (level, key)
        } else {
            self.made(level, key, properties.function)?
        };
        let line = self.line;
        let quoted = matches!(self.peek(), Some(b'"' | b'\''));
        let (value, flat) = match self.peek() {
            Some(b'{' | b'[') => return self.flow(level, key, properties),
            Some(quote @ (b'"' | b'\'')) => self.quoted(quote)?,
            Some(b',' | b'}' | b']') | None => {
                if field {
                    let inner = self.tree.inside(level, key);
                    let inner = self.full(inner)?;
                    self.start_list(inner, field, line, properties);
                }
                return Ok(());
            }
            _ => {
                let word = self.word(false);
                if word.is_empty() {
                    self.at += 1;
                }
                (word, false)
            }
        };
        if field {
            let alias = if quoted {
                None
            } else {
                value.strip_prefix('*')
            };
            let inner = self.tree.inside(level, key);
            let inner = self.full(inner)?;
            if let Some(alias) = alias {
                return self.field_value(inner, Some(alias), String::new(), line, flat);
            }
            return self.field_value(inner, None, value, line, flat);
        }
        let mapping = self.rest().trim_start().starts_with(':');
        let mut line = line;
        let mut level = level;
        if let Some(list) = self.lists.get_mut(&level) {
            let readable = key.is_none() && !mapping && envoy_text(&value, quoted, properties.tag);
            if readable {
                list.text(&value);
                if list.field {
                    line = list.line;
                }
            } else if list.field {
                list.items += usize::from(key.is_some());
                level = self.non_text_item(level)?;
            }
        }
        let added = self.tree.add(level, key, value, line, flat);
        self.full(added)
    }

    /// Text without quotes in a list or a map in brackets.
    fn word(&mut self, is_key: bool) -> String {
        // The rest of the line can be the rest of the file.
        let bytes = &self.text.as_bytes()[self.at..];
        let end = (0..bytes.len()).find(|at| match bytes[*at] {
            b',' | b']' | b'}' | b'[' | b'{' | b'\n' => true,
            b':' => is_key && !bytes.get(at + 1).is_some_and(u8::is_ascii_alphanumeric),
            b'#' => *at > 0 && bytes[at - 1] == b' ',
            _ => false,
        });
        let word = &self.text[self.at..self.at + end.unwrap_or(bytes.len())];
        self.at += word.len();
        word.trim().to_owned()
    }
}

fn envoy_text(value: &str, quoted: bool, tag: Option<&str>) -> bool {
    if value.contains([OPEN, OPEN_NAMED]) {
        return false;
    }
    if let Some(tag) = tag {
        return tag == "!!str";
    }
    if quoted {
        return true;
    }
    let value = value.trim();
    if value.is_empty()
        || value.starts_with(['*', '&', '!', ':'])
        || value.ends_with(':')
        || value
            .as_bytes()
            .windows(2)
            .any(|part| part[0] == b':' && part[1].is_ascii_whitespace())
    {
        return false;
    }
    let scalar = value.to_ascii_lowercase();
    let number = scalar.replace('_', "");
    let unsigned = number.trim_start_matches(['-', '+']);
    !matches!(unsigned, "true" | "false" | "~" | "null" | ".inf" | ".nan")
        && number.parse::<f64>().is_err()
        && ![("0x", 16), ("0o", 8), ("0b", 2)]
            .iter()
            .any(|(prefix, base)| {
                unsigned.strip_prefix(prefix).is_some_and(|digits| {
                    !digits.is_empty() && digits.chars().all(|digit| digit.is_digit(*base))
                })
            })
}

/// Nothing but what a template puts there, or a comment.
fn is_empty(row: &str) -> bool {
    let row = row.trim_matches([' ', '\t', '\r', OPEN, OPEN_NAMED]);
    row.is_empty() || row.starts_with('#')
}

fn is_comment(row: &str) -> bool {
    row.is_empty() || row.starts_with('#')
}

/// `|`, `>-` or `|2+`, and nothing behind it.
fn is_header(row: &str) -> bool {
    let rest = row[1..].trim_start_matches(['+', '-', '1', '2', '3', '4', '5', '6', '7', '8', '9']);
    rest.is_empty() || rest.starts_with(' ') && is_comment(rest.trim_start())
}

fn uncommented(row: &str) -> &str {
    let end = row.find(" #").unwrap_or(row.len());
    row[..end].trim_end()
}
