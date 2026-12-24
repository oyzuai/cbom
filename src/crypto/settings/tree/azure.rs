//! What Azure's own templates have of their own in JSON: expressions that make a
//! value, `"[concat('a', parameters('b'))]"`, and resources that say their kind.
//! Bicep is written to these.

use super::{cut, Thing, Tree};
use crate::crypto::settings::meaning::{is_crypto, OPEN, OPEN_NAMED};

/// Expressions in expressions.
const MAX_DEEP: usize = 50;
/// How long a text gets by what is put into it.
const MAX_MADE: usize = 1 << 16;

#[derive(Clone, Copy, PartialEq)]
enum Part {
    /// It isn't in a template.
    Other,
    /// It has parameters, variables and resources.
    Template,
    Within,
    /// It is only what can be chosen from.
    Choice,
}

impl Tree {
    /// `documents` are the level of each, and where its settings begin.
    pub(in crate::crypto::settings) fn azure(&mut self, documents: &[(usize, usize)]) {
        let mut parts = vec![Part::Other; self.levels.len()];
        for leaf in &self.leaves {
            let is_document = documents.binary_search_by_key(&leaf.level, |(level, _)| *level);
            if &*leaf.name != "$schema" || is_document.is_err() {
                continue;
            }
            if leaf.value.contains("eploymentTemplate.json") {
                parts[leaf.level] = Part::Template;
            } else if leaf.value.contains("eploymentParameters.json") {
                // The names of its settings are on the outside.
                parts[leaf.level] = Part::Within;
            }
        }
        if parts.iter().all(|part| *part == Part::Other) {
            return;
        }
        let skipped = self.things.len();
        self.things.push(Thing {
            skip: true,
            ..Thing::default()
        });
        let mut versioned = vec![false; self.levels.len()];
        for leaf in &self.leaves {
            versioned[leaf.level] |= &*leaf.name == "apiVersion";
        }
        let mut own = vec![None; self.levels.len()];
        for leaf in &self.leaves {
            if &*leaf.name == "type" && versioned[leaf.level] && leaf.value.contains('/') {
                own[leaf.level] = Some(self.things.len());
                self.things.push(Thing {
                    kind: cut(&leaf.value).into_owned(),
                    name: String::new(),
                    line: leaf.line,
                    skip: false,
                });
            }
        }
        for at in 1..self.levels.len() {
            let up = self.levels[at].up;
            let name = &*self.levels[at].name;
            let above = parts[up];
            if parts[at] == Part::Other {
                parts[at] = match (above, name) {
                    (
                        Part::Template,
                        "definitions" | "functions" | "metadata" | "outputs" | "parameters",
                    ) => Part::Choice,
                    (Part::Within, "template") => Part::Template,
                    (Part::Template, _) => Part::Within,
                    (above, _) => above,
                };
            }
            match (parts[at], own[at]) {
                (Part::Choice, _) => self.levels[at].thing = skipped,
                (Part::Within, Some(thing)) => self.levels[at].thing = thing,
                (Part::Within, None) if above == Part::Within => {
                    self.levels[at].thing = self.levels[up].thing;
                }
                _ => {}
            }
        }
        for leaf in &mut self.leaves {
            if parts[leaf.level] == Part::Other {
                continue;
            }
            let mut level = &self.levels[leaf.level];
            if level.name == leaf.name {
                // One of a list.
                level = &self.levels[level.up];
            }
            let is_value = &*leaf.name == "value" && &*self.levels[level.up].name == "parameters";
            if is_value {
                leaf.name = level.name.clone();
            }
            if let Some(value) = filled(&leaf.value) {
                leaf.value = value;
            }
        }
    }
}

/// What an expression comes to, with a mark for each value that is put in.
/// `[[` begins a text that only looks like one.
fn filled(text: &str) -> Option<String> {
    let inner = text.trim().strip_prefix('[')?;
    if inner.starts_with('[') {
        return Some(inner.to_owned());
    }
    let inner = inner.strip_suffix(']')?;
    let mut expression = Expression { text: inner, at: 0 };
    let made = expression.value(0);
    expression.blanks();
    let is_whole = expression.at == inner.len();
    Some(made.filter(|_| is_whole).unwrap_or_else(|| mark(inner)))
}

fn mark(text: &str) -> String {
    match is_crypto(text) {
        true => OPEN_NAMED,
        false => OPEN,
    }
    .to_string()
}

struct Expression<'t> {
    text: &'t str,
    at: usize,
}

impl Expression<'_> {
    fn rest(&self) -> &str {
        &self.text[self.at..]
    }

    fn blanks(&mut self) {
        let rest = self.rest();
        self.at += rest.len() - rest.trim_start().len();
    }

    /// `'it''s'`
    fn quoted(&mut self) -> Option<String> {
        let mut out = String::new();
        loop {
            let rest = self.rest().strip_prefix('\'')?;
            let end = rest.find('\'')?;
            out.push_str(&rest[..end]);
            self.at += end + 2;
            if !self.rest().starts_with('\'') {
                return Some(out);
            }
            out.push('\'');
        }
    }

    fn value(&mut self, deep: usize) -> Option<String> {
        if deep > MAX_DEEP {
            return None;
        }
        self.blanks();
        if self.rest().starts_with('\'') {
            return self.quoted();
        }
        let start = self.at;
        let is_part = |c: char| c.is_alphanumeric() || "_.-".contains(c);
        let end = self.rest().find(|c| !is_part(c));
        self.at += end.unwrap_or(self.rest().len());
        let name = self.text[start..self.at].to_ascii_lowercase();
        if name.is_empty() {
            return None;
        }
        if !self.rest().starts_with('(') {
            return Some(name);
        }
        self.at += 1;
        let mut given = Vec::new();
        loop {
            self.blanks();
            if self.rest().starts_with(')') {
                break;
            }
            given.push(self.value(deep + 1)?);
            self.blanks();
            if self.rest().starts_with(',') {
                self.at += 1;
            } else if !self.rest().starts_with(')') {
                return None;
            }
        }
        self.at += 1;
        let is_more = self.rest().starts_with(['.', '[']);
        while self.rest().starts_with(['.', '[']) {
            let is_index = self.rest().starts_with('[');
            self.at += 1;
            if is_index {
                self.value(deep + 1)?;
                self.blanks();
                let is_closed = self.rest().starts_with(']');
                self.at += usize::from(is_closed);
                is_closed.then_some(())?;
            } else {
                let end = self.rest().find(|c: char| !c.is_alphanumeric() && c != '_');
                self.at += end.unwrap_or(self.rest().len());
            }
        }
        // Its own name says nothing about what it gives.
        let of = &self.text[start + name.len()..self.at];
        Some(match (&*name, &given[..]) {
            _ if is_more => mark(of),
            ("concat", _) => given.concat(),
            ("any" | "base64" | "json" | "string" | "tolower" | "toupper" | "trim", [one]) => {
                one.clone()
            }
            ("format", [text, more @ ..]) => put_in(text, more),
            ("true" | "false" | "null", []) => name,
            _ => mark(of),
        })
    }
}

/// `{0}` in a text, and `{{`, which is only a bracket.
fn put_in(text: &str, values: &[String]) -> String {
    let mut out = String::with_capacity(text.len());
    let open = match values.iter().any(|value| is_crypto(value)) {
        true => OPEN_NAMED,
        false => OPEN,
    };
    let mut rest = text;
    while let Some(at) = rest.find('{') {
        out.push_str(&rest[..at]);
        rest = &rest[at + 1..];
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        if digits > 0 && rest[digits..].starts_with('}') {
            let value = rest[..digits].parse().ok();
            match value.and_then(|value: usize| values.get(value)) {
                // One text can be asked for again and again.
                Some(value) if out.len() + value.len() <= MAX_MADE.max(text.len()) => {
                    out.push_str(value);
                }
                _ => out.push(open),
            }
            rest = &rest[digits + 1..];
        } else {
            out.push('{');
            rest = rest.strip_prefix('{').unwrap_or(rest);
        }
    }
    out.push_str(rest);
    out
}
