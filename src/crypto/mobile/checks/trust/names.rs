//! The names that a function in Swift declares, and what can change them.

use super::super::super::{code::Kind, outline::Outline};
use std::collections::{HashMap, HashSet};

/// Where a name is declared.
#[derive(Clone, Copy)]
pub(super) struct Declared {
    pub at: u32,
    /// Where the block ends that it is in.
    until: u32,
    /// What it is, if that doesn't come from something else.
    pub value: Option<(u32, u32)>,
}

impl Declared {
    fn is_seen(&self, at: u32) -> bool {
        // `let trust = trust` is about the one before.
        let is_own = self
            .value
            .is_some_and(|(from, to)| (from..to).contains(&at));
        self.at < at && at < self.until && !is_own
    }
}

pub(super) struct Names<'a> {
    all: HashMap<&'a str, Vec<Declared>>,
    /// Changed by something else than `name = …`.
    changed: HashSet<&'a str>,
    /// Changed by that.
    assigned: HashSet<&'a str>,
    /// Something is called on it, which can change it too.
    called: HashSet<&'a str>,
    /// The name at each place, and where the block ends that it is in.
    words: HashMap<u32, (&'a str, u32)>,
    /// Where the blocks end that are open.
    ends: Vec<u32>,
    /// Where the block begins and ends that has the names of an `if`, `for` or `func`.
    head: Option<(u32, u32)>,
}

/// `None` is always too much work here.
impl<'a> Names<'a> {
    pub fn new(outline: &Outline<'a>, within: (u32, u32)) -> Option<Self> {
        let mut names = Self {
            all: HashMap::new(),
            changed: HashSet::new(),
            assigned: HashSet::new(),
            called: HashSet::new(),
            words: HashMap::new(),
            ends: vec![within.1],
            head: None,
        };
        for at in within.0..within.1 {
            outline.budget.spend(4)?;
            if names.ends.last() == Some(&at) {
                names.ends.pop();
            }
            if outline.is(at, "{") {
                names.ends.push(outline.other(at));
            }
            names.look(outline, at, within.1)?;
        }
        Some(names)
    }

    fn look(&mut self, outline: &Outline<'a>, at: u32, end: u32) -> Option<()> {
        let word = outline.keyword(at);
        if outline.kind(at) == Some(Kind::Word) {
            self.words.insert(at, (outline.word(at), self.end()));
        }
        if self.head.is_some_and(|(open, _)| open <= at) {
            self.head = None;
        }
        if matches!(word, "if" | "while" | "for" | "func" | "catch") {
            self.head = None;
            let mut open = at + 1;
            while open < end && !matches!(outline.word(open), "{" | "}" | ";") {
                outline.budget.spend(1)?;
                open = outline.next(open);
            }
            if outline.is(open, "{") {
                self.head = Some((open, outline.other(open)));
            }
        }
        match word {
            "let" | "var" => self.pattern(outline, at + 1, end)?,
            "for" => {
                let mut name = at + 1;
                while name < end && !matches!(outline.keyword(name), "in" | "{" | "}" | ";") {
                    outline.budget.spend(1)?;
                    self.declare(outline, name, None);
                    name += 1;
                }
            }
            "func" => {
                self.declare(outline, at + 1, None);
                let mut open = at + 2;
                while open < end && !matches!(outline.word(open), "(" | "{" | "}") {
                    outline.budget.spend(1)?;
                    open += 1;
                }
                if outline.is(open, "(") {
                    for name in open + 1..outline.other(open) {
                        outline.budget.spend(1)?;
                        self.declare(outline, name, None);
                    }
                }
            }
            // It has an `error` of its own.
            "catch" => self.add("error", at, None),
            "{" => {
                self.head = None;
                self.closure(outline, at)?;
            }
            // `, ok = …` is more of a `let`.
            "," if outline.is(at + 2, "=") => {
                let value = (at + 3, outline.value_end(at + 3)?);
                self.declare(outline, at + 1, Some(value));
            }
            "," if outline.is(at + 2, ":")
                && (at + 4..at + 6).any(|equals| outline.is(equals, "=")) =>
            {
                self.declare(outline, at + 1, None);
            }
            "&" if !is_written(outline, at) => {
                self.changed.insert(outline.word(at + 1));
            }
            "=" | "+=" | "??=" => self.change(outline, at, word)?,
            // `ok.toggle()`
            "." | "?." if outline.is(at + 2, "(") => {
                let mut name = at.saturating_sub(1);
                while matches!(outline.word(name), "!" | "?") && name > 0 {
                    outline.budget.spend(1)?;
                    name -= 1;
                }
                self.called.insert(outline.word(name));
            }
            _ => {}
        }
        Some(())
    }

    /// `let ok = …`, `let (ok, error) = …`, `case let .some(ok)`
    fn pattern(&mut self, outline: &Outline<'a>, first: u32, end: u32) -> Option<()> {
        let name = outline.word(first);
        let mut equals = first + 1;
        if outline.is(equals, ":") {
            while equals < end && !outline.is(equals, "=") {
                outline.budget.spend(1)?;
                if matches!(outline.word(equals), ";" | "{" | "}")
                    || outline.line(equals) > outline.line(first)
                {
                    break;
                }
                equals = outline.next(equals);
            }
        }
        if outline.is(equals, "=") {
            let value = (equals + 1, outline.value_end(equals + 1)?);
            // `if let error = error` is still the same.
            if value.1 == value.0 + 1 && outline.word(value.0) == name {
                return Some(());
            }
            self.declare(outline, first, Some(value));
            return Some(());
        }
        // `if let error {`
        if matches!(outline.keyword(first + 1), "{" | "," | "else") {
            return Some(());
        }
        let mut at = first;
        let mut depth = 0_usize;
        while at < end {
            outline.budget.spend(1)?;
            match outline.keyword(at) {
                "(" | "[" => depth += 1,
                ")" | "]" if depth == 0 => break,
                ")" | "]" => depth -= 1,
                "=" | "in" | "{" | "}" | ";" | "where" => break,
                ":" | "," if depth == 0 => break,
                _ if depth == 0 && at > first && outline.line(at) > outline.line(at - 1) => break,
                _ => self.declare(outline, at, None),
            }
            at += 1;
        }
        Some(())
    }

    /// `{ [weak self] ok, error in`
    fn closure(&mut self, outline: &Outline<'a>, open: u32) -> Option<()> {
        let end = outline.other(open);
        let mut at = open + 1;
        while at < end {
            outline.budget.spend(1)?;
            match outline.keyword(at) {
                "in" => break,
                "{" | "}" | ";" | "=" | "let" | "var" | "if" | "guard" | "for" | "while"
                | "switch" | "return" | "func" | "case" | "do" => return Some(()),
                _ => at += 1,
            }
        }
        if at < end {
            for name in open + 1..at {
                outline.budget.spend(1)?;
                self.declare(outline, name, None);
            }
        }
        Some(())
    }

    /// What is on the left of a `=`.
    fn change(&mut self, outline: &Outline<'a>, equals: u32, sign: &str) -> Option<()> {
        let mut at = equals.saturating_sub(1);
        if outline.is(at, ")") {
            // `(ok, _) = (true, 0)`
            for name in outline.other(at)..at {
                outline.budget.spend(1)?;
                self.changed.insert(outline.word(name));
            }
            return Some(());
        }
        let is_plain = sign == "=" && outline.kind(at) == Some(Kind::Word);
        // `ok |= true`, `ok! = true`
        while at > 0 && outline.kind(at) == Some(Kind::Sign) && equals - at < 8 {
            at -= 1;
        }
        // `let error: CFError? = nil`
        if outline.is(at.saturating_sub(1), ":") {
            return Some(());
        }
        let name = outline.word(at);
        if !is_plain {
            self.changed.insert(name);
        } else if !matches!(outline.keyword(at.saturating_sub(1)), "let" | "var" | ",") {
            self.assigned.insert(name);
        }
        Some(())
    }

    fn declare(&mut self, outline: &Outline<'a>, at: u32, value: Option<(u32, u32)>) {
        if outline.kind(at) == Some(Kind::Word) {
            self.add(outline.word(at), at, value);
        }
    }

    fn add(&mut self, name: &'a str, at: u32, value: Option<(u32, u32)>) {
        let end = self.end();
        let until = self.head.map_or(end, |(_, close)| close);
        let all = self.all.entry(name).or_default();
        all.push(Declared { at, until, value });
    }

    fn end(&self) -> u32 {
        self.ends.last().copied().unwrap_or(0)
    }

    /// Where the innermost block ends that a word is in.
    pub fn block_end(&self, at: u32) -> u32 {
        self.words.get(&at).map_or(at, |(_, end)| *end)
    }

    pub fn has(&self, name: &str) -> bool {
        self.all.contains_key(name)
    }

    /// Whether it is declared once, and only `name = …` changes it.
    pub fn is_steady(&self, name: &str) -> bool {
        self.all.get(name).is_some_and(|all| all.len() == 1)
            && !self.changed.contains(name)
            && !self.called.contains(name)
    }

    /// Whether nothing gives it another value.
    pub fn is_constant(&self, name: &str) -> bool {
        !self.changed.contains(name) && !self.assigned.contains(name)
    }

    /// Gives what a block takes first a value.
    pub fn set_value(&mut self, name: &str, value: (u32, u32), at: u32) {
        let all = self.all.get_mut(name).into_iter().flatten();
        for one in all.filter(|one| one.at == at) {
            one.value = Some(value);
        }
    }

    /// Whether the name at a place is one that is declared in the function.
    pub fn is_seen(&self, at: u32) -> bool {
        let one = self.words.get(&at).and_then(|(name, _)| self.all.get(name));
        one.is_some_and(|all| all.iter().any(|one| one.is_seen(at)))
    }

    /// Where the name at a place is declared.
    pub fn declared(&self, outline: &Outline, at: u32) -> Option<Option<Declared>> {
        let one = self.words.get(&at).and_then(|(name, _)| self.all.get(name));
        let Some(all) = one else {
            return Some(None);
        };
        outline.budget.spend(all.len())?;
        Some(all.iter().rev().find(|one| one.is_seen(at)).copied())
    }

    /// Whether a value is only names with points between them.
    pub fn is_path(&self, outline: &Outline, (from, to): (u32, u32)) -> Option<bool> {
        outline.budget.spend(to.saturating_sub(from) as usize)?;
        let is_part = |at| {
            outline.kind(at) == Some(Kind::Word)
                || matches!(outline.word(at), "." | "?." | "!" | "?" | "(" | ")")
        };
        let is_call = |at: u32| outline.is(at, "(") && at > from;
        Some(from < to && (from..to).all(|at| is_part(at) && !is_call(at)))
    }
}

/// Whether `&name` is given to the system to write its answer to.
fn is_written(outline: &Outline, at: u32) -> bool {
    // `SecTrustEvaluateWithError(trust, &error)`
    let is_part = |at: u32| matches!(outline.kind(at), Some(Kind::Word)) || outline.is(at, ".");
    let mut open = at.saturating_sub(1);
    if !outline.is(open, ",") {
        return false;
    }
    for _ in 0..16 {
        open = open.saturating_sub(1);
        if outline.is(open, "(") {
            let word = outline.word(open.saturating_sub(1));
            return word.starts_with("SecTrustEvaluate") || word == "SecTrustGetTrustResult";
        }
        if !is_part(open) && !matches!(outline.word(open), "!" | "?" | "?.") {
            return false;
        }
    }
    false
}

/// Whether a file has something of its own that is called like what asks the system.
pub(in crate::crypto::mobile) fn is_replaced(outline: &Outline) -> Option<bool> {
    for at in 1..outline.count() {
        outline.budget.spend(1)?;
        let is_declared = matches!(
            outline.keyword(at - 1),
            "func" | "let" | "var" | "class" | "struct" | "enum" | "actor" | "typealias"
        );
        if !is_declared {
            continue;
        }
        let word = outline.word(at);
        if word.starts_with("SecTrustEvaluate")
            || word == "SecTrustGetTrustResult"
            || super::EVALUATORS.contains(&word)
            || super::VALIDATES.contains(&word) && word.starts_with("perform")
            || matches!(word, "evaluate" | "validate")
                && (at + 2..at + 5).any(|at| matches!(outline.word(at), "policies" | "policy"))
        {
            return Some(true);
        }
    }
    Some(false)
}
