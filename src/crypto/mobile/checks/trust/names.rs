//! The names that a function in Swift declares, and whether they keep their value.
//! There are many ways to change one, so a name counts only if each use of it is one
//! that is known to do nothing but read it.

use super::super::super::{code::Kind, outline::Outline};
use std::collections::{HashMap, HashSet};

/// From where to where an expression goes.
type Value = (u32, u32);

/// Where a name is declared.
#[derive(Clone, Copy)]
pub(super) struct Declared {
    pub at: u32,
    /// Where the block ends that it is in.
    until: u32,
    /// What it is, if that doesn't come from something else.
    pub value: Option<(u32, u32)>,
    /// A `let`, or what a closure takes.
    is_constant: bool,
    /// It has no value there: `var ok: Bool`.
    is_bare: bool,
}

/// A block that is open.
struct Block {
    close: u32,
    /// Where its names end: in a `switch`, at the next `case`.
    until: u32,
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
    /// Used in a way that isn't known to only read them.
    odd: HashSet<&'a str>,
    /// `name = …`
    assigned: HashSet<&'a str>,
    /// The name at each place, and where the block ends that it is in.
    words: HashMap<u32, (&'a str, u32)>,
    blocks: Vec<Block>,
    /// It has a type of its own, whose members can be called like its names.
    has_types: bool,
    /// Where the block begins and ends that has the names of an `if`, `for` or `func`.
    head: Option<(u32, u32)>,
    /// Where each name gets a value that isn't the one it is declared with.
    changes: HashMap<&'a str, Vec<u32>>,
    /// What can run more than once: loops, closures and functions.
    repeated: Vec<(u32, u32)>,
    /// Where the blocks begin that run once.
    once: HashSet<u32>,
}

/// `None` is always too much work here.
impl<'a> Names<'a> {
    pub fn new(outline: &Outline<'a>, within: (u32, u32)) -> Option<Self> {
        let mut names = Self {
            all: HashMap::new(),
            odd: HashSet::new(),
            assigned: HashSet::new(),
            words: HashMap::new(),
            blocks: vec![Block {
                close: within.1,
                until: within.1,
            }],
            has_types: false,
            head: None,
            changes: HashMap::new(),
            repeated: Vec::new(),
            once: HashSet::new(),
        };
        for at in within.0..within.1 {
            outline.budget.spend(4)?;
            if names.blocks.last().is_some_and(|block| block.close == at) {
                names.blocks.pop();
            }
            if outline.is(at, "{") {
                let close = outline.other(at);
                let until = close;
                names.blocks.push(Block { close, until });
                let before = outline.keyword(at.saturating_sub(1));
                if !names.once.contains(&at) && !matches!(before, "do" | "else" | "defer") {
                    names.repeated.push((at, close));
                }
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
            let open = body_of(outline, at + 1, end)?;
            self.head = open.map(|open| (open, outline.other(open)));
            match (word, self.head) {
                ("if" | "catch", Some((open, _))) => drop(self.once.insert(open)),
                ("while" | "for", Some((_, close))) => self.repeated.push((at, close)),
                _ => {}
            }
        }
        if word == "switch" {
            self.once.extend(body_of(outline, at + 1, end)?);
        }
        if outline.kind(at) == Some(Kind::Word) {
            let name = outline.word(at);
            let is_known = match outline.is(at + 1, "=") {
                true => {
                    let before = outline.keyword(at.saturating_sub(1));
                    if !matches!(before, "let" | "var" | "," | ".") {
                        self.assigned.insert(name);
                        self.changes.entry(name).or_default().push(at);
                    }
                    true
                }
                false if is_written(outline, at.saturating_sub(1)) => {
                    self.changes.entry(name).or_default().push(at);
                    true
                }
                false => is_read(outline, (at, at + 1)),
            };
            if !is_known {
                self.odd.insert(name);
            }
        }
        match word {
            // `@Wrapped var ok = …` can be anything.
            "let" | "var" if is_wrapped(outline, at) => {
                self.odd.insert(outline.word(at + 1));
                self.pattern(outline, at + 1, end, false)?;
            }
            "let" => self.pattern(outline, at + 1, end, true)?,
            "var" => self.pattern(outline, at + 1, end, false)?,
            "class" | "struct" | "enum" | "actor" | "extension" => self.has_types = true,
            // `init(ok: Bool)`, `set(ok) {`
            "init" | "subscript" | "set" | "willSet" | "didSet" if outline.is(at + 1, "(") => {
                for name in at + 2..outline.other(at + 1) {
                    outline.budget.spend(1)?;
                    self.declare(outline, name, None, false);
                }
            }
            "case" | "default" if is_case(outline, at) => {
                let mut next = at + 1;
                let close = self.blocks.last().map_or(end, |block| block.close);
                while next < close && !is_case(outline, next) {
                    outline.budget.spend(1)?;
                    next = outline.next(next);
                }
                if let Some(block) = self.blocks.last_mut() {
                    block.until = next.min(close);
                }
            }
            "for" => {
                let mut name = at + 1;
                while name < end && !matches!(outline.keyword(name), "in" | "{" | "}" | ";") {
                    outline.budget.spend(1)?;
                    self.declare(outline, name, None, false);
                    name += 1;
                }
            }
            "func" => {
                self.declare(outline, at + 1, None, false);
                let mut open = at + 2;
                while open < end && !matches!(outline.word(open), "(" | "{" | "}") {
                    outline.budget.spend(1)?;
                    open += 1;
                }
                if outline.is(open, "(") {
                    for name in open + 1..outline.other(open) {
                        outline.budget.spend(1)?;
                        self.declare(outline, name, None, false);
                    }
                }
            }
            // It has an `error` of its own.
            "catch" => self.add("error", at, None, true),
            "{" => self.closure(outline, at)?,
            // `(ok, _) = (true, 0)`
            "(" if !is_call(outline, at) => {
                let close = outline.other(at);
                if outline.is(close + 1, "=") || !is_read(outline, (at, close + 1)) {
                    for name in at + 1..close {
                        outline.budget.spend(1)?;
                        if outline.kind(name) == Some(Kind::Word) {
                            self.odd.insert(outline.word(name));
                        }
                    }
                }
            }
            // `, ok = …` is more of a `let`.
            "," if outline.is(at + 2, "=") => {
                let value = (at + 3, outline.value_end(at + 3)?);
                self.declare(outline, at + 1, Some(value), false);
            }
            "," if outline.is(at + 2, ":")
                && (at + 4..at + 6).any(|equals| outline.is(equals, "=")) =>
            {
                self.declare(outline, at + 1, None, false);
            }
            _ => {}
        }
        Some(())
    }

    /// `let ok = …`, `let (ok, error) = …`, `case let .some(ok)`
    fn pattern(
        &mut self,
        outline: &Outline<'a>,
        first: u32,
        end: u32,
        is_constant: bool,
    ) -> Option<()> {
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
            self.declare(outline, first, Some(value), is_constant);
            return Some(());
        }
        let is_ended = equals >= end
            || matches!(outline.word(equals), ";" | "}")
            || outline.line(equals) > outline.line(equals - 1);
        if equals > first + 1 && is_ended {
            self.declare(outline, first, None, is_constant);
            let all = self.all.get_mut(name).into_iter().flatten();
            all.for_each(|one| one.is_bare |= one.at == first);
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
                _ => self.declare(outline, at, None, is_constant),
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
                "{" | ";" | "=" | "let" | "var" | "if" | "guard" | "for" | "while" | "switch"
                | "return" | "func" | "case" | "do" => return Some(()),
                // What it brings along can have values: `[count = 1]`.
                _ => at = outline.next(at),
            }
        }
        if at < end {
            for name in open + 1..at {
                outline.budget.spend(1)?;
                self.declare(outline, name, None, true);
            }
        }
        Some(())
    }

    fn declare(
        &mut self,
        outline: &Outline<'a>,
        at: u32,
        value: Option<(u32, u32)>,
        is_constant: bool,
    ) {
        if outline.kind(at) == Some(Kind::Word) {
            self.add(outline.word(at), at, value, is_constant);
        }
    }

    fn add(&mut self, name: &'a str, at: u32, value: Option<(u32, u32)>, is_constant: bool) {
        let until = self.head.map_or(self.end(), |(_, close)| close);
        self.all.entry(name).or_default().push(Declared {
            at,
            until,
            value,
            is_constant,
            is_bare: false,
        });
    }

    fn end(&self) -> u32 {
        self.blocks.last().map_or(0, |block| block.until)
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
        let all = self.all.get(name).map_or(&[][..], Vec::as_slice);
        !self.has_types && matches!(all, [one] if one.is_constant || !self.odd.contains(name))
    }

    /// Whether nothing gives it another value.
    pub fn is_constant(&self, name: &str) -> bool {
        let mut all = self.all.get(name).into_iter().flatten();
        !self.has_types
            && !self.assigned.contains(name)
            && (all.all(|one| one.is_constant) || !self.odd.contains(name))
    }

    /// The names that are declared once, with their value. No value within if it isn't
    /// known, and nothing at all if it has none yet.
    pub fn values(&self) -> impl Iterator<Item = (&'a str, u32, Option<Value>)> + '_ {
        self.all.iter().filter_map(|(name, all)| match &all[..] {
            [one] if self.is_steady(name) && !one.is_bare => Some((*name, one.at, one.value)),
            _ => None,
        })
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

    /// Whether the value that a name has at a place was surely given to it since it was
    /// declared last. In a loop it can be of the round before, about another server.
    pub fn is_fresh(&self, outline: &Outline, at: u32) -> Option<bool> {
        let word = self.words.get(&at).map_or("", |(word, _)| word);
        let Some(changes) = self.changes.get(word) else {
            return Some(true);
        };
        let Some(declared) = self.declared(outline, at)? else {
            return Some(false);
        };
        outline.budget.spend(changes.len() + self.repeated.len())?;
        let around = self.repeated.iter().filter(|(from, to)| {
            let within = *from..*to;
            within.contains(&at) && !within.contains(&declared.at)
        });
        // They are within each other, so the first one has all others.
        let around = around.min().copied().unwrap_or((at, at));
        let is_before = |change: &u32| *change < at && !(around.0..around.1).contains(change);
        Some(changes.iter().all(is_before))
    }

    /// Whether a path is surely one of what comes with the app: `Bundle.main.path(…)`, or
    /// a name for that.
    fn is_in_bundle(&self, outline: &Outline, from: u32) -> Option<bool> {
        // `Bundle.main.path(…)!`, but not `Bundle.main.path(…) ?? "there"`.
        let is_bundle = |from: u32, to: u32| {
            let mut at = from;
            while at < to {
                outline.budget.spend(1)?;
                let is_part = outline.kind(at) == Some(Kind::Word)
                    || matches!(outline.word(at), "." | "?." | "!" | "(");
                if !is_part {
                    return Some(false);
                }
                at = outline.next(at);
            }
            Some(outline.is(from, "Bundle"))
        };
        let mut to = from;
        while !matches!(outline.word(to), "," | ")" | "") {
            outline.budget.spend(1)?;
            to = outline.next(to);
        }
        if is_bundle(from, to)? {
            return Some(true);
        }
        let all = self
            .all
            .get(outline.word(from))
            .map_or(&[][..], Vec::as_slice);
        for one in all {
            match one.value {
                Some((from, to)) if one.is_constant && is_bundle(from, to)? => {}
                _ => return Some(false),
            }
        }
        let is_whole = outline.is(from + 1, "!") && to == from + 2 || to == from + 1;
        Some(is_whole && !all.is_empty())
    }

    /// Whether a value has a word, or is a name for one that has it.
    fn leads_to(&self, outline: &Outline, (from, to): Value, word: &str) -> Option<bool> {
        for at in from..to {
            outline.budget.spend(1)?;
            let all = self
                .all
                .get(outline.word(at))
                .map_or(&[][..], Vec::as_slice);
            for one in all {
                let (from, to) = one.value.unwrap_or_default();
                outline.budget.spend(1 + to.saturating_sub(from) as usize)?;
                if !(from..to).any(|at| outline.is(at, word)) {
                    return Some(false);
                }
            }
            if !all.is_empty() || outline.is(at, word) {
                return Some(true);
            }
        }
        Some(false)
    }

    /// Whether every word in these values is known, and in those of the names in them.
    fn are_known(
        &self,
        outline: &Outline<'a>,
        mut open: Vec<Value>,
        is_policy: bool,
    ) -> Option<bool> {
        let mut seen = HashSet::new();
        while let Some((from, to)) = open.pop() {
            for at in from..to {
                outline.budget.spend(1)?;
                let name = outline.word(at);
                if outline.kind(at) != Some(Kind::Word) {
                    // `forResource: "../Documents/server"` leaves the app, and what is put
                    // into a text can do that too.
                    let leaves =
                        |text: &str| text.starts_with(['.', '/', '~']) || text.contains("/.");
                    let is_hole = outline.kind(at) == Some(Kind::Hole);
                    if is_hole || outline.text(at).is_some_and(leaves) {
                        return Some(false);
                    }
                    continue;
                }
                let is_member = matches!(outline.word(at.saturating_sub(1)), "." | "?.");
                let is_own = !is_member || outline.is(at.saturating_sub(2), "self");
                if !is_own || !self.has(name) {
                    let is_known = match name {
                        "protectionSpace" | "host" if is_policy => is_member,
                        _ if is_policy => POLICY_WORDS.contains(&name),
                        // Not `Bundle(path: …)`.
                        "Bundle" => outline.is(at + 1, ".") && outline.is(at + 2, "main"),
                        "path" | "url" => is_member,
                        // The app can have written what is at another path.
                        "contentsOfFile" | "fileURLWithPath" => {
                            self.is_in_bundle(outline, at + 2)?
                        }
                        _ => ANCHOR_WORDS.contains(&name),
                    };
                    if !is_known {
                        return Some(false);
                    }
                    continue;
                }
                if !seen.insert(name) {
                    continue;
                }
                let all = self.all.get(name).map_or(&[][..], Vec::as_slice);
                outline.budget.spend(all.len())?;
                for one in all {
                    // `challenge: URLAuthenticationChallenge`, `forHost host: String`
                    let is_given = is_policy
                        && (super::is_asked_with(outline, one.at)
                            || outline.is(one.at.saturating_sub(1), "forHost"));
                    match one.value {
                        _ if is_given => {}
                        Some(value) if one.is_constant => open.push(value),
                        _ => return Some(false),
                    }
                }
            }
        }
        Some(true)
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

/// Whether an attribute is before a `let` or `var`: `@Wrapped(1) var`.
fn is_wrapped(outline: &Outline, at: u32) -> bool {
    let mut before = at.saturating_sub(1);
    if outline.is(before, ")") {
        before = outline.other(before).saturating_sub(1);
    }
    // `@Shop.Wrapped`
    for _ in 0..8 {
        if outline.kind(before) != Some(Kind::Word) || before < 2 {
            return false;
        }
        match outline.word(before - 1) {
            "@" => return true,
            "." => before -= 2,
            _ => return false,
        }
    }
    true
}

/// Whether this is a `case` of a `switch`, and not the one in `if case .some(let a) = b`.
fn is_case(outline: &Outline, at: u32) -> bool {
    let before = outline.keyword(at.saturating_sub(1));
    match outline.keyword(at) {
        "case" => !matches!(before, "if" | "guard" | "while" | "for" | ","),
        "default" => outline.is(at + 1, ":"),
        _ => false,
    }
}

/// Where the block begins that belongs to an `if`, `for` or `func`. One that comes
/// before can be a closure in its condition.
pub(super) fn body_of(outline: &Outline, mut at: u32, end: u32) -> Option<Option<u32>> {
    while at < end {
        outline.budget.spend(1)?;
        match outline.keyword(at) {
            ";" | "}" => break,
            "{" => {
                let next = outline.other(at) + 1;
                let is_same_line = outline.line(next) == outline.line(next - 1);
                let goes_on = match outline.kind(next) {
                    Some(Kind::Sign) => !matches!(outline.word(next), ";" | "@"),
                    Some(Kind::Open) => is_same_line || outline.is(next, "{"),
                    Some(Kind::Word) => matches!(outline.keyword(next), "as" | "is" | "where"),
                    _ => false,
                };
                if !goes_on || next >= end {
                    return Some(Some(at));
                }
                at = next;
            }
            _ => at = outline.next(at),
        }
    }
    Some(None)
}

/// Whether `&name` is given to the system to write its answer to.
fn is_written(outline: &Outline, at: u32) -> bool {
    // `SecTrustEvaluateWithError(trust, &error)`
    let is_part = |at: u32| matches!(outline.kind(at), Some(Kind::Word)) || outline.is(at, ".");
    let mut open = at.saturating_sub(1);
    let is_whole = outline.is(at + 2, ")") || outline.is(at + 2, ",");
    if !outline.is(at, "&") || !outline.is(open, ",") || !is_whole {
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

/// Whether this bracket has what a function is given.
fn is_call(outline: &Outline, open: u32) -> bool {
    let before = open.saturating_sub(1);
    let is_function = match outline.kind(before) {
        Some(Kind::Word) => !CONDITIONS.contains(&outline.keyword(before)),
        Some(Kind::Close) => true,
        _ => matches!(outline.word(before), "!" | "?" | ">") && outline.is_joined(before),
    };
    is_function && outline.is_joined(open)
}

/// Whether a use of a name does surely nothing but read it. A function that changes what
/// it is given needs a `&`, but an operator doesn't.
fn is_read(outline: &Outline, (mut from, mut to): (u32, u32)) -> bool {
    // `(ok)`, but not `log(ok)`
    for _ in 0..8 {
        let open = from.saturating_sub(1);
        if !outline.is(open, "(") || outline.other(open) != to {
            break;
        }
        if is_call(outline, open) {
            return true;
        }
        (from, to) = (open, to + 1);
    }
    let before = from.saturating_sub(1);
    let is_sign = |at: u32| outline.kind(at) == Some(Kind::Sign);
    let is_first = outline.line(before) < outline.line(from);
    let is_known_before = match outline.kind(before) {
        Some(Kind::Sign) => {
            let is_operator = !matches!(outline.word(before), "," | ";" | ":");
            let is_longer = is_operator && outline.is_joined(before) && is_sign(before - 1);
            READ_BEFORE.contains(&outline.word(before)) && !is_longer
        }
        Some(Kind::Word) => {
            is_first
                || CONDITIONS.contains(&outline.keyword(before))
                || matches!(outline.keyword(before), "let" | "var")
        }
        Some(Kind::Open | Kind::Pieces | Kind::Hole) => true,
        Some(Kind::Close) => is_first,
        _ => is_first,
    };
    // `error!.localizedDescription`
    let is_member = |at: u32| {
        SAYS.contains(&outline.word(at)) && !outline.is(at + 1, "(") && !outline.is(at + 1, "=")
    };
    let is_last = outline.line(to) > outline.line(to - 1);
    let is_known_after = match outline.kind(to) {
        Some(Kind::Sign) => match outline.word(to) {
            "," | ";" | ":" => true,
            "." | "?." => is_member(to + 1),

            "!" | "?" if outline.is_joined(to) && outline.is(to + 1, ".") => is_member(to + 2),
            "!" | "?" if outline.is_joined(to) => {
                matches!(outline.word(to + 1), ")" | "," | "as" | "==" | "!=" | "}")
            }
            sign => {
                let is_longer = is_sign(to + 1)
                    && outline.is_joined(to + 1)
                    && !matches!(outline.word(to + 1), "!" | ".");
                READ_AFTER.contains(&sign) && !is_longer
            }
        },
        Some(Kind::Open) => outline.is(to, "{") || is_last,
        Some(Kind::Word) => is_last || matches!(outline.keyword(to), "as" | "else" | "where"),
        _ => true,
    };
    is_known_before && is_known_after
}

/// What an error or a result says of itself.
const SAYS: &[&str] = &[
    "code",
    "debugDescription",
    "description",
    "domain",
    "localizedDescription",
    "rawValue",
    "userInfo",
];
/// Words that a value can stand behind.
const CONDITIONS: &[&str] = &[
    "await", "case", "guard", "if", "in", "return", "switch", "try", "where", "while",
];
/// Signs that a name can stand behind without being changed, and before.
const READ_BEFORE: &[&str] = &["!", "!=", "&&", ",", ":", ";", "=", "==", "?", "??", "||"];
const READ_AFTER: &[&str] = &["!=", "&&", "==", "?", "??", "||"];

/// Types of the system that a program can add to, or have its own of.
const SYSTEM: &[&str] = &[
    "Array",
    "Bundle",
    "CFArray",
    "Data",
    "NSArray",
    "NSData",
    "URL",
    "URLAuthenticationChallenge",
    "URLProtectionSpace",
];
/// What says by which certificates and by which rules a server is checked.
const ANCHORS: &str = "SecTrustSetAnchorCertificates";
const POLICIES: &str = "SecTrustSetPolicies";
/// What else can be set without taking a server that wasn't taken before.
const HARMLESS: &[&str] = &[
    "SecTrustSetAnchorCertificatesOnly",
    "SecTrustSetNetworkFetchAllowed",
    "SecTrustSetOCSPResponse",
    "SecTrustSetSignedCertificateTimestamps",
];
/// All that code needs to have a server checked for the host that it was asked for.
const POLICY_WORDS: &[&str] = &[
    "CFArray",
    "CFString",
    "NSString",
    "SecPolicyCreateRevocation",
    "SecPolicyCreateSSL",
    "as",
    "kSecRevocationRequirePositiveResponse",
    "kSecRevocationUseAnyAvailableMethod",
    "true",
];
/// What gives something of the app's own files.
const GIVES: &[&str] = &[
    "base64Encoded",
    "contentsOf",
    "contentsOfFile",
    "fileURLWithPath",
    "forResource",
    "main",
    "path",
    "url",
];
/// All else that code needs to get certificates from the app's own files.
const ANCHOR_WORDS: &[&str] = &[
    "Any",
    "AnyObject",
    "Array",
    "CFArray",
    "CFData",
    "Data",
    "NSArray",
    "NSData",
    "SecCertificate",
    "SecCertificateCreateWithData",
    "URL",
    "as",
    "base64Encoded",
    "contentsOf",
    "false",
    "forResource",
    "kCFAllocatorDefault",
    "main",
    "nil",
    "ofType",
    "self",
    "true",
    "try",
    "withExtension",
];

/// Types that an answer of the system has.
const OURS: &[&str] = &["Bool", "CFError", "SecTrustResultType"];

/// Whether a file has something of its own that is called like what asks the system.
pub(in crate::crypto::mobile) fn is_replaced(outline: &Outline) -> Option<bool> {
    let mut types = HashSet::new();
    let mut set = Vec::new();
    for at in 1..outline.count() {
        outline.budget.spend(1)?;
        let word = outline.word(at);
        if word.starts_with("SecTrustSet") && !HARMLESS.contains(&word) {
            let is_known = matches!(word, ANCHORS | POLICIES);
            // `let set = SecTrustSetAnchorCertificates` is called by another name.
            if !is_known || !outline.is(at + 1, "(") {
                return Some(true);
            }
            set.push(at);
        }
        let is_type = matches!(
            outline.keyword(at - 1),
            "class" | "struct" | "enum" | "actor"
        );
        if is_type && !is_brought(outline, at) {
            types.insert(outline.word(at));
        }
    }
    if !set.is_empty() && !are_known(outline, &set)? {
        return Some(true);
    }
    // The types that are open here, and where they end.
    let mut open: Vec<(u32, &str)> = Vec::new();
    for at in 1..outline.count() {
        outline.budget.spend(1)?;
        while open.last().is_some_and(|(end, _)| *end <= at) {
            open.pop();
        }
        let word = outline.word(at);
        // `extension Bundle { func url(…) }` can give anything.
        if open.last().is_some_and(|(_, name)| SYSTEM.contains(name)) {
            let is_own = match outline.keyword(at) {
                "init" => GIVES.contains(&outline.word(at + 2)),
                _ => {
                    matches!(outline.keyword(at - 1), "func" | "let" | "var")
                        && (GIVES.contains(&word) || super::LEADS_TO.contains(&word))
                }
            };
            if is_own {
                return Some(true);
            }
        }
        match outline.keyword(at - 1) {
            "var"
                if super::LEADS_TO.contains(&word)
                    && outline.is(at.saturating_sub(2), "override") =>
            {
                return Some(true);
            }
            "func" if outline.kind(at) == Some(Kind::Sign) => {
                let within = open.last().map_or("", |(_, name)| name);
                if is_own_operator(outline, at, &types, within)? {
                    return Some(true);
                }
            }
            "class" if matches!(outline.keyword(at), "func" | "var" | "let") => {}
            _ if is_brought(outline, at) => continue,
            "class" | "struct" | "enum" | "actor" | "extension" => {
                if let Some(start) = body_of(outline, at, outline.count())? {
                    // `extension Shop.Kind`
                    let mut last = at;
                    while outline.is(last + 1, ".") && last < start {
                        last += 2;
                    }
                    open.push((outline.other(start), outline.word(last)));
                }
            }
            // `typealias Answer = Bool`
            "typealias" if open.is_empty() && is_ours(outline, at + 2) => return Some(true),
            "func" | "let" | "var" | "typealias" => {}
            _ => continue,
        }
        if outline.keyword(at - 1) == "extension" {
            continue;
        }
        let mut open = at + 1;
        while open < at + 32 && !matches!(outline.word(open), "(" | "{" | "}" | "=") {
            open += 1;
        }
        let is_method = |(name, first): &(&str, &str)| {
            *name == word && (outline.is(open + 1, first) || name.starts_with("perform"))
        };
        let is_type = !matches!(outline.keyword(at - 1), "func" | "let" | "var");
        if word.starts_with("SecTrust")
            || word.starts_with("SecCertificate")
            || word.starts_with("SecPolicy")
            || SYSTEM.contains(&word)
            || super::EVALUATORS.contains(&word)
            || super::VALIDATES.iter().any(is_method)
            || is_type && OURS.contains(&word)
        {
            return Some(true);
        }
    }
    Some(false)
}

/// Whether what servers are checked by is surely fine: certificates that come with the
/// app, and the rules for the host that is asked about. Each word that says what they are
/// is one of the system for that, or a constant whose value is made of such words.
fn are_known(outline: &Outline, calls: &[u32]) -> Option<bool> {
    let names = Names::new(outline, (0, outline.count()))?;
    for is_policy in [false, true] {
        let mut open = Vec::new();
        for call in calls {
            if outline.is(*call, POLICIES) != is_policy {
                continue;
            }
            let end = outline.other(call + 1);
            let mut at = call + 2;
            while at < end && !outline.is(at, ",") {
                outline.budget.spend(1)?;
                at = outline.next(at);
            }
            // `[]` has no rule for the host.
            if is_policy && !names.leads_to(outline, (at, end), "SecPolicyCreateSSL")? {
                return Some(false);
            }
            open.push((at, end));
        }
        if !names.are_known(outline, open, is_policy)? {
            return Some(false);
        }
    }
    Some(true)
}

/// `import struct Shop.Kind` declares nothing.
fn is_brought(outline: &Outline, at: u32) -> bool {
    outline.keyword(at.saturating_sub(2)) == "import"
}

/// Whether a type is one of those that an answer has: `Bool`, `(Swift.Bool)`.
fn is_ours(outline: &Outline, from: u32) -> bool {
    let is_around = |at: u32| {
        matches!(
            outline.word(at),
            "(" | ")" | "." | "<" | ">" | "?" | "!" | "Optional" | "Security" | "Swift"
        )
    };
    let after = |from: u32| (from..from + 8).find(|at| !is_around(*at));
    // `(Bool) -> Void` is a function.
    after(from).is_some_and(|at| {
        OURS.contains(&outline.word(at)) && after(at + 1).is_none_or(|next| !outline.is(next, "->"))
    })
}

/// Whether an operator of the program can stand in for one that a condition has:
/// `func && (a: Bool, b: Bool) -> Bool`. It surely can't if it is for a type of its own.
fn is_own_operator(
    outline: &Outline,
    at: u32,
    types: &HashSet<&str>,
    within: &str,
) -> Option<bool> {
    let word = outline.word(at);
    if !matches!(
        word,
        "&&" | "||" | "!" | "==" | "!=" | "~" | "~=" | "?" | "??"
    ) {
        return Some(false);
    }
    let mut open = at + 1;
    while open < outline.count() && !matches!(outline.word(open), "(" | "{" | "}") {
        outline.budget.spend(1)?;
        open += 1;
    }
    if !outline.is(open, "(") {
        return Some(true);
    }
    // `func == <T>(a: T, b: T)`
    let is_open = open > at + 1;
    let close = outline.other(open);
    outline.budget.spend(close.saturating_sub(open) as usize)?;
    if (open..close).any(|at| outline.is(at, "inout")) {
        return Some(true);
    }
    // One that changes nothing is of no use for `??`: what it says isn't taken.
    if word.starts_with('?') {
        return Some(false);
    }
    for at in open..close {
        if OURS.contains(&outline.word(at)) {
            return Some(true);
        }
        if !outline.is(at, ":") {
            continue;
        }
        let mut name = at + 1;
        let is_simple = !is_open && !outline.is(name + 1, ".");
        while outline.is(name + 1, ".") && name < close {
            outline.budget.spend(1)?;
            name += 2;
        }
        // `[Shop]` is a list. `Self` can be anything in what many types share. Another name
        // for a type of the system is found where it is declared, if that isn't in a type.
        let is_known = match outline.word(name) {
            "[" => true,
            "Self" => types.contains(within),
            name => types.contains(name) || is_simple && outline.kind(at + 1) == Some(Kind::Word),
        };
        if !is_known || outline.is(name, "Optional") {
            return Some(true);
        }
    }
    Some(false)
}
