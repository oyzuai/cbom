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

    /// Whether what is declared can only have one value: not `var trust: SecTrust { … }`.
    pub fn has_one_value(&self, outline: &Outline, one: &Declared) -> bool {
        let is_plain = |(_, to): Value| !outline.is(to, "{");
        one.is_constant || one.value.is_some_and(is_plain)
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

/// What can be set without taking a server that wasn't taken before.
const HARMLESS: &[&str] = &[
    "SecTrustSetAnchorCertificatesOnly",
    "SecTrustSetNetworkFetchAllowed",
    "SecTrustSetOCSPResponse",
    "SecTrustSetSignedCertificateTimestamps",
];
/// With these, a name can mean something else than what the code says.
const REPLACES: &[&str] = &[
    // What these write into the program isn't in its source.
    "BuildToolPlugin",
    "XcodeBuildToolPlugin",
    "#externalMacro",
    "CFBundleGetDataPointerForName",
    "CFBundleGetDataPointersForNames",
    "CFBundleGetFunctionPointerForName",
    "CFBundleGetFunctionPointersForNames",
    "NSAddressOfSymbol",
    "_dynamicReplacement",
    "_extern",
    "_silgen_name",
    "class_addMethod",
    "class_addMethodsBulk",
    "class_copyMethodList",
    "class_replaceMethod",
    "class_replaceMethodsBulk",
    "class_replaceProperty",
    "dlsym",
    "method_exchangeImplementations",
    "method_setImplementation",
    "object_setClass",
    "rebind_symbols",
    "rebind_symbols_image",
];
/// What a method in Objective-C is called that leads to the server, or that makes a
/// credential for one.
const SELECTORS: &[&str] = &[
    "credentialForTrust",
    "initWithTrust",
    "protectionSpace",
    "serverTrust",
];
/// Those that make one.
const MAKES: &[&str] = &["credentialForTrust", "initWithTrust"];

/// Types that an answer of the system has.
const OURS: &[&str] = &["Bool", "CFError", "SecTrustResultType"];

/// Whether a file has something of its own that is called like what asks the system.
pub(in crate::crypto::mobile) fn is_replaced(outline: &Outline) -> Option<bool> {
    let mut types = HashSet::new();
    for at in 1..outline.count() {
        outline.budget.spend(1)?;
        let word = outline.word(at);
        // Which certificates and rules a program sets isn't always known, so any may take
        // a server that the system wouldn't.
        let is_set = word.starts_with("SecTrustSet") && !HARMLESS.contains(&word);
        if is_set || REPLACES.contains(&word) || outline.text(at).is_some_and(is_answer) {
            return Some(true);
        }
        if is_shadowed(outline, at) || has_parameter(outline, at)? {
            return Some(true);
        }
        if gives_server(outline, at)? || has_own_credential(outline, at)? {
            return Some(true);
        }
        let is_type = matches!(
            outline.keyword(at - 1),
            "class" | "struct" | "enum" | "actor"
        );
        if is_type && !is_brought(outline, at) {
            types.insert(outline.word(at));
        }
    }
    // The types that are open here, and where they end.
    let mut open: Vec<(u32, &str)> = Vec::new();
    for at in 1..outline.count() {
        outline.budget.spend(1)?;
        while open.last().is_some_and(|(end, _)| *end <= at) {
            open.pop();
        }
        let word = outline.word(at);
        match outline.keyword(at - 1) {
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
            || super::ASKS_WITH.iter().any(|(name, _)| *name == word)
            || super::EVALUATORS.contains(&word)
            || super::VALIDATES.iter().any(is_method)
            || is_type && OURS.contains(&word)
        {
            return Some(true);
        }
    }
    Some(false)
}

/// Whether a file can get a credential from a method or function that is only named when
/// it runs: `perform(Selector(("credentialForTrust:")), with: trust)`.
pub(in crate::crypto::mobile) fn names_method(outline: &Outline) -> Option<bool> {
    let makes = |text: &str| MAKES.iter().any(|name| text.contains(name));
    for at in 1..outline.count() {
        outline.budget.spend(1)?;
        if REPLACES.contains(&outline.word(at))
            || outline.text(at).is_some_and(makes)
            || is_open_selector(outline, at)
            || has_own_credential(outline, at)?
        {
            return Some(true);
        }
    }
    Some(false)
}

/// The name of a function that says or changes what the system says, as a text.
fn is_answer(text: &str) -> bool {
    let name = text.trim_start_matches('_');
    let is_answer = name.starts_with("SecTrustSet") || name.starts_with("SecTrustEvaluate");
    is_answer && name.bytes().all(|byte| byte.is_ascii_alphanumeric()) && !HARMLESS.contains(&name)
}

/// Whether it is one of the types that the system asks with.
fn is_asker(word: &str) -> bool {
    super::ASKS_WITH.iter().any(|(name, _)| *name == word)
}

/// Whether what is declared here can be about any type, and calls that one like one of
/// the system: `struct Check<URLProtectionSpace> {`. An `extension Check<Own>` says
/// elsewhere what it is.
fn has_parameter(outline: &Outline, at: u32) -> Option<bool> {
    let mut open = match outline.keyword(at) {
        "actor" | "class" | "enum" | "func" | "macro" | "protocol" | "struct" | "typealias" => {
            at + 2
        }
        "init" | "subscript" => at + 1,
        _ => return Some(false),
    };
    // `init?<T>`, and an operator of more than one sign.
    while outline.kind(open) == Some(Kind::Sign) && !outline.word(open).starts_with('<') {
        outline.budget.spend(1)?;
        open += 1;
    }
    if !outline.is(open, "<") {
        return Some(false);
    }
    let (mut depth, mut is_name) = (1_usize, true);
    let mut at = open + 1;
    while at < outline.count() {
        outline.budget.spend(1)?;
        match outline.word(at) {
            "{" | "}" | ";" => break,
            "," if depth == 1 => is_name = true,
            ":" if depth == 1 => is_name = false,
            word if word.bytes().all(|byte| byte == b'<') => depth += word.len(),
            word if word.bytes().all(|byte| byte == b'>') => {
                depth = depth.saturating_sub(word.len());
                if depth == 0 {
                    break;
                }
            }
            word if is_name && depth == 1 && is_asker(word) => return Some(true),
            _ => {}
        }
        at = outline.next(at);
    }
    Some(false)
}

/// Whether a method is chosen by a name that isn't written there, so it can be one that
/// makes a credential.
fn is_open_selector(outline: &Outline, at: u32) -> bool {
    match outline.word(at) {
        "NSExpression" => outline.is(at + 1, "(") && outline.is(at + 2, "forFunction"),
        "NSSelectorFromString" | "sel_getUid" | "sel_registerName" => {
            !outline.is(at + 1, "(") || !is_text(outline, at + 1)
        }
        "Selector" if outline.is(at + 1, "(") => !is_text(outline, at + 1),
        // `Selector.init`, `typealias Name = Selector`
        "Selector" => outline.is(at + 1, ".") || outline.is(at - 1, "="),
        _ => false,
    }
}

/// `("name")`, `(("name"))`
fn is_text(outline: &Outline, mut open: u32) -> bool {
    if outline.is(open + 1, "(") {
        open += 1;
    }
    outline.text(open + 1).is_some() && outline.is(open + 2, ")")
}

/// Whether a name of the system is used here in a way that can give it another meaning.
fn is_shadowed(outline: &Outline, at: u32) -> bool {
    let word = outline.word(at);
    if outline.kind(at) != Some(Kind::Word) {
        return false;
    }
    let before = outline.word(at - 1);
    // `let (SecTrustEvaluateWithError, other) = …`, `import func Own.SecTrustEvaluate`. The
    // one of the system is only called.
    if word.starts_with("SecTrustEvaluate") && !outline.is(at + 1, "(") {
        return !(before == "." && outline.is(at.saturating_sub(2), "Security"));
    }
    if !is_asker(word) {
        return false;
    }
    // `import class Own.URLProtectionSpace`
    if before == "." && outline.keyword(at.saturating_sub(4)) == "import" {
        return !outline.word(at - 2).starts_with("Foundation");
    }
    // `func check<URLProtectionSpace: Own>`, also with `where` or `==`. These aren't:
    // `[URLProtectionSpace: Int]`, `extension URLProtectionSpace: Has`, `case is …:`.
    let is_limited =
        outline.is(at + 1, ":") && !matches!(before, "[" | "." | "extension" | "is" | "as");
    is_limited || before == "associatedtype" || before == "==" || outline.is(at + 1, "==")
}

/// Whether what begins here gives the types of the system another `serverTrust`:
/// `extension NSObject { var serverTrust … }`, `override var serverTrust`, or
/// `@objc(serverTrust)` for a member with another name.
fn gives_server(outline: &Outline, at: u32) -> Option<bool> {
    if outline.is(at, "objc") && outline.is(at - 1, "@") && outline.is(at + 1, "(") {
        for name in at + 2..outline.other(at + 1) {
            outline.budget.spend(1)?;
            if SELECTORS.contains(&outline.word(name)) {
                return Some(true);
            }
        }
    }
    let is_member = |at: u32| {
        matches!(outline.keyword(at - 1), "func" | "let" | "var")
            && super::LEADS_TO.contains(&outline.word(at))
    };
    if is_member(at) {
        // `override @available(iOS 13, *) public internal(set) var`
        let mut before = at - 1;
        while before > 0 {
            outline.budget.spend(1)?;
            before -= 1;
            match outline.word(before) {
                "override" => return Some(true),
                "{" | "}" | ";" | "(" | "[" => break,
                _ if matches!(outline.keyword(before), "func" | "let" | "var") => break,
                _ if outline.kind(before) == Some(Kind::Close) => {
                    before = outline.other(before).min(before);
                }
                _ => {}
            }
        }
    }
    if !matches!(outline.keyword(at - 1), "extension" | "protocol") || is_brought(outline, at) {
        return Some(false);
    }
    let Some(start) = body_of(outline, at, outline.count())? else {
        return Some(false);
    };
    let (mut member, end) = (start + 1, outline.other(start));
    while member < end {
        outline.budget.spend(1)?;
        if is_member(member) || makes_credential(outline, member)? {
            return Some(true);
        }
        member = outline.next(member);
    }
    Some(false)
}

/// `convenience init(trust: SecTrust) {` in an extension counts before the one of the
/// system, and can make a credential for another server.
fn makes_credential(outline: &Outline, at: u32) -> Option<bool> {
    if outline.keyword(at) != "init" {
        return Some(false);
    }
    // `init?<T>(trust: T)`
    let mut open = at + 1;
    while !matches!(outline.word(open), "" | "(" | "{" | "}" | ";") {
        outline.budget.spend(1)?;
        open += 1;
    }
    Some(outline.is(open, "(") && outline.is(open + 1, "trust"))
}

/// Whether what begins here is a credential with an initializer of its own, which can be
/// for another server: `class Own: URLCredential { override init(trust: SecTrust) {`.
fn has_own_credential(outline: &Outline, at: u32) -> Option<bool> {
    // `self.init(trust: …)`, `super.init(trust: …)`
    if outline.is(at, "init") && outline.is(at + 1, "(") && outline.is(at + 2, "trust") {
        let before = outline.word(at.saturating_sub(2));
        let is_passed_on = outline.is(at - 1, ".") && matches!(before, "self" | "super");
        if is_passed_on || outline.keyword(at - 1) == "override" {
            return Some(true);
        }
    }
    if !matches!(outline.keyword(at - 1), "class" | "extension") || is_brought(outline, at) {
        return Some(false);
    }
    let Some(start) = body_of(outline, at, outline.count())? else {
        return Some(false);
    };
    outline.budget.spend(start.saturating_sub(at) as usize)?;
    if !(at..start).any(|name| outline.is(name, "URLCredential")) {
        return Some(false);
    }
    let (mut member, end) = (start + 1, outline.other(start));
    while member < end {
        outline.budget.spend(1)?;
        if outline.keyword(member) == "init" {
            return Some(true);
        }
        member = outline.next(member);
    }
    Some(false)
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
