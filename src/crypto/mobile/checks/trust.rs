//! Whether code in Swift takes a server only when the system trusts it. Asking the
//! system isn't enough: what it says has to decide.

use super::super::{code::Kind, outline::Outline};
use std::collections::{HashMap, HashSet};

/// How deep a condition is followed.
const MAX_DEPTH: usize = 32;
/// Names that get their value from other names, one after the other.
const ROUNDS: usize = 3;

/// Says it with what it gives back.
const TELLS: &str = "SecTrustEvaluateWithError";
/// Hands it to a function.
const TELLS_LATER: &str = "SecTrustEvaluateAsyncWithError";
/// Only say whether they could look, and write down what they saw.
const WRITES: &[&str] = &["SecTrustEvaluate", "SecTrustGetTrustResult"];
const WRITES_LATER: &str = "SecTrustEvaluateAsync";
/// Has the system trust what it didn't.
const EXCEPTIONS: &str = "SecTrustSetExceptions";

/// What a name says about the server.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Says {
    /// If it is true, the system trusts it.
    Yes,
    /// If it is false, it does.
    No,
    /// One of the cases of `SecTrustResultType`.
    Result,
    /// There is one if it doesn't.
    Error,
}

/// A function, and what its names say.
pub(super) struct Trust<'o, 'a> {
    outline: &'o Outline<'a>,
    within: (u32, u32),
    names: HashMap<&'a str, Says>,
    /// It asks the system, whatever it does with the answer.
    pub asks: bool,
    /// The system was told to trust what it didn't.
    has_exceptions: bool,
}

/// `None` is always too much work here.
impl<'o, 'a> Trust<'o, 'a> {
    pub fn new(outline: &'o Outline<'a>, within: (u32, u32)) -> Option<Self> {
        let mut trust = Self {
            outline,
            within,
            names: HashMap::new(),
            asks: false,
            has_exceptions: false,
        };
        let mut given = HashMap::new();
        for at in within.0..within.1 {
            outline.budget.spend(1)?;
            let word = outline.word(at);
            trust.has_exceptions |= word == EXCEPTIONS;
            if word.starts_with("SecTrust") && trust.is_call(at) {
                trust.asks |= word.starts_with("SecTrustEvaluate");
                trust.answers(at, &mut given)?;
            }
        }
        if !trust.asks || trust.has_exceptions {
            return Some(trust);
        }
        trust.names.clone_from(&given);
        for _ in 0..ROUNDS {
            trust.names = trust.assigned(&given)?;
        }
        Some(trust)
    }

    fn is_call(&self, at: u32) -> bool {
        let outline = self.outline;
        outline.kind(at) == Some(Kind::Word) && outline.is(at + 1, "(") && !outline.is_own(at)
    }

    /// The names that a call writes its answer to.
    fn answers(&self, call: u32, into: &mut HashMap<&'a str, Says>) -> Option<()> {
        let outline = self.outline;
        let word = outline.word(call);
        let says = match word {
            TELLS => Says::Error,
            _ if WRITES.contains(&word) => Says::Result,
            TELLS_LATER | WRITES_LATER => {
                // `{ trust, isTrusted, error in`
                let open = outline.other(call + 1) + 1;
                if !outline.is(open, "{") {
                    return Some(());
                }
                let says: &[_] = match word {
                    TELLS_LATER => &[None, Some(Says::Yes), Some(Says::Error)],
                    _ => &[None, Some(Says::Result)],
                };
                let mut at = open + 1;
                for says in says {
                    outline.budget.spend(4)?;
                    if outline.kind(at) != Some(Kind::Word) {
                        break;
                    }
                    if let Some(says) = says {
                        into.insert(outline.word(at), *says);
                    }
                    if !outline.is(at + 1, ",") {
                        break;
                    }
                    at += 2;
                }
                return Some(());
            }
            _ => return Some(()),
        };
        for (_, (from, to)) in outline.given(call + 1) {
            outline.budget.spend(4)?;
            if to == from + 2 && outline.is(from, "&") {
                into.insert(outline.word(from + 1), says);
            }
        }
        Some(())
    }

    /// What each name says by all that is assigned to it.
    fn assigned(&self, given: &HashMap<&'a str, Says>) -> Option<HashMap<&'a str, Says>> {
        let outline = self.outline;
        let mut names = given.clone();
        let mut wrong = HashSet::new();
        for equals in self.within.0 + 1..self.within.1 {
            outline.budget.spend(1)?;
            if !outline.is(equals, "=") {
                continue;
            }
            let mut name = equals - 1;
            if equals >= 3 && outline.is(equals - 2, ":") {
                // `let isTrusted: Bool = …`
                name = equals - 3;
            }
            let is_declared = matches!(outline.word(name.saturating_sub(1)), "let" | "var");
            let (from, to) = (equals + 1, outline.value_end(equals + 1)?);
            let name = outline.word(name);
            let word = if to == from + 1 {
                outline.word(from)
            } else {
                ""
            };
            match given.get(name) {
                Some(Says::Error) => {
                    // `if let error = error`
                    if !is_declared {
                        wrong.insert(name);
                    }
                    continue;
                }
                Some(Says::Result) => {
                    let mut value = from..to;
                    outline.budget.spend((to - from) as usize)?;
                    if value.any(|at| matches!(outline.word(at), "proceed" | "unspecified")) {
                        wrong.insert(name);
                    }
                    continue;
                }
                _ => {}
            }
            let says = if self.tells((from, to), true, MAX_DEPTH)? {
                Says::Yes
            } else if self.tells((from, to), false, MAX_DEPTH)? {
                Says::No
            } else {
                // What it is before anyone was asked.
                match word {
                    "false" | "true" => {
                        let safe = if word == "false" { Says::Yes } else { Says::No };
                        if *names.entry(name).or_insert(safe) != safe {
                            wrong.insert(name);
                        }
                    }
                    _ => {
                        wrong.insert(name);
                    }
                }
                continue;
            };
            if *names.entry(name).or_insert(says) != says {
                wrong.insert(name);
            }
        }
        names.retain(|name, _| !wrong.contains(name));
        Some(names)
    }

    /// The parts of an expression between these signs.
    fn split(&self, (from, to): (u32, u32), sign: &str) -> Option<Vec<(u32, u32)>> {
        let mut all = Vec::new();
        let (mut start, mut at) = (from, from);
        while at < to {
            self.outline.budget.spend(1)?;
            if self.outline.is(at, sign) {
                all.push((start, at));
                start = at + 1;
            }
            at = self.outline.next(at);
        }
        all.push((start, to));
        Some(all)
    }

    /// Whether the system trusts the server if this expression is `value`.
    fn tells(&self, (mut from, mut to): (u32, u32), value: bool, depth: usize) -> Option<bool> {
        let outline = self.outline;
        outline.budget.spend(4)?;
        let Some(depth) = depth.checked_sub(1) else {
            return Some(false);
        };
        while from < to && outline.is(from, "(") && outline.other(from) + 1 == to {
            outline.budget.spend(1)?;
            (from, to) = (from + 1, to - 1);
        }
        if from >= to || self.has_exceptions {
            return Some(false);
        }
        for (sign, all_true) in [(",", true), ("||", false), ("&&", true)] {
            let parts = self.split((from, to), sign)?;
            if parts.len() == 1 {
                continue;
            }
            // One of these is enough if all are known to be so.
            let is_one_enough = all_true == value;
            for part in parts {
                if self.tells(part, value, depth)? == is_one_enough {
                    return Some(is_one_enough);
                }
            }
            return Some(!is_one_enough);
        }
        if outline.is(from, "!") {
            return self.tells((from + 1, to), !value, depth);
        }
        for (sign, is_same) in [("==", true), ("!=", false)] {
            if let [left, right] = self.split((from, to), sign)?[..] {
                return self.compares(left, right, value == is_same, depth);
            }
        }
        // `if let error = error`
        if matches!(outline.word(from), "let" | "var") {
            let name = outline.word(to - 1);
            let is_error = self.names.get(name) == Some(&Says::Error);
            return Some(is_error && !value && to - from <= 4);
        }
        // `[.proceed, .unspecified].contains(result)`
        if outline.is(from, "[") {
            let end = outline.other(from);
            let is_asked = outline.is(end + 1, ".")
                && outline.is(end + 2, "contains")
                && outline.other(end + 3) == to - 1
                && to - 1 == end + 5
                && self.names.get(outline.word(end + 4)) == Some(&Says::Result);
            return Some(is_asked && value && self.is_trusted((from + 1, end))?);
        }
        let (links, end) = outline.chain_in((from, to))?;
        if end != to || links.len() != 1 {
            return Some(false);
        }
        if links[0].given.is_some() {
            return Some(value && links[0].name == TELLS && self.is_call(from));
        }
        Some(match self.names.get(links[0].name) {
            Some(Says::Yes) => value,
            Some(Says::No) => !value,
            _ => false,
        })
    }

    /// The same for two that are, or aren't, the same.
    fn compares(
        &self,
        left: (u32, u32),
        right: (u32, u32),
        is_same: bool,
        depth: usize,
    ) -> Option<bool> {
        let word = |(from, to): (u32, u32)| match to == from + 1 {
            true => self.outline.word(from),
            false => "",
        };
        for (one, other) in [(left, right), (right, left)] {
            match (word(other), self.names.get(word(one))) {
                ("true", _) => return self.tells(one, is_same, depth),
                ("false", _) => return self.tells(one, !is_same, depth),
                ("nil", Some(Says::Error)) => return Some(is_same),
                (_, Some(Says::Result)) => return Some(is_same && self.is_trusted(other)?),
                _ => {}
            }
        }
        Some(false)
    }

    /// `.proceed`, `SecTrustResultType.unspecified`, or both.
    fn is_trusted(&self, (from, to): (u32, u32)) -> Option<bool> {
        self.outline
            .budget
            .spend(to.saturating_sub(from) as usize)?;
        let mut words = (from..to).map(|at| self.outline.word(at));
        let is_known = words.all(|word| {
            matches!(
                word,
                "." | "," | "SecTrustResultType" | "proceed" | "unspecified"
            )
        });
        Some(is_known && from < to)
    }

    /// Whether code always leaves the function: `{ cancel(); return }`.
    fn leaves(&self, open: u32) -> Option<bool> {
        let (mut at, end) = (open + 1, self.outline.other(open));
        while at < end {
            self.outline.budget.spend(1)?;
            if self.outline.kind(at) == Some(Kind::Word)
                && matches!(self.outline.word(at), "return" | "throw" | "fatalError")
            {
                return Some(true);
            }
            at = self.outline.next(at);
        }
        Some(false)
    }

    /// The first of these beside `at`, before `end`.
    fn find(&self, mut at: u32, end: u32, word: &str) -> Option<Option<u32>> {
        while at < end {
            self.outline.budget.spend(1)?;
            if self.outline.is(at, word) {
                return Some(Some(at));
            }
            at = self.outline.next(at);
        }
        Some(None)
    }

    /// Where an `else` with all behind it ends.
    fn else_end(&self, mut at: u32, end: u32) -> Option<u32> {
        while self.outline.is(at, "else") {
            let Some(open) = self.find(at, end, "{")? else {
                break;
            };
            at = self.outline.other(open) + 1;
        }
        Some(at)
    }

    /// Whether code only gets to a place if the system trusts the server.
    pub fn decides(&self, place: u32) -> Option<bool> {
        if !self.asks || self.has_exceptions {
            return Some(false);
        }
        let outline = self.outline;
        let (mut from, mut to) = self.within;
        loop {
            let mut inner = None;
            // Where the expression begins that may be asked with `?`.
            let mut start = from;
            let mut at = from;
            while at < place && at < to {
                outline.budget.spend(2)?;
                let word = match outline.kind(at) {
                    Some(Kind::Text) => "",
                    _ => outline.word(at),
                };
                let is_first = at == 0 || !outline.is(at - 1, ".");
                match word {
                    "if" if is_first => {
                        let Some(open) = self.find(at + 1, to, "{")? else {
                            at += 1;
                            continue;
                        };
                        let condition = (at + 1, open);
                        if place < open {
                            at += 1;
                            continue;
                        }
                        let close = outline.other(open);
                        if place < close {
                            if self.tells(condition, true, MAX_DEPTH)? {
                                return Some(true);
                            }
                            inner = Some((open + 1, close));
                            break;
                        }
                        let end = self.else_end(close + 1, to)?;
                        let is_no = self.tells(condition, false, MAX_DEPTH)?;
                        if place < end {
                            if is_no {
                                return Some(true);
                            }
                            at = close + 2;
                            continue;
                        }
                        if is_no && self.leaves(open)? {
                            return Some(true);
                        }
                        let other = close + 2;
                        if end > close + 1
                            && outline.is(other, "{")
                            && self.leaves(other)?
                            && self.tells(condition, true, MAX_DEPTH)?
                        {
                            return Some(true);
                        }
                        (at, start) = (end, end);
                        continue;
                    }
                    "guard" if is_first => {
                        let Some(other) = self.find(at + 1, to, "else")? else {
                            at += 1;
                            continue;
                        };
                        if place < other {
                            at += 1;
                            continue;
                        }
                        let condition = (at + 1, other);
                        let close = outline.other(other + 1);
                        let is_inside = place < close;
                        if self.tells(condition, !is_inside, MAX_DEPTH)? {
                            return Some(true);
                        }
                        if is_inside {
                            inner = Some((other + 2, close));
                            break;
                        }
                        (at, start) = (close + 1, close + 1);
                        continue;
                    }
                    "switch" if is_first => {
                        let Some(open) = self.find(at + 1, to, "{")? else {
                            at += 1;
                            continue;
                        };
                        let close = outline.other(open);
                        if place > open && place < close {
                            let Some(within) = self.case(at + 1, open, place)? else {
                                return Some(true);
                            };
                            inner = Some(within);
                            break;
                        }
                    }
                    "?" => {
                        let end = outline.value_end(at)?.min(to);
                        let colon = self.find(at, end, ":")?.unwrap_or(end);
                        if place < end && self.tells((start, at), place < colon, MAX_DEPTH)? {
                            return Some(true);
                        }
                    }
                    "," | ";" | "=" | "return" | ":" => start = at + 1,
                    _ if outline.line(at) > outline.line(at.saturating_sub(1))
                        && !matches!(word, "&&" | "||" | "==" | "!=" | ".") =>
                    {
                        start = at;
                    }
                    _ => {}
                }
                let next = outline.next(at);
                if next > place && next > at + 1 {
                    inner = Some((at + 1, next - 1));
                    break;
                }
                at = next;
            }
            match inner {
                Some(within) => (from, to) = within,
                None => return Some(false),
            }
        }
    }

    /// Where the case of a `switch` goes that has a place in it. `None` within if
    /// the system trusts the server there.
    fn case(&self, asked: u32, open: u32, place: u32) -> Option<Option<(u32, u32)>> {
        let outline = self.outline;
        let close = outline.other(open);
        let whole = Some(Some((open + 1, close)));
        let (mut at, mut last) = (open + 1, None);
        while at < close {
            outline.budget.spend(1)?;
            match outline.word(at) {
                // It can come here from another case.
                "fallthrough" => return whole,
                "case" | "default" if at < place => last = Some(at),
                _ => {}
            }
            at = outline.next(at);
        }
        let Some(case) = last else {
            return whole;
        };
        let Some(colon) = self.find(case, close, ":")? else {
            return whole;
        };
        let pattern = (case + 1, colon);
        let is_result = open == asked + 1
            && self.names.get(outline.word(asked)) == Some(&Says::Result)
            && self.is_trusted(pattern)?;
        let is_yes = colon == case + 2
            && match outline.word(case + 1) {
                "true" => self.tells((asked, open), true, MAX_DEPTH)?,
                "false" => self.tells((asked, open), false, MAX_DEPTH)?,
                _ => false,
            };
        if is_result || is_yes {
            return Some(None);
        }
        Some(Some((colon + 1, close)))
    }

    /// Whether it always gets here, if it wasn't left before.
    fn is_beside(&self, place: u32) -> Option<bool> {
        let mut at = self.within.0;
        while at < place {
            self.outline.budget.spend(1)?;
            at = self.outline.next(at);
        }
        Some(at == place)
    }

    /// Whether a function that says yes or no, or throws, takes every server, and
    /// whether that is certain. `None` within if it doesn't.
    pub fn answers_all(&self, throws: bool) -> Option<Option<bool>> {
        let outline = self.outline;
        let (from, to) = self.within;
        let mut can_refuse = false;
        let mut is_decided = true;
        let mut has_answer = false;
        for at in from..to {
            outline.budget.spend(1)?;
            if outline.kind(at) != Some(Kind::Word) {
                continue;
            }
            match outline.word(at) {
                "throw" if throws => can_refuse = true,
                "return" if throws => is_decided &= self.decides(at)?,
                "try" if throws && !outline.is(at + 1, "?") => {
                    can_refuse = true;
                    // `try trust.af.performDefaultValidation(forHost: host)`
                    let first = if outline.is(at + 1, "!") {
                        at + 2
                    } else {
                        at + 1
                    };
                    let (links, _) = outline.chain(first)?;
                    let name = links.last().map_or("", |link| link.name);
                    let is_check = VALIDATES.iter().any(|start| name.starts_with(start));
                    if is_check && is_decided && self.is_beside(at)? {
                        return Some(None);
                    }
                }
                "return" if !throws => {
                    has_answer = true;
                    let value = (at + 1, outline.value_end(at + 1)?);
                    match outline.word(at + 1) {
                        "false" => can_refuse = true,
                        "true" if value.1 == at + 2 => is_decided &= self.decides(at)?,
                        _ => {
                            can_refuse = true;
                            is_decided &=
                                self.tells(value, true, MAX_DEPTH)? || self.decides(at)?;
                        }
                    }
                }
                _ => {}
            }
        }
        if throws {
            if !can_refuse {
                return Some(Some(true));
            }
            let is_decided = is_decided && self.decides(to)?;
            return Some((!is_decided).then_some(false));
        }
        if !has_answer {
            // Only what it gives back: `{ true }`.
            let is_decided = self.tells((from, to), true, MAX_DEPTH)?;
            let is_yes = to == from + 1 && outline.is(from, "true");
            return Some((!is_decided).then_some(is_yes));
        }
        Some((!is_decided).then_some(!can_refuse))
    }
}

/// Beginnings of the methods that throw if they don't trust a server.
const VALIDATES: &[&str] = &["evaluate", "perform", "validate"];
