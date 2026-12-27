//! Whether code in Swift takes a server only when the system trusts it. Asking the
//! system isn't enough: what it says has to decide.

mod names;

use super::super::{
    code::Kind,
    outline::{Link, Outline},
};
use names::Names;
pub(in crate::crypto::mobile) use names::{is_called, is_replaced};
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
/// What the system is told to do with a credential.
const DISPOSITION: &str = "AuthChallengeDisposition";
/// Methods that the system calls to ask about a server.
const DELEGATES: &[&str] = &["urlSession", "webView"];
/// How far a function's name can be from its code.
const MAX_HEAD: usize = 64;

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

/// Where the name is declared that is before the first point, if that is in the
/// function, and all names: `challenge`, `protectionSpace`, `serverTrust`.
type Server<'a> = (Option<u32>, Vec<&'a str>);

/// Whether a credential only gets out if the system trusts the server.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Safe {
    No,
    /// By what the system is told to do with it.
    Told,
    Yes,
}

/// A function, and what its names say.
pub(super) struct Trust<'o, 'a> {
    outline: &'o Outline<'a>,
    within: (u32, u32),
    names: Names<'a>,
    says: HashMap<&'a str, Says>,
    /// Where the system writes to a name, and up to where it did that.
    written: HashMap<&'a str, (u32, u32)>,
    /// It asks the system, whatever it does with the answer.
    pub asks: bool,
    /// About which server, if it is always the same one.
    about: Option<Server<'a>>,
    /// The system was told to trust what it didn't.
    has_exceptions: bool,
}

/// `None` is always too much work here.
impl<'o, 'a> Trust<'o, 'a> {
    pub fn new(outline: &'o Outline<'a>, within: (u32, u32)) -> Option<Self> {
        let mut trust = Self {
            outline,
            within,
            names: Names::new(outline, within)?,
            says: HashMap::new(),
            written: HashMap::new(),
            asks: false,
            about: None,
            has_exceptions: false,
        };
        let mut given = HashMap::new();
        let mut asked = Vec::new();
        for at in within.0..within.1 {
            outline.budget.spend(1)?;
            let word = outline.word(at);
            trust.has_exceptions |= word == EXCEPTIONS;
            if word.starts_with("SecTrust") && trust.is_call(at) {
                trust.asks |= word.starts_with("SecTrustEvaluate");
                if trust.answers(at, &mut given)? {
                    asked.push(at + 1);
                }
            }
        }
        if !trust.asks || trust.has_exceptions {
            return Some(trust);
        }
        for (index, open) in asked.into_iter().enumerate() {
            let about = trust.server((open + 1, trust.part_end(open + 1)?))?;
            if index > 0 && about != trust.about {
                trust.about = None;
                break;
            }
            trust.about = about;
        }
        given.retain(|name, _| trust.names.is_steady(name));
        trust.says.clone_from(&given);
        for _ in 0..ROUNDS {
            trust.says = trust.assigned(&given)?;
        }
        Some(trust)
    }

    fn part_end(&self, from: u32) -> Option<u32> {
        let end = self.outline.other(from - 1);
        Some(self.find(from, end, ",")?.unwrap_or(end))
    }

    /// Which server an expression is about: `challenge.protectionSpace.serverTrust`,
    /// also by another name.
    fn server(&self, (mut from, mut to): (u32, u32)) -> Option<Option<Server<'a>>> {
        let outline = self.outline;
        let mut path = Vec::new();
        for _ in 0..MAX_DEPTH {
            while from < to && outline.is(from, "(") && outline.other(from) + 1 == to {
                outline.budget.spend(1)?;
                (from, to) = (from + 1, to - 1);
            }
            let mut parts = Vec::new();
            let mut is_part = true;
            for at in from..to {
                outline.budget.spend(2)?;
                match outline.word(at) {
                    "!" | "?" if !is_part => {}
                    "." | "?." if !is_part => is_part = true,
                    word if is_part && outline.kind(at) == Some(Kind::Word) => {
                        parts.push(word);
                        is_part = false;
                    }
                    _ => return Some(None),
                }
            }
            if is_part {
                return Some(None);
            }
            path.splice(0..0, parts);
            // `(trust)`
            while outline.is(from, "(") {
                from += 1;
            }
            if !self.names.is_constant(path[0]) {
                return Some(None);
            }
            let Some(declared) = self.names.declared(outline, from)? else {
                return Some(Some((None, path)));
            };
            match declared.value {
                // `let trust = challenge.protectionSpace.serverTrust`
                Some(value) if self.names.is_path(outline, value)? => {
                    (from, to) = value;
                    path.remove(0);
                }
                _ => return Some(Some((Some(declared.at), path))),
            }
        }
        Some(None)
    }

    pub fn outline_end(&self, open: u32) -> u32 {
        self.outline.other(open)
    }

    /// Whether it asks about the server that is in this expression.
    pub fn is_about(&self, given: (u32, u32)) -> Option<bool> {
        Some(self.about.is_some() && self.server(given)? == self.about)
    }

    /// What a name says at a place where it is used.
    fn says(&self, at: u32) -> Option<Option<Says>> {
        let word = self.outline.word(at);
        let Some(says) = self.says.get(word).copied() else {
            return Some(None);
        };
        // There is no error as long as nobody asked.
        let is_written = match self.written.get(word) {
            Some((from, to)) if says == Says::Error => {
                (*from..*to).contains(&at) && self.is_with(*from, at)?
            }
            _ => true,
        };
        Some((is_written && self.names.is_seen(at)).then_some(says))
    }

    /// Whether what is at the first place is also there when the second one is: no
    /// `#if` ends between them.
    fn is_with(&self, from: u32, to: u32) -> Option<bool> {
        let mut depth = 0_usize;
        for at in from..to {
            self.outline.budget.spend(1)?;
            match self.outline.word(at) {
                "#if" => depth += 1,
                "#endif" | "#else" | "#elseif" if depth == 0 => return Some(false),
                "#endif" => depth -= 1,
                _ => {}
            }
        }
        Some(true)
    }

    fn is_call(&self, at: u32) -> bool {
        let outline = self.outline;
        outline.kind(at) == Some(Kind::Word) && outline.is(at + 1, "(") && !outline.is_own(at)
    }

    /// The names that a call writes its answer to. Whether it is one that answers.
    fn answers(&mut self, call: u32, into: &mut HashMap<&'a str, Says>) -> Option<bool> {
        let outline = self.outline;
        let word = outline.word(call);
        let says = match word {
            TELLS => Says::Error,
            _ if WRITES.contains(&word) => Says::Result,
            TELLS_LATER | WRITES_LATER => {
                // `{ trust, isTrusted, error in`
                let open = outline.other(call + 1) + 1;
                if !outline.is(open, "{") {
                    return Some(true);
                }
                if outline.kind(open + 1) == Some(Kind::Word) {
                    let first = (call + 2, self.part_end(call + 2)?);
                    self.names
                        .set_value(outline.word(open + 1), first, open + 1);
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
                return Some(true);
            }
            _ => return Some(false),
        };
        // `isOpen || SecTrustEvaluateWithError(trust, &error)` may not ask, and there are
        // more ways to say that. `_ = …` and `let ok = …` do.
        let before = outline.keyword(call.saturating_sub(1));
        let last = call.saturating_sub(1);
        // `var error: CFError?` can end the line before.
        let is_ended = outline.kind(last) != Some(Kind::Sign)
            || matches!(outline.word(last), "!" | "?") && outline.is_joined(last);
        let is_ended = is_ended && outline.kind(last) != Some(Kind::Open);
        let is_statement = is_ended && outline.line(last) < outline.line(call);
        let is_sure = match before {
            "=" => {
                let name = call.saturating_sub(2);
                let is_typed = outline.is(name.saturating_sub(1), ":");
                // `shop?.isOpen = …` does nothing without a shop.
                outline.kind(name) == Some(Kind::Word)
                    && !matches!(outline.word(name.saturating_sub(1)), "." | "?.")
                    && (!is_typed || outline.word(name) == "Bool")
            }
            "if" | "guard" | "{" | ";" => true,
            _ => is_statement,
        };
        let until = if is_sure {
            self.names.block_end(call)
        } else {
            call
        };
        for (_, (from, to)) in outline.given(call + 1) {
            outline.budget.spend(4)?;
            if to == from + 2 && outline.is(from, "&") {
                let name = outline.word(from + 1);
                into.insert(name, says);
                let written = self.written.entry(name).or_insert((call, until));
                if written.0 > call {
                    *written = (call, until);
                }
            }
        }
        Some(true)
    }

    /// What each name says by all that is assigned to it.
    fn assigned(&self, given: &HashMap<&'a str, Says>) -> Option<HashMap<&'a str, Says>> {
        let outline = self.outline;
        let mut names = given.clone();
        let mut wrong = HashSet::new();
        let mut all = Vec::new();
        for (name, at, value) in self.names.values() {
            outline.budget.spend(1)?;
            match value {
                Some(value) => all.push((name, at, value, true)),
                // Of a closure that is asked later.
                None if given.contains_key(name) => {}
                None => drop(wrong.insert(name)),
            }
        }
        for equals in self.within.0 + 1..self.within.1 {
            outline.budget.spend(1)?;
            let at = equals - 1;
            let name = outline.word(at);
            let before = outline.word(at.saturating_sub(1));
            let is_other = matches!(before, "." | "?." | "let" | "var" | "," | ":");
            if outline.is(equals, "=") && !is_other && self.names.is_steady(name) {
                let value = (equals + 1, outline.value_end(equals + 1)?);
                all.push((name, at, value, false));
            }
        }
        all.sort_unstable_by_key(|one| one.1);
        for (name, _, (from, to), is_declared) in all {
            let word = if to == from + 1 {
                outline.word(from)
            } else {
                ""
            };
            match given.get(name) {
                Some(Says::Error) => {
                    if !is_declared || word != "nil" {
                        wrong.insert(name);
                    }
                    continue;
                }
                Some(Says::Result) => {
                    let mut value = from..to;
                    outline.budget.spend((to - from) as usize)?;
                    let is_known = |at| {
                        matches!(
                            outline.word(at),
                            "." | "SecTrustResultType"
                                | "invalid"
                                | "deny"
                                | "otherError"
                                | "fatalTrustFailure"
                                | "recoverableTrustFailure"
                        )
                    };
                    if !value.all(is_known) {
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

    /// Whether an expression has only signs whose meaning is known, and no `#if`: what is
    /// after that can be missing.
    fn is_plain(&self, (from, to): (u32, u32)) -> Option<bool> {
        let outline = self.outline;
        outline.budget.spend((to - from) as usize)?;
        if (from..to).any(|at| outline.is(at, "#if")) {
            return Some(false);
        }
        let is_operator = |at: u32| {
            outline.kind(at) == Some(Kind::Sign)
                && !matches!(outline.word(at), "," | "." | "?." | ":" | "@")
        };
        let mut at = from;
        while at < to {
            outline.budget.spend(1)?;
            let is_after = outline.is_joined(at) && at > from;
            let is_known = match outline.word(at) {
                "!" => !is_operator(at + 1) || is_after || outline.is(at + 1, "!"),
                "?" => is_after,
                "&&" | "||" | "==" | "!=" | "=" => {
                    let is_longer = is_operator(at + 1)
                        && outline.is_joined(at + 1)
                        && !outline.is(at + 1, "!");
                    // `error! == nil`
                    let is_more = is_after
                        && is_operator(at - 1)
                        && !matches!(outline.word(at - 1), "!" | "?");
                    !is_longer && !is_more
                }
                "<" | ">" | "<=" | "+" | "-" | "&" => true,
                _ => !is_operator(at),
            };
            if !is_known {
                return Some(false);
            }
            at = outline.next(at);
        }
        Some(true)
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
        if !self.is_plain((from, to))? {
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
            let is_error = self.says(to - 1)? == Some(Says::Error);
            return Some(is_error && !value && to - from <= 4);
        }
        // `[.proceed, .unspecified].contains(result)`
        if outline.is(from, "[") {
            let end = outline.other(from);
            let is_asked = outline.is(end + 1, ".")
                && outline.is(end + 2, "contains")
                && outline.other(end + 3) == to - 1
                && to - 1 == end + 5
                && self.says(end + 4)? == Some(Says::Result);
            return Some(is_asked && value && self.is_trusted((from + 1, end))?);
        }
        let (links, end) = outline.chain_in((from, to))?;
        if end != to || links.len() != 1 {
            return Some(false);
        }
        if links[0].given.is_some() {
            return Some(value && links[0].name == TELLS && self.is_call(from));
        }
        Some(match self.says(from)? {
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
        let says = |(from, to): (u32, u32)| match to == from + 1 {
            true => self.says(from),
            false => Some(None),
        };
        let word = |(from, to): (u32, u32)| match to == from + 1 {
            true => self.outline.word(from),
            false => "",
        };
        for (one, other) in [(left, right), (right, left)] {
            match (word(other), says(one)?) {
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
        let mut conditions = 0_usize;
        while at < end {
            self.outline.budget.spend(1)?;
            match self.outline.keyword(at) {
                "#if" => conditions += 1,
                "#endif" => conditions = conditions.saturating_sub(1),
                "return" | "throw" if conditions == 0 => return Some(true),
                _ => {}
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
            let Some(open) = names::body_of(self.outline, at, end)? else {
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
                let word = outline.keyword(at);
                match word {
                    "if" => {
                        let Some(open) = names::body_of(outline, at + 1, to)? else {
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
                            if self.decided(at, condition, true, place)? {
                                return Some(true);
                            }
                            inner = Some((open + 1, close));
                            break;
                        }
                        let end = self.else_end(close + 1, to)?;
                        let is_no = self.decided(at, condition, false, place)?;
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
                            && self.decided(at, condition, true, place)?
                        {
                            return Some(true);
                        }
                        (at, start) = (end, end);
                        continue;
                    }
                    "guard" => {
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
                        if self.decided(at, condition, !is_inside, place)? {
                            return Some(true);
                        }
                        if is_inside {
                            inner = Some((other + 2, close));
                            break;
                        }
                        (at, start) = (close + 1, close + 1);
                        continue;
                    }
                    "switch" => {
                        let Some(open) = names::body_of(outline, at + 1, to)? else {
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
                        && outline.kind(at) != Some(Kind::Sign)
                        && outline.kind(at.saturating_sub(1)) != Some(Kind::Sign) =>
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

    /// Whether what is asked at `at` tells it, and is there when `place` is.
    fn decided(&self, at: u32, asked: (u32, u32), value: bool, place: u32) -> Option<bool> {
        Some(self.tells(asked, value, MAX_DEPTH)? && self.is_with(at, place)?)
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
                "fallthrough" | "#if" => return whole,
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
            && self.says(asked)? == Some(Says::Result)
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

    /// Whether a credential that is made or used here only gets out if the system trusts
    /// the server, by where it is or by what is said with it.
    pub fn is_safe(&self, at: u32, depth: usize) -> Option<Safe> {
        let Some(depth) = depth.checked_sub(1) else {
            return Some(Safe::No);
        };
        if self.asks && self.decides(at)? {
            return Some(Safe::Yes);
        }
        let outline = self.outline;
        // `completionHandler(isTrusted ? .useCredential : .cancel…, credential)`
        let mut open = at;
        loop {
            outline.budget.spend(1)?;
            // The code of the function begins there.
            open -= 1;
            if open < self.within.0 {
                break;
            }
            match outline.kind(open) {
                Some(Kind::Close) => open = outline.other(open),
                Some(Kind::Open) => break,
                _ => {}
            }
        }
        if outline.is(open, "(") && open >= self.within.0 {
            let end = self.part_end(open + 1)?;
            let is_told = end < at
                && self.is_handed_over(open)?
                && self.is_harmless((open + 1, end), depth)?;
            return Some(if is_told { Safe::Told } else { Safe::No });
        }
        // `let credential = URLCredential(trust: trust)`
        let name = at.saturating_sub(2);
        let word = outline.word(name);
        if !outline.is(at - 1, "=") || !self.names.is_steady(word) || !self.names.has(word) {
            return Some(Safe::No);
        }
        // `credential = …` can be about something outside of the function, that has the
        // name of one in here.
        let is_new = matches!(outline.keyword(name - 1), "let" | "var");
        let is_member = matches!(outline.word(name - 1), "." | "?.");
        if is_member || !is_new && self.names.declared(outline, name)?.is_none() {
            return Some(Safe::No);
        }
        let mut safe = Safe::Yes;
        for other in self.within.0..self.within.1 {
            outline.budget.spend(1)?;
            let is_use = outline.word(other) == word
                && outline.kind(other) == Some(Kind::Word)
                && !outline.is(other + 1, "=")
                && !matches!(outline.word(other - 1), "." | "let" | "var");
            if is_use {
                safe = safe.min(self.is_safe(other, depth)?);
            }
            if safe == Safe::No {
                break;
            }
        }
        Some(safe)
    }

    /// Whether what is in a bracket goes to the system as it is, and not to something
    /// of the program, which can do anything with it: `completionHandler(…)` and
    /// `return (…)` in the method that the system calls.
    fn is_handed_over(&self, open: u32) -> Option<bool> {
        let outline = self.outline;
        let mut func = self.within.0 - 1;
        for step in 0..=MAX_HEAD {
            outline.budget.spend(1)?;
            if func == 0 || step == MAX_HEAD {
                return Some(false);
            }
            func -= 1;
            match outline.kind(func) {
                Some(Kind::Close) => func = outline.other(func),
                Some(Kind::Open) => return Some(false),
                _ if outline.keyword(func) == "func" => break,
                _ => {}
            }
        }
        let takes = func + 2;
        if !DELEGATES.contains(&outline.word(func + 1)) || !outline.is(takes, "(") {
            return Some(false);
        }
        let end = outline.other(takes);
        outline.budget.spend((self.within.0 - func) as usize)?;
        let has = |mut all: std::ops::Range<u32>, word| all.any(|at| outline.is(at, word));
        if !has(takes..end, "didReceive") {
            return Some(false);
        }
        let before = open - 1;
        if outline.keyword(before) == "return" {
            let is_whole = outline.value_end(open)? == outline.other(open) + 1;
            let is_answer = has(end..self.within.0, DISPOSITION);
            return Some(is_whole && is_answer && self.is_own(before)?);
        }
        // `completionHandler: @escaping (URLSession.AuthChallengeDisposition, …) -> Void`
        let word = outline.word(before);
        let is_member = matches!(outline.word(before - 1), "." | "?.");
        if outline.kind(before) != Some(Kind::Word) || is_member || !self.names.is_outside(word) {
            return Some(false);
        }
        for (from, to) in self.split((takes + 1, end), ",")? {
            let Some(colon) = self.find(from, to, ":")? else {
                continue;
            };
            if colon > from && outline.is(colon - 1, word) {
                let first = self.find(colon, to, "(")?.unwrap_or(to);
                let is_function = first < to && outline.is(outline.other(first) + 1, "->");
                return Some(is_function && has(first..outline.other(first), DISPOSITION));
            }
        }
        Some(false)
    }

    /// Whether a `return` is that of the function, and not of a closure in it.
    fn is_own(&self, mut at: u32) -> Option<bool> {
        let outline = self.outline;
        while at > self.within.0 {
            outline.budget.spend(1)?;
            at -= 1;
            match outline.kind(at) {
                Some(Kind::Close) => at = outline.other(at),
                Some(Kind::Open) if !self.is_block(at)? => return Some(false),
                _ => {}
            }
        }
        Some(true)
    }

    /// Whether a bracket opens the block of an `if` or the like.
    fn is_block(&self, open: u32) -> Option<bool> {
        let outline = self.outline;
        if !outline.is(open, "{") {
            return Some(false);
        }
        let mut at = open;
        while at > self.within.0 {
            outline.budget.spend(1)?;
            at -= 1;
            match outline.keyword(at) {
                "else" | "do" => return Some(at + 1 == open),
                "if" | "for" | "while" | "switch" | "catch" => {
                    return Some(names::body_of(outline, at + 1, self.within.1)? == Some(open));
                }
                ";" => return Some(false),
                _ => {}
            }
            match outline.kind(at) {
                Some(Kind::Close) => at = outline.other(at),
                Some(Kind::Open) => return Some(false),
                _ => {}
            }
        }
        Some(false)
    }

    /// Whether this only says to use a credential if the system trusts the server.
    fn is_harmless(&self, (from, to): (u32, u32), depth: usize) -> Option<bool> {
        let outline = self.outline;
        outline.budget.spend(4)?;
        let Some(depth) = depth.checked_sub(1) else {
            return Some(false);
        };
        if let Some(asked) = self.find(from, to, "?")? {
            let Some(colon) = self.find(asked, to, ":")? else {
                return Some(false);
            };
            return Some(
                self.is_harmless((asked + 1, colon), depth)?
                    && self.is_harmless((colon + 1, to), depth)?,
            );
        }
        // `.useCredential`, `URLSession.AuthChallengeDisposition.useCredential`
        let last = to.saturating_sub(1);
        let is_full = to == from + 5
            && outline.is(from, "URLSession")
            && outline.is(from + 1, ".")
            && outline.is(from + 2, DISPOSITION);
        if (to == from + 2 || is_full) && outline.is(last - 1, ".") {
            return match outline.word(last) {
                "cancelAuthenticationChallenge"
                | "performDefaultHandling"
                | "rejectProtectionSpace" => Some(true),
                "useCredential" if self.asks => self.decides(last),
                _ => Some(false),
            };
        }
        // `disposition`
        let name = outline.word(from);
        if to != from + 1 || !self.names.is_steady(name) {
            return Some(false);
        }
        let Some(one) = self.names.declared(outline, from)? else {
            return Some(false);
        };
        let mut has_value = match one.value {
            Some(value) if !self.is_harmless(value, depth)? => return Some(false),
            // It can come from something else.
            None if !one.is_bare => return Some(false),
            value => value.is_some(),
        };
        for equals in self.within.0 + 1..self.within.1 {
            outline.budget.spend(1)?;
            if !outline.is(equals, "=") || self.assigned_name(equals) != name {
                continue;
            }
            has_value = true;
            let value = (equals + 1, outline.value_end(equals + 1)?);
            if !self.is_harmless(value, depth)? {
                return Some(false);
            }
        }
        Some(has_value)
    }

    /// `ok` of `ok = …` and of `let ok: Shop.Kind = …`.
    fn assigned_name(&self, equals: u32) -> &'a str {
        let outline = self.outline;
        let mut at = equals - 1;
        for _ in 0..8 {
            if outline.is(at.saturating_sub(1), ":") {
                return outline.word(at.saturating_sub(2));
            }
            if !outline.is(at.saturating_sub(1), ".") {
                break;
            }
            at = at.saturating_sub(2);
        }
        match at == equals - 1 {
            true => outline.word(at),
            false => "",
        }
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
    pub fn answers_all(&self, throws: bool, server: &'a str) -> Option<Option<bool>> {
        let outline = self.outline;
        let (from, to) = self.within;
        let mut can_refuse = false;
        let mut is_decided = true;
        let mut has_answer = false;
        if self.asks && self.about != Some((None, vec![server])) {
            return Some(Some(false));
        }
        for at in from..to {
            outline.budget.spend(1)?;
            match outline.keyword(at) {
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
                    let is_check = self.is_check(first, server)?;
                    if is_check && is_decided && self.is_beside(at)? && self.is_with(at, to)? {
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

    /// Whether it is given what the method of Alamofire takes, and not one of the
    /// program with the same name.
    fn is_library(&self, check: &Link) -> bool {
        let first = check.given.map_or("", |open| self.outline.word(open + 1));
        let is_same = |(name, label): &(&str, &str)| *name == check.name && *label == first;
        VALIDATES.iter().any(is_same)
    }

    /// Whether this is a call of Alamofire that throws if the system doesn't trust the
    /// server: `trust.af.performDefaultValidation(forHost: host)`.
    fn is_check(&self, at: u32, server: &str) -> Option<bool> {
        let (links, _) = self.outline.chain(at)?;
        if self.names.has(server) {
            return Some(false);
        }
        Some(match &links[..] {
            [trust, of, check] => {
                trust.name == server
                    && trust.given.is_none()
                    && of.name == "af"
                    && check.given.is_some()
                    && self.is_library(check)
            }
            [class, check] => {
                let Some(open) = check.given else {
                    return Some(false);
                };
                class.given.is_some()
                    && EVALUATORS.contains(&class.name)
                    && check.name == "evaluate"
                    && self.outline.word(open + 1) == server
                    && self.outline.is(open + 2, ",")
            }
            _ => false,
        })
    }
}

/// Methods of Alamofire that throw if the system doesn't trust a server, and how the
/// first thing is called that they take.
const VALIDATES: &[(&str, &str)] = &[
    ("evaluate", "afterApplying"),
    ("evaluate", "policies"),
    ("performDefaultValidation", "forHost"),
    ("performValidation", "forHost"),
    ("validate", "policy"),
];
/// Its classes for that.
const EVALUATORS: &[&str] = &[
    "DefaultTrustEvaluator",
    "PinnedCertificatesTrustEvaluator",
    "PublicKeysTrustEvaluator",
    "RevocationTrustEvaluator",
];
