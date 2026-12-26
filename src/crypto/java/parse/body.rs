//! What is known of the code of a method that says whether to go on with a
//! connection, by its words alone. The words are known to be a program's, with
//! all brackets closed.

use super::{Budget, Token, What, ARROW, LOGIC};
use crate::crypto::java::checks::{Asked, Body};

/// Calls that check nothing, by name alone: what they are called on isn't known.
const HARMLESS: &[&str] = &[
    "add",
    "append",
    "asList",
    "checkValidity",
    "config",
    "contains",
    "d",
    "debug",
    "e",
    "equals",
    "equalsIgnoreCase",
    "error",
    "fine",
    "finer",
    "finest",
    "format",
    "hasNext",
    "hashCode",
    "i",
    "info",
    "isDebugEnabled",
    "isEmpty",
    "isInfoEnabled",
    "iterator",
    "join",
    "length",
    "log",
    "next",
    "print",
    "printStackTrace",
    "println",
    "requireNonNull",
    "severe",
    "size",
    "stream",
    "super",
    "this",
    "trace",
    "v",
    "valueOf",
    "w",
    "warn",
    "warning",
];
/// Words in front of a bracket that aren't called.
const WORDS: &[&str] = &[
    "catch",
    "for",
    "if",
    "switch",
    "synchronized",
    "try",
    "while",
];

struct Walk<'a, 'b> {
    asked: Asked,
    tokens: &'b [Token<'a>],
    closes: &'b [u32],
    at: usize,
    budget: &'b Budget,
    body: Body,
}

/// From the token behind the bracket that opens it to the one that closes it.
/// `None` when it is too much work.
pub(super) fn read(
    asked: Asked,
    tokens: &[Token],
    closes: &[u32],
    (from, to): (usize, usize),
    budget: &Budget,
) -> Option<Body> {
    let mut walk = Walk {
        asked,
        tokens,
        closes,
        at: from,
        budget,
        body: Body::default(),
    };
    let falls = walk.all(to, true)?;
    walk.body.escapes |= falls;
    Some(walk.body)
}

/// The same for a function that is a single expression.
pub(super) fn answer(
    asked: Asked,
    tokens: &[Token],
    closes: &[u32],
    (from, to): (usize, usize),
    budget: &Budget,
) -> Option<Body> {
    let mut walk = Walk {
        asked,
        tokens,
        closes,
        at: from,
        budget,
        body: Body::default(),
    };
    walk.says(to, true)?;
    Some(walk.body)
}

impl<'a> Walk<'a, '_> {
    fn what(&self, at: usize) -> What<'a> {
        self.tokens.get(at).map_or(What::End, |token| token.what)
    }

    fn is(&self, sign: u8) -> bool {
        self.what(self.at) == What::Sign(sign)
    }

    fn is_word(&self, word: &str) -> bool {
        self.what(self.at) == What::Name(word)
    }

    fn close(&self) -> usize {
        self.closes
            .get(self.at)
            .map_or(self.at, |close| (*close as usize).max(self.at))
    }

    /// Where the statement here ends.
    fn end(&self, to: usize) -> Option<usize> {
        let mut at = self.at;
        while at < to && self.what(at) != What::Sign(b';') {
            self.budget.spend(1)?;
            if matches!(self.what(at), What::Sign(b'(' | b'[' | b'{')) {
                at = (self.closes[at] as usize).max(at);
            }
            at += 1;
        }
        Some(at.min(to))
    }

    /// Statements up to a place. What goes in and comes out is whether the code
    /// gets there without a check.
    fn all(&mut self, to: usize, mut reaches: bool) -> Option<bool> {
        while self.at < to {
            let before = self.at;
            reaches = self.one(to, reaches)?;
            self.at = self.at.max(before + 1);
        }
        Some(reaches)
    }

    /// What is in the brackets here.
    fn inside(&mut self, reaches: bool) -> Option<bool> {
        let close = self.close();
        self.at += 1;
        let reaches = self.all(close, reaches)?;
        self.at = close + 1;
        Some(reaches)
    }

    /// The value in the brackets here, and whether there is no check in it.
    fn condition(&mut self) -> Option<bool> {
        let close = self.close();
        let is_free = !self.checks(self.at + 1, close)?;
        self.at = close + 1;
        Some(is_free)
    }

    fn one(&mut self, to: usize, reaches: bool) -> Option<bool> {
        self.budget.spend(1)?;
        let What::Name(word) = self.what(self.at) else {
            if self.is(b'{') {
                return self.inside(reaches);
            }
            return self.done(to, reaches);
        };
        let is_label = self.what(self.at + 1) == What::Sign(b':');
        match word {
            "if" => {
                let (mut past, mut reaches) = (false, reaches);
                loop {
                    self.at += 1;
                    reaches &= self.condition()?;
                    past |= self.one(to, reaches)?;
                    if self.at >= to || !self.is_word("else") {
                        return Some(past | reaches);
                    }
                    self.at += 1;
                    if !self.is_word("if") {
                        return Some(past | self.one(to, reaches)?);
                    }
                }
            }
            // It can be left out.
            "for" | "while" => {
                self.at += 1;
                let reaches = reaches & self.condition()?;
                Some(reaches | self.one(to, reaches)?)
            }
            "do" => {
                self.at += 1;
                let reaches = self.one(to, reaches)?;
                self.at += 1;
                Some(reaches & self.condition()?)
            }
            "synchronized" => {
                self.at += 1;
                let reaches = reaches & self.condition()?;
                self.one(to, reaches)
            }
            "switch" => {
                self.at += 1;
                let reaches = reaches & self.condition()?;
                let close = self.close();
                self.at += 1;
                let mut past = reaches;
                while self.at < close {
                    let before = self.at;
                    past |= self.one(close, reaches)?;
                    self.at = self.at.max(before + 1);
                }
                self.at = close + 1;
                Some(past)
            }
            "case" | "default" => {
                // Up to where its code begins.
                while self.at < to && !self.is(b':') && !self.is(ARROW) {
                    self.budget.spend(1)?;
                    self.at += 1;
                }
                self.at += 1;
                Some(reaches)
            }
            "try" => {
                self.at += 1;
                let mut reaches = reaches;
                if self.is(b'(') {
                    reaches &= self.condition()?;
                }
                let mut past = self.inside(reaches)?;
                while self.at < to && self.is_word("catch") {
                    self.at += 1;
                    self.at = self.close() + 1;
                    past |= self.inside(reaches)?;
                }
                if self.at < to && self.is_word("finally") {
                    self.at += 1;
                    past = self.inside(past)?;
                }
                Some(past)
            }
            "return" => {
                self.at += 1;
                let end = self.end(to)?;
                self.says(end, reaches)?;
                Some(false)
            }
            "throw" => {
                self.body.throws = true;
                self.at = self.end(to)? + 1;
                Some(false)
            }
            _ if is_label => {
                self.at += 2;
                Some(reaches)
            }
            _ => self.done(to, reaches),
        }
    }

    /// Something that is done, or a value that is kept.
    fn done(&mut self, to: usize, reaches: bool) -> Option<bool> {
        let end = self.end(to)?;
        let has_check = self.checks(self.at, end)?;
        // What gives nothing back throws if something is wrong.
        let is_kept = (self.at..end).any(|at| self.what(at) == What::Sign(b'='));
        self.body.refuses |= has_check && !is_kept;
        self.at = end + 1;
        Some(reaches && !has_check)
    }

    /// A value is given back, which ends here.
    fn says(&mut self, end: usize, reaches: bool) -> Option<()> {
        let from = self.at;
        let has_check = self.checks(from, end)?;
        self.body.escapes |= reaches && !has_check;
        self.at = end + 1;
        self.budget.spend(end.saturating_sub(from))?;
        let mut words = (from..end).map(|at| self.what(at));
        let is_one = end == from + 1;
        match self.what(from) {
            What::Name("true") if is_one => self.body.says_yes = true,
            What::Name("false") if is_one => self.body.says_no = true,
            _ if from == end => {}
            // `all || next.verify(host, session)`
            _ if words
                .clone()
                .any(|word| matches!(word, What::Sign(LOGIC | b'?'))) =>
            {
                self.body.says_unknown = true;
            }
            _ if words.any(|word| word == What::Sign(b'(')) => self.body.says_other = true,
            _ => self.body.says_unknown = true,
        }
        Some(())
    }

    /// Whether something is called there that could be a check.
    fn checks(&mut self, from: usize, to: usize) -> Option<bool> {
        self.budget.spend(to.saturating_sub(from))?;
        let mut found = false;
        for at in from..to {
            let What::Name(name) = self.what(at) else {
                continue;
            };
            if self.what(at + 1) != What::Sign(b'(') {
                continue;
            }
            let is_made = at
                .checked_sub(1)
                .is_some_and(|before| self.what(before) == What::Name("new"));
            found |= match self.asked {
                Asked::Page => name == "proceed",
                _ => {
                    let is_harmless = is_made
                        || WORDS.contains(&name)
                        || HARMLESS.contains(&name)
                        || ["get", "to"].iter().any(|start| {
                            let rest = name.strip_prefix(start);
                            rest.is_some_and(|rest| rest.starts_with(char::is_uppercase))
                        });
                    !is_harmless
                }
            };
        }
        self.body.checks |= found;
        Some(found)
    }
}
