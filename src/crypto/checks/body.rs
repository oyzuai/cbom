//! What is known of the code of a method that says whether to go on with a
//! connection, by its words alone. The words are known to be a program's, with
//! all brackets closed.

use crate::Budget;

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
    "fixed",
    "for",
    "foreach",
    "if",
    "lock",
    "switch",
    "synchronized",
    "try",
    "using",
    "when",
    "while",
];

/// Beginnings of what is asked or read by code that looks at a certificate.
const LOOKS: &[&str] = &[
    "Build",
    "Check",
    "Equals",
    "GetCertHash",
    "GetPublicKey",
    "GetRawCertData",
    "SequenceEqual",
    "Thumbprint",
    "Validate",
    "Verify",
];

pub(in crate::crypto) fn looks(name: &str) -> bool {
    LOOKS.iter().any(|start| name.starts_with(start))
}

/// A word or sign of a program, in any language with brackets like those of C.
#[derive(Clone, Copy, PartialEq, Debug)]
pub(in crate::crypto) enum Piece<'a> {
    Word(&'a str),
    Sign(u8),
    /// `->` or `=>`
    Arrow,
    /// `==`, where that is told.
    Same,
    /// `||`, and in Java `&&` too.
    Or,
    And,
    Other,
}

/// The code of a file, with all of its brackets closed.
pub(in crate::crypto) trait Pieces {
    fn piece(&self, at: usize) -> Piece<'_>;
    /// Where the bracket here ends.
    fn close(&self, at: usize) -> usize;
}

/// What is taken to be a check.
#[derive(Clone, Copy, PartialEq, Debug)]
pub(in crate::crypto) enum Check<'a> {
    /// Any call that isn't known to be harmless.
    Calls,
    /// A call by this name.
    Call(&'a str),
    /// A look at this argument, which has what the platform found wrong.
    Argument(&'a str),
}

/// What is known of the code of such a method.
#[derive(Default, Debug)]
pub(in crate::crypto) struct Body {
    /// It can end without a check.
    pub escapes: bool,
    /// It can say yes, or something unknown, without one.
    pub is_free: bool,
    /// There is one.
    pub checks: bool,
    pub throws: bool,
    /// One of these calls gives nothing back, so it throws if something is wrong.
    pub refuses: bool,
    pub says_yes: bool,
    pub says_no: bool,
    /// What a call gave back.
    pub says_other: bool,
    pub says_unknown: bool,
    /// It says yes to a certificate for another name, and whether that is
    /// certain.
    pub takes_name: Option<bool>,
    /// It nests deeper than is read, so not all of it is known.
    pub is_deep: bool,
}

impl Body {
    /// For a method that is told what the platform found wrong, and says whether
    /// to go on: `None` if it isn't seen to turn anything off, and otherwise
    /// whether that is certain.
    pub(in crate::crypto) fn accepts(&self) -> Option<bool> {
        if self.is_deep {
            return Some(false);
        }
        let is_all = self.says_yes && !(self.says_no || self.says_unknown || self.says_other);
        (is_all || self.is_free || self.says_unknown).then_some(is_all && !self.throws)
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Kept {
    Yes,
    No,
    /// One of them, by what the check says.
    Decided,
}

/// Deeper than people nest what they write.
const MAX_DEPTH: usize = 200;
/// What the platform calls it when only the name in a certificate is wrong.
const OTHER_NAME: &str = "RemoteCertificateNameMismatch";

struct Walk<'b, P> {
    check: Check<'b>,
    code: &'b P,
    /// Where the code starts.
    from: usize,
    at: usize,
    budget: &'b Budget,
    /// The last `if` asked something that isn't known, and that is no check.
    by_open: bool,
    /// The last `if` asked whether only the name is wrong, and whether it asked
    /// nothing else.
    by_name: Option<bool>,
    depth: usize,
    body: Body,
}

/// From the token behind the bracket that opens it to the one that closes it.
/// `None` when it is too much work.
pub(in crate::crypto) fn read<P: Pieces>(
    check: Check,
    code: &P,
    (from, to): (usize, usize),
    budget: &Budget,
) -> Option<Body> {
    let mut walk = Walk::new(check, code, from, budget);
    let falls = walk.all(to, true)?;
    walk.body.escapes |= falls;
    Some(walk.body)
}

/// The same for a function that is a single expression.
pub(in crate::crypto) fn answer<P: Pieces>(
    check: Check,
    code: &P,
    (from, to): (usize, usize),
    budget: &Budget,
) -> Option<Body> {
    let mut walk = Walk::new(check, code, from, budget);
    walk.says(to, true)?;
    Some(walk.body)
}

impl<'b, P: Pieces> Walk<'b, P> {
    fn new(check: Check<'b>, code: &'b P, at: usize, budget: &'b Budget) -> Self {
        Self {
            check,
            code,
            from: at,
            at,
            budget,
            by_open: false,
            by_name: None,
            depth: 0,
            body: Body::default(),
        }
    }

    fn what(&self, at: usize) -> Piece<'b> {
        self.code.piece(at)
    }

    fn is(&self, sign: u8) -> bool {
        self.what(self.at) == Piece::Sign(sign)
    }

    fn is_word(&self, word: &str) -> bool {
        self.what(self.at) == Piece::Word(word)
    }

    fn close(&self) -> usize {
        self.code.close(self.at).max(self.at)
    }

    /// Where the statement here ends.
    fn end(&self, to: usize) -> Option<usize> {
        let mut at = self.at;
        while at < to && self.what(at) != Piece::Sign(b';') {
            self.budget.spend(1)?;
            if matches!(self.what(at), Piece::Sign(b'(' | b'[' | b'{')) {
                at = self.code.close(at).max(at);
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

    /// Whether a part of the condition here is a value that others set, such as
    /// `ignore` in `errors != SslPolicyErrors.None && !ignore`.
    fn is_by_open(&mut self) -> Option<bool> {
        if !matches!(self.check, Check::Argument(_)) {
            return Some(false);
        }
        let close = self.close();
        let from = self.at + 1;
        let mut start = from;
        for at in from..=close {
            if at < close && !matches!(self.what(at), Piece::Or | Piece::And) {
                continue;
            }
            let mut part = (start..at).map(|at| self.what(at));
            let is_other = part.any(|piece| {
                matches!(
                    piece,
                    Piece::Sign(b'(') | Piece::Word("null" | "is") | Piece::Other
                )
            });
            if !is_other && start < at && !self.checks(start, at)? {
                return Some(true);
            }
            start = at + 1;
        }
        Some(false)
    }

    /// Whether it asks here if only the name is wrong, and nothing else.
    fn asks_for_name(&self, from: usize, to: usize) -> Option<bool> {
        // `SslPolicyErrors.RemoteCertificateNameMismatch == errors`, too.
        let mut pieces = (from..to).map(|at| self.what(at));
        let is_named = pieces.clone().any(|piece| piece == Piece::Word(OTHER_NAME));
        let mut asks = pieces.clone();
        let is_asked = asks.any(|piece| matches!(piece, Piece::Same | Piece::Word("is")));
        let is_other = |piece| {
            matches!(
                piece,
                Piece::And | Piece::Word("not") | Piece::Sign(b'!' | b'(' | b'?')
            )
        };
        (is_named && is_asked).then(|| !pieces.any(is_other))
    }

    /// The same as [`Self::next`], unless it nests too deep.
    fn one(&mut self, to: usize, reaches: bool) -> Option<bool> {
        self.budget.spend(1)?;
        if self.depth >= MAX_DEPTH {
            self.body.is_deep = true;
            self.at = to;
            return Some(true);
        }
        self.depth += 1;
        let reaches = self.next(to, reaches);
        self.depth -= 1;
        reaches
    }

    /// One statement, with all that is in it.
    fn next(&mut self, to: usize, reaches: bool) -> Option<bool> {
        let Piece::Word(word) = self.what(self.at) else {
            if self.is(b'{') {
                return self.inside(reaches);
            }
            return self.done(to, reaches);
        };
        let is_label = self.what(self.at + 1) == Piece::Sign(b':');
        match word {
            "if" => {
                let (mut past, mut reaches) = (false, reaches);
                loop {
                    self.at += 1;
                    self.by_open = self.is_by_open()?;
                    self.by_name = self.asks_for_name(self.at + 1, self.close());
                    self.budget.spend(self.close() - self.at)?;
                    reaches &= self.condition()?;
                    past |= self.one(to, reaches)?;
                    self.by_name = None;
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
            "for" | "foreach" | "while" => {
                self.at += 1;
                let reaches = reaches & self.condition()?;
                Some(reaches | self.one(to, reaches)?)
            }
            "do" => {
                self.at += 1;
                let reaches = self.one(to, reaches)?;
                if self.at >= to {
                    return Some(reaches);
                }
                self.at += 1;
                Some(reaches & self.condition()?)
            }
            "fixed" | "lock" | "synchronized" | "using"
                if self.what(self.at + 1) == Piece::Sign(b'(') =>
            {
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
                self.by_name = None;
                Some(past)
            }
            "case" | "default" => {
                // `case one: case other: return true;`
                let is_more = self.at > 0 && self.what(self.at - 1) == Piece::Sign(b':');
                self.by_name = self.by_name.filter(|_| is_more);
                // Up to where its code begins.
                while self.at < to && !self.is(b':') && self.what(self.at) != Piece::Arrow {
                    self.budget.spend(1)?;
                    if self.is_word(OTHER_NAME) {
                        self.by_name = Some(true);
                    }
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
                    // `catch (Exception) when (all)`
                    while self.at < to && !self.is(b'{') {
                        self.budget.spend(1)?;
                        self.at = self.close() + 1;
                    }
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
        let is_kept = (self.at..end).any(|at| self.what(at) == Piece::Sign(b'='));
        self.body.refuses |= has_check && !is_kept;
        self.at = end + 1;
        Some(reaches && !has_check)
    }

    /// A value is given back, which ends here.
    fn says(&mut self, end: usize, reaches: bool) -> Option<()> {
        let from = self.at;
        self.at = end + 1;
        self.gives(from, end, reaches)
    }

    /// What the expression here says.
    fn gives(&mut self, mut from: usize, mut end: usize, reaches: bool) -> Option<()> {
        // `return (true);`
        while end > from + 2
            && self.what(from) == Piece::Sign(b'(')
            && self.code.close(from) == end - 1
        {
            self.budget.spend(1)?;
            (from, end) = (from + 1, end - 1);
        }
        if let Some(open) = self.choices(from, end)? {
            return self.chosen(from, open, reaches);
        }
        let has_check = self.checks(from, end)?;
        let is_free = reaches && !has_check;
        self.body.escapes |= is_free;
        if let Some(is_only) = self.asks_for_name(from, end) {
            self.body.takes_name = Some(is_only && self.body.takes_name.unwrap_or(true));
        }
        self.budget.spend(end.saturating_sub(from))?;
        let is_one = end == from + 1;
        let word = match self.what(from) {
            Piece::Word(word) if is_one => self.kept(word, from)?,
            _ => None,
        };
        match word {
            Some(Kept::Yes) => {
                self.body.says_yes = true;
                self.body.is_free |= is_free || self.by_open;
                self.body.takes_name = self.by_name.or(self.body.takes_name);
            }
            Some(Kept::No) => self.body.says_no = true,
            Some(Kept::Decided) => self.body.says_other = true,
            None if from == end => {}
            _ if self.is_open(from, end)? => {
                self.body.says_unknown = true;
                self.body.is_free |= is_free;
            }
            _ => self.body.says_other = true,
        }
        Some(())
    }

    /// Where the choices of `errors switch { … }` begin, if that is all there is.
    fn choices(&self, from: usize, end: usize) -> Option<Option<usize>> {
        if !matches!(self.check, Check::Argument(_)) || self.what(end - 1) != Piece::Sign(b'}') {
            return Some(None);
        }
        self.budget.spend(end - from)?;
        let mut words = from + 1..end;
        let at = words.find(|at| self.what(*at) == Piece::Word("switch"));
        Some(at.map(|at| at + 1).filter(|open| {
            self.what(*open) == Piece::Sign(b'{') && self.code.close(*open) == end - 1
        }))
    }

    /// `errors switch { SslPolicyErrors.None => true, _ => all }`
    fn chosen(&mut self, from: usize, open: usize, reaches: bool) -> Option<()> {
        if self.depth >= MAX_DEPTH {
            self.body.is_deep = true;
            return Some(());
        }
        self.depth += 1;
        let reaches = reaches & !self.checks(from, open)?;
        let close = self.code.close(open);
        let mut at = open + 1;
        while at < close {
            // `SslPolicyErrors.None when all => …`
            let start = at;
            while at < close && self.what(at) != Piece::Arrow {
                self.budget.spend(1)?;
                at += 1;
            }
            let is_named = (start..at).any(|at| self.what(at) == Piece::Word(OTHER_NAME));
            let value = at + 1;
            at = value;
            while at < close && self.what(at) != Piece::Sign(b',') {
                self.budget.spend(1)?;
                if matches!(self.what(at), Piece::Sign(b'(' | b'[' | b'{')) {
                    at = self.code.close(at).max(at);
                }
                at += 1;
            }
            if value < at.min(close) {
                self.by_name = is_named.then_some(true);
                self.gives(value, at.min(close), reaches)?;
                self.by_name = None;
            }
            at += 1;
        }
        self.depth -= 1;
        Some(())
    }

    /// What a variable is by the time it is given back here. `Some(None)` if that
    /// isn't known.
    fn kept(&mut self, name: &str, to: usize) -> Option<Option<Kept>> {
        match name {
            "true" => return Some(Some(Kept::Yes)),
            "false" => return Some(Some(Kept::No)),
            _ => {}
        }
        self.budget.spend(4 * (to - self.from))?;
        let (mut yes, mut no, mut other) = (false, false, false);
        for at in self.from..to {
            if self.what(at) != Piece::Word(name) {
                continue;
            }
            // `this.all`
            if at > self.from && self.what(at - 1) == Piece::Sign(b'.') {
                return Some(None);
            }
            match (self.what(at + 1), self.what(at + 2), self.what(at + 3)) {
                (Piece::Sign(b'='), Piece::Word("true"), Piece::Sign(b';')) => yes = true,
                (Piece::Sign(b'='), Piece::Word("false"), Piece::Sign(b';')) => no = true,
                (Piece::Sign(b';' | b')' | b','), ..) | (Piece::Or, ..) => {
                    let is_handed =
                        at > self.from && matches!(self.what(at - 1), Piece::Word("out" | "ref"));
                    other |= is_handed;
                }
                // Changed or compared in some other way.
                _ => other = true,
            }
        }
        Some(match (yes, no, other) {
            (true, false, false) => Some(Kept::Yes),
            (false, true, false) => Some(Kept::No),
            // The check says which of them it is.
            (true, true, false) if self.body.checks => Some(Kept::Decided),
            _ => None,
        })
    }

    /// Whether something that isn't known decides, and not what a call or the
    /// check says.
    fn is_open(&mut self, from: usize, end: usize) -> Option<bool> {
        let mut words = (from..end).map(|at| self.what(at));
        let is_choice = words.clone().any(|word| word == Piece::Sign(b'?'));
        let is_called = words.clone().any(|word| word == Piece::Sign(b'('));
        let has_or = words.any(|word| word == Piece::Or);
        if !matches!(self.check, Check::Argument(_)) {
            return Some(is_choice || has_or || !is_called);
        }
        if is_choice {
            return Some(true);
        }
        // `errors == SslPolicyErrors.None || all`
        let mut start = from;
        for at in from..=end {
            if at == end || self.what(at) == Piece::Or {
                if !self.checks(start, at)? && (has_or || !is_called) {
                    return Some(true);
                }
                start = at + 1;
            }
        }
        Some(false)
    }

    /// Whether there is something that could be a check.
    fn checks(&mut self, from: usize, to: usize) -> Option<bool> {
        self.budget.spend(to.saturating_sub(from))?;
        let mut found = false;
        for at in from..to {
            let Piece::Word(name) = self.what(at) else {
                continue;
            };
            if let Check::Argument(argument) = self.check {
                found |= name == argument || looks(name);
                continue;
            }
            if self.what(at + 1) != Piece::Sign(b'(') {
                continue;
            }
            let is_made = at
                .checked_sub(1)
                .is_some_and(|before| self.what(before) == Piece::Word("new"));
            found |= match self.check {
                Check::Call(only) => name == only,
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
