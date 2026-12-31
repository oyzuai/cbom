//! What a C# file is made of: names, texts, numbers and signs, without the
//! comments and with only those parts that some build can have together.

use super::{api, checks};
use crate::{
    crypto::linux_kernel::source_code::{csharp_space, csharp_trim, LineEnds},
    Budget,
};
use std::{
    borrow::Cow,
    collections::{BTreeMap, HashMap},
    ops::Range,
    sync::Arc,
};

/// Each token takes many times what the text of a short one does.
pub(super) const MAX_TOKENS: usize = 4 << 20;
/// Texts with code in them, which have texts with code in them.
const MAX_INNER: usize = 32;
const MAX_BRANCHES: usize = 64;
/// No name of an algorithm is longer.
const MAX_TEXT: usize = 256;
/// Settings can be further back in a text that isn't kept.
const MAX_READ: usize = 1 << 12;

pub(super) const NOT_WHOLE: &str = "is not whole, so it could not be read as C#";
const TOO_MUCH: &str = "has more code in it than is read of one file";
const OTHER_BUILDS: &str = "has code that is only compiled under other conditions";

/// A name or text by its number.
pub(super) type Word = u32;

/// The words that the language has a meaning for, by numbers that are known.
macro_rules! words {
    ($($name:ident $text:literal)*) => {
        #[allow(non_camel_case_types, clippy::upper_case_acronyms)]
        enum Number { $($name),* }
        $(pub(super) const $name: Word = Number::$name as Word;)*
        const WORDS: &[&str] = &[$($text),*];
    };
}
words! {
    EMPTY "" ABSTRACT "abstract" AS "as" ASYNC "async" AWAIT "await" BASE "base" CASE "case"
    CATCH "catch" CHECKED "checked" CLASS "class" CONST "const" DEFAULT "default"
    DELEGATE "delegate" DO "do" ELSE "else" ENUM "enum" EVENT "event" EXPLICIT "explicit"
    EXTERN "extern" FALSE "false" FILE "file" FINALLY "finally" FIXED "fixed" FOR "for"
    FOREACH "foreach" FROM "from" GLOBAL "global" GOTO "goto" IF "if" IMPLICIT "implicit" IN "in"
    INIT "init" INTERFACE "interface" INTERNAL "internal" IS "is" LET "let" LOCK "lock"
    NAMEOF "nameof" NAMESPACE "namespace" NEW "new" NOT "not" NULL "null" OPERATOR "operator"
    OUT "out" OVERRIDE "override" PARAMS "params" PARTIAL "partial" PRIVATE "private"
    PROTECTED "protected" PUBLIC "public" READONLY "readonly" RECORD "record" REF "ref"
    REQUIRED "required" RETURN "return" SCOPED "scoped" SEALED "sealed" SELECT "select"
    SIZEOF "sizeof" STACKALLOC "stackalloc" STATIC "static" STRUCT "struct" SWITCH "switch"
    THIS "this" THROW "throw" TRUE "true" TRY "try" TYPEOF "typeof" UNCHECKED "unchecked"
    UNSAFE "unsafe" USING "using" VAR "var" VIRTUAL "virtual" VOID "void" VOLATILE "volatile"
    WHEN "when" WHERE "where" WHILE "while" WITH "with" YIELD "yield" BREAK "break"
    CONTINUE "continue" AND "and" OR "or" BY "by" JOIN "join" ORDERBY "orderby" GROUP "group"
    INTO "into" ON "on" EQUALS "equals" GET "get" SET "set" ADD "add" REMOVE "remove" RAISE "raise"
    BOOL "bool" STRING "string" INT "int" BYTE "byte" OBJECT "object" CHAR "char" INVOKE "Invoke"
    ALIAS "alias" EXTENSION "extension" ASSEMBLY "assembly" CTOR ".ctor"
    LONG "\0" LONG_TYPE "\0long"
}
/// Up to here they can't be names of anything else.
fn is_reserved(word: Word) -> bool {
    !matches!(
        word,
        EMPTY
            | ASYNC
            | AWAIT
            | FILE
            | FROM
            | GLOBAL
            | INIT
            | LET
            | NAMEOF
            | NOT
            | PARTIAL
            | RECORD
            | REQUIRED
            | SCOPED
            | SELECT
            | VAR
            | WHEN
            | WHERE
            | WITH
            | YIELD
            | AND
            | OR
            | BY
            | JOIN
            | ORDERBY
            | GROUP
            | INTO
            | ON
            | EQUALS
            | GET
            | SET
            | ADD
            | REMOVE
            | RAISE
            | INVOKE
            | ALIAS
            | EXTENSION
            | ASSEMBLY
            | LONG
    ) && (word as usize) < WORDS.len()
}

/// Whether a word can be the name of something that is declared.
pub(super) fn is_free(word: Word) -> bool {
    !is_reserved(word)
}

/// Whether the language has a type by this name.
pub(super) fn is_built_in(word: Word) -> bool {
    matches!(
        word,
        BOOL | STRING | INT | LONG_TYPE | BYTE | OBJECT | CHAR | VOID
    )
}

/// Every name and text once.
pub(super) struct Words {
    numbers: HashMap<Arc<str>, Word>,
    texts: Vec<Arc<str>>,
    /// Whether .NET has something for cryptography by this name.
    telling: Vec<bool>,
    pub kept: usize,
    /// Some text is a setting that turns the check of certificates off.
    pub trusts: bool,
}

impl Default for Words {
    fn default() -> Self {
        let mut words = Self {
            numbers: HashMap::new(),
            texts: Vec::new(),
            telling: Vec::new(),
            kept: 0,
            trusts: false,
        };
        for word in WORDS {
            words.number(word);
        }
        words
    }
}

impl Words {
    pub fn is_pristine(&self) -> bool {
        self.texts.len() == WORDS.len()
    }

    pub fn number(&mut self, text: &str) -> Word {
        if let Some(number) = self.numbers.get(text) {
            return *number;
        }
        let number = Word::try_from(self.texts.len()).expect("fewer names than fit in memory");
        self.kept += text.len() + 96;
        let trusts = checks::trusts(text);
        self.telling.push(Self::tells(text));
        let text: Arc<str> = text.into();
        self.texts.push(text.clone());
        self.trusts |= trusts;
        self.numbers.insert(text, number);
        number
    }

    /// Whether something by this name is of interest.
    pub fn tells(text: &str) -> bool {
        api::is_telling(text) || super::implements(text).is_some() || checks::trusts(text)
    }

    /// The number of a name that is known, without making it one.
    pub fn find(&self, text: &str) -> Option<Word> {
        self.numbers.get(text).copied()
    }

    pub fn text(&self, word: Word) -> &str {
        &self.texts[word as usize]
    }

    pub fn shared(&self, word: Word) -> Arc<str> {
        self.texts[word as usize].clone()
    }

    pub fn is_telling(&self, word: Word) -> bool {
        self.telling[word as usize]
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub(super) enum What {
    Name(Word),
    Text(Word),
    Number(i64),
    Letter(char),
    /// A number that isn't whole.
    Literal,
    Sign(u8),
    End,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Token {
    pub what: What,
    pub line: u32,
    pub guard_depth: u8,
}

impl Token {
    pub(super) fn new(what: What, line: u32) -> Self {
        Self {
            what,
            line,
            guard_depth: 0,
        }
    }
}

// Signs of more than one character.
pub(super) const ARROW: u8 = 128;
pub(super) const SAME: u8 = 129;
pub(super) const OTHER: u8 = 130;
pub(super) const LESS: u8 = 131;
pub(super) const MORE: u8 = 132;
pub(super) const BOTH: u8 = 133;
pub(super) const EITHER: u8 = 134;
pub(super) const OTHERWISE: u8 = 135;
pub(super) const SCOPE: u8 = 136;
pub(super) const MAYBE: u8 = 137;
pub(super) const POINTS: u8 = 138;
pub(super) const STEP: u8 = 139;
pub(super) const RANGE: u8 = 140;
pub(super) const SHIFT: u8 = 141;
/// `|=`, which adds to what was there.
pub(super) const ADDS: u8 = 142;
/// All others that change what was there.
pub(super) const CHANGES: u8 = 143;
/// Visual Basic `ReDim` and `Erase` replace an array.
pub(super) const RESIZES: u8 = 144;
pub(super) const PRESERVES: u8 = 145;
pub(super) const FLOAT_DIV: u8 = 146;
pub(super) const INT_DIV: u8 = 147;
pub(super) const BASIC_MOD: u8 = 148;

const SIGNS: &[(&str, u8)] = &[
    // What was there stays possible either way.
    ("??=", b'='),
    ("<<=", CHANGES),
    ("=>", ARROW),
    ("==", SAME),
    ("!=", OTHER),
    ("<=", LESS),
    (">=", MORE),
    ("&&", BOTH),
    ("||", EITHER),
    ("??", OTHERWISE),
    ("::", SCOPE),
    ("?.", MAYBE),
    ("->", POINTS),
    ("++", STEP),
    ("--", STEP),
    ("..", RANGE),
    ("<<", SHIFT),
    ("|=", ADDS),
    ("+=", CHANGES),
    ("-=", CHANGES),
    ("*=", CHANGES),
    ("/=", CHANGES),
    ("%=", CHANGES),
    ("&=", CHANGES),
    ("^=", CHANGES),
];

/// Where a part that not every build has starts or ends.
#[derive(Clone, Copy, PartialEq)]
enum Mark {
    If(Guard),
    Else(Guard),
    End,
}

#[derive(Clone, Copy, PartialEq)]
struct Guard {
    default: bool,
    fixed: Option<bool>,
}

struct Branches {
    starts: Vec<(usize, Option<bool>)>,
    chosen: Option<usize>,
    left: Option<bool>,
    inherited: u8,
}

impl Branches {
    fn next(&mut self, start: usize, guard: Guard) {
        self.chosen = self.chosen.or(guard.default.then_some(self.starts.len()));
        let active = match (self.left, guard.fixed) {
            (Some(false), _) | (_, Some(false)) => Some(false),
            (Some(true), fixed) => fixed,
            _ => None,
        };
        self.starts.push((start, active));
        self.left = match (self.left, guard.fixed) {
            (Some(false), _) | (_, Some(true)) => Some(false),
            (left, Some(false)) => left,
            _ => None,
        };
    }
}

struct Branch {
    // A build symbol may decide whether the branch is active or another can follow it.
    active: Option<bool>,
    remaining: Option<bool>,
    seen_else: bool,
}

fn both(left: Option<bool>, right: Option<bool>) -> Option<bool> {
    match (left, right) {
        (Some(false), _) | (_, Some(false)) => Some(false),
        (Some(true), value) | (value, Some(true)) => value,
        _ => None,
    }
}

fn directive_parts(text: &str) -> (&str, &str) {
    let text = csharp_trim(text);
    let end = text
        .find(|ch: char| !ch.is_alphanumeric() && ch != '_')
        .unwrap_or(text.len());
    text.split_at(end)
}

struct Scanner<'a, 'b> {
    text: &'a str,
    bytes: &'a [u8],
    at: usize,
    line: u32,
    out: Vec<Token>,
    marks: Vec<(usize, Mark)>,
    words: &'b mut Words,
    branches: Vec<Branch>,
    for_kernel: bool,
}

/// The tokens of a file, and why some of them were left out.
pub(super) fn tokens(
    text: &str,
    words: &mut Words,
    budget: &Budget,
) -> Result<(Vec<Token>, Option<&'static str>), &'static str> {
    let text = text.trim_start_matches('\u{feff}');
    let mut scanner = Scanner::new(text, 1, words, false);
    scanner.run(None, 0, None)?;
    let Scanner { out, marks, .. } = scanner;
    if marks.is_empty() {
        return Ok((out, None));
    }
    together(&out, &marks, words, budget)
}

pub(super) fn for_kernel(text: &str, words: &mut Words) -> (Vec<Token>, bool) {
    let mut scanner = Scanner::new(text.trim_start_matches('\u{feff}'), 1, words, true);
    let whole = scanner.run(None, 0, None).is_ok() && scanner.conditions_closed();
    (scanner.out, whole)
}

/// Read Razor code up to its closing bracket. Literals and comments may contain
/// that bracket, so use the same lexer as for a C# file.
pub(super) fn fenced(
    text: &str,
    line: u32,
    end: u8,
    words: &mut Words,
    budget: &Budget,
    for_kernel: bool,
) -> Result<(usize, Vec<Token>, Option<&'static str>), &'static str> {
    let mut scanner = Scanner::new(text, line, words, for_kernel);
    let read = scanner.run(None, 0, Some((end, budget)));
    if for_kernel {
        if read == Err(crate::SPENT) {
            return Err(crate::SPENT);
        }
        let whole = read.is_ok() && scanner.conditions_closed();
        let end = if whole { scanner.at } else { text.len() };
        return Ok((end, scanner.out, (!whole).then_some(NOT_WHOLE)));
    }
    read?;
    let Scanner { at, out, marks, .. } = scanner;
    let (out, left_out) = if marks.is_empty() {
        (out, None)
    } else {
        together(&out, &marks, words, budget)?
    };
    Ok((at, out, left_out))
}

/// Leaves out what can't stand beside the other choices, all but the one that
/// a current .NET is built with.
fn together(
    all: &[Token],
    marks: &[(usize, Mark)],
    words: &Words,
    budget: &Budget,
) -> Result<(Vec<Token>, Option<&'static str>), &'static str> {
    let mut out: Vec<Token> = Vec::with_capacity(all.len());
    // For each `#if` around: where its choices start, and which of them holds.
    let mut open: Vec<Branches> = Vec::new();
    let mut left_out = None;
    let mut from = 0;
    for (at, mark) in marks {
        let depth = open.len() as u8;
        let guard_depth = open.last().map_or(0, |branch| {
            if branch
                .starts
                .last()
                .is_some_and(|&(_, active)| active != Some(true))
            {
                depth
            } else {
                branch.inherited
            }
        });
        if from != *at {
            out.extend(all[from..*at].iter().map(|token| Token {
                guard_depth,
                ..*token
            }));
        }
        from = *at;
        match mark {
            Mark::If(_) if open.len() >= MAX_BRANCHES => return Err(NOT_WHOLE),
            Mark::If(guard) => {
                let mut branch = Branches {
                    starts: Vec::new(),
                    chosen: None,
                    left: Some(true),
                    inherited: guard_depth,
                };
                branch.next(out.len(), *guard);
                open.push(branch);
            }
            Mark::Else(guard) => open.last_mut().ok_or(NOT_WHOLE)?.next(out.len(), *guard),
            Mark::End => {
                let Branches {
                    mut starts,
                    chosen,
                    left,
                    inherited,
                } = open.pop().ok_or(NOT_WHOLE)?;
                let first = starts[0].0;
                budget.spend(out.len() - first).ok_or(crate::SPENT)?;
                let before = out[..first].last().map(|token| token.what);
                starts.push((out.len(), None));
                let parts = || {
                    starts
                        .windows(2)
                        .map(|ends| (ends[0].0..ends[1].0, ends[0].1))
                };
                if parts().all(|(part, active)| {
                    active == Some(false) || part.is_empty() || is_whole(before, &out[part])
                }) {
                    let mut remove = Vec::new();
                    if left == Some(false)
                        && out[first..]
                            .iter()
                            .any(|token| token.what == What::Name(GLOBAL))
                    {
                        let reachable = parts()
                            .filter_map(|(part, active)| (active != Some(false)).then_some(part));
                        budget.spend(2 * (out.len() - first)).ok_or(crate::SPENT)?;
                        remove = agreed_aliases(&mut out, reachable, depth, inherited);
                    }
                    remove.extend(parts().filter_map(|(part, active)| {
                        (active == Some(false) && !part.is_empty()).then_some(part)
                    }));
                    if remove.is_empty() {
                        continue;
                    }
                    remove.sort_unstable_by_key(|part| part.start);
                    let mut read = first;
                    let mut written = first;
                    for part in remove {
                        out.copy_within(read..part.start, written);
                        written += part.start - read;
                        read = part.end;
                    }
                    out.copy_within(read.., written);
                    out.truncate(written + out.len() - read);
                    continue;
                }
                let kept = chosen
                    .and_then(|chosen| parts().nth(chosen))
                    .map_or(first..first, |(part, _)| part);
                let mut others = parts()
                    .filter(|(part, active)| *active != Some(false) && *part != kept)
                    .flat_map(|(part, _)| &out[part]);
                if others
                    .any(|token| matches!(token.what, What::Name(word) if words.is_telling(word)))
                {
                    left_out = Some(OTHER_BUILDS);
                }
                out.truncate(kept.end);
                out.drain(first..kept.start);
            }
        }
    }
    if !open.is_empty() {
        return Err(NOT_WHOLE);
    }
    out.extend(&all[from..]);
    Ok((out, left_out))
}

fn branch_aliases(
    out: &[Token],
    part: Range<usize>,
    depth: u8,
) -> BTreeMap<Word, Option<Range<usize>>> {
    let mut aliases = BTreeMap::new();
    let mut at = part.start;
    while at + 4 <= part.end {
        let start = at;
        at += 1;
        let prefix = &out[start..part.end];
        if !matches!(
            (prefix[0].what, prefix[1].what),
            (What::Name(GLOBAL), What::Name(USING))
        ) {
            continue;
        }
        let name = 2 + usize::from(prefix[2].what == What::Name(UNSAFE));
        let (
            Some(Token {
                what: What::Name(alias),
                ..
            }),
            Some(Token {
                what: What::Sign(b'='),
                ..
            }),
        ) = (prefix.get(name), prefix.get(name + 1))
        else {
            continue;
        };
        let Some(end) = prefix[name + 2..]
            .iter()
            .position(|token| token.what == What::Sign(b';'))
        else {
            break;
        };
        at = start + name + 3 + end;
        let certain = out[start..at]
            .iter()
            .all(|token| token.guard_depth == depth);
        aliases
            .entry(*alias)
            .and_modify(|entry| *entry = None)
            .or_insert(certain.then_some(start..at));
    }
    aliases
}

fn agreed_aliases(
    out: &mut [Token],
    mut parts: impl Iterator<Item = Range<usize>> + Clone,
    depth: u8,
    inherited: u8,
) -> Vec<Range<usize>> {
    let Some(first) = parts.next() else {
        return Vec::new();
    };
    let mut agreed = branch_aliases(out, first, depth);
    agreed.retain(|_, range| range.is_some());
    for part in parts.clone() {
        if agreed.is_empty() {
            return Vec::new();
        }
        let aliases = branch_aliases(out, part, depth);
        agreed.retain(|alias, range| {
            let (Some(range), Some(other)) =
                (range.as_ref(), aliases.get(alias).and_then(Option::as_ref))
            else {
                return false;
            };
            out[range.clone()]
                .iter()
                .map(|token| token.what)
                .eq(out[other.clone()].iter().map(|token| token.what))
        });
    }
    for range in agreed.values().flatten() {
        for token in &mut out[range.clone()] {
            token.guard_depth = inherited;
        }
    }
    let mut remove = Vec::new();
    if !agreed.is_empty() {
        for part in parts {
            for (alias, range) in branch_aliases(out, part, depth) {
                if agreed.contains_key(&alias) {
                    remove.extend(range);
                }
            }
        }
    }
    remove
}

/// Whether this holds for a program that is built for a current .NET, without
/// anything that only its own project says.
fn holds(condition: &str) -> bool {
    // `A || B && !C`, where brackets are rare enough to leave them out.
    let condition = condition.replace(['(', ')'], "");
    condition.split("||").any(|all| {
        all.split("&&").all(|one| {
            let one = one.trim();
            let name = one.trim_start_matches(['!', ' ']);
            let is_not = one[..one.len() - name.len()].matches('!').count() % 2 == 1;
            let is_new = name == "true"
                || name == "NET"
                || name.starts_with("NETCOREAPP")
                || name.starts_with("NET") && name.ends_with("_OR_GREATER") && {
                    let version = name[3..].split('_').next().unwrap_or_default();
                    // `NET48_OR_GREATER` is the older one.
                    version.len() < 2 || version == "10"
                };
            is_new != is_not
        })
    })
}

/// Whether these are statements or members that others can stand behind.
fn is_whole(before: Option<What>, part: &[Token]) -> bool {
    let is_end = |what: What| matches!(what, What::Sign(b';' | b'}' | b'{'));
    let mut depth = 0_usize;
    for token in part {
        match token.what {
            What::Sign(b'(' | b'[' | b'{') => depth += 1,
            What::Sign(b')' | b']' | b'}') => match depth.checked_sub(1) {
                Some(less) => depth = less,
                None => return false,
            },
            _ => {}
        }
    }
    let last = part.last().map_or(What::End, |token| token.what);
    depth == 0
        && before.is_none_or(is_end)
        && match last {
            What::Sign(b';' | b'}' | b']') => true,
            // `using (var key = RSA.Create())`, for the block behind it.
            What::Sign(b')') => part[0].what == What::Name(USING),
            _ => false,
        }
}

impl<'a, 'b> Scanner<'a, 'b> {
    fn new(text: &'a str, line: u32, words: &'b mut Words, for_kernel: bool) -> Self {
        Self {
            text,
            bytes: text.as_bytes(),
            at: 0,
            line,
            out: Vec::new(),
            marks: Vec::new(),
            words,
            branches: Vec::new(),
            for_kernel,
        }
    }

    fn conditions_closed(&self) -> bool {
        self.branches.is_empty()
    }

    fn check_text_boundary(&self, start: usize) -> Result<(), &'static str> {
        if self.for_kernel
            && self
                .branches
                .last()
                .is_some_and(|branch| branch.active.is_none())
            && self.text[start..self.at].lines().skip(1).any(|line| {
                line.trim_start().strip_prefix('#').is_some_and(|rest| {
                    let (word, _) = directive_parts(rest);
                    matches!(word, "elif" | "else" | "endif")
                })
            })
        {
            return Err(NOT_WHOLE);
        }
        Ok(())
    }

    fn rest(&self) -> &'a [u8] {
        &self.bytes[self.at.min(self.bytes.len())..]
    }

    fn peek(&self, ahead: usize) -> u8 {
        self.bytes.get(self.at + ahead).copied().unwrap_or(0)
    }

    fn push(&mut self, what: What, line: u32) -> Result<(), &'static str> {
        if self.out.len() >= MAX_TOKENS {
            return Err(TOO_MUCH);
        }
        self.out.push(Token::new(what, line));
        Ok(())
    }

    /// Moves on, over a part that can have lines in it.
    fn skip(&mut self, length: usize) {
        let end = (self.at + length).min(self.bytes.len());
        let lines = self.bytes[self.at..end].iter().filter(|b| **b == b'\n');
        self.line += lines.count() as u32;
        self.at = end;
    }

    /// Up to the end, or inside of a text up to as many brackets as end the
    /// code in it.
    fn run(
        &mut self,
        inner: Option<usize>,
        depth: usize,
        fence: Option<(u8, &Budget)>,
    ) -> Result<(), &'static str> {
        if depth > MAX_INNER {
            return Err(NOT_WHOLE);
        }
        let mut open = 0_usize;
        let mut is_first = self.at == 0;
        while let Some(&byte) = self.bytes.get(self.at) {
            if let Some((closing, budget)) = fence {
                budget.spend(1).ok_or(crate::SPENT)?;
                if open == 0 && byte == closing {
                    self.at += 1;
                    return Ok(());
                }
            }
            let line = self.line;
            let width = LineEnds::Csharp.width(self.rest());
            if width != 0 {
                self.at += width;
                self.line += 1;
                is_first = true;
                continue;
            }
            let space = csharp_space(self.rest());
            if space != 0 {
                self.at += space;
                continue;
            }
            match byte {
                b'/' if self.peek(1) == b'/' => {
                    self.at += LineEnds::Csharp.offset(self.rest());
                    continue;
                }
                b'/' if self.peek(1) == b'*' => {
                    let start = self.at;
                    let end = self.text[self.at + 2..].find("*/").ok_or(NOT_WHOLE)?;
                    self.skip(end + 4);
                    self.check_text_boundary(start)?;
                    continue;
                }
                b'#' if is_first && inner.is_none() => {
                    self.directive()?;
                    continue;
                }
                _ => is_first = false,
            }
            if let Some(count) = inner.filter(|_| open == 0) {
                if byte == b'}' {
                    let is_end = self.rest().iter().take(count).all(|b| *b == b'}');
                    self.at += count;
                    return if is_end { Ok(()) } else { Err(NOT_WHOLE) };
                }
                // How it is written, and not code any more.
                if byte == b':' && self.peek(1) != b':' {
                    let end = memchr(b'}', self.rest()).ok_or(NOT_WHOLE)?;
                    self.skip(end);
                    continue;
                }
            }
            match byte {
                b'"' | b'$' | b'@' if byte != b'@' || matches!(self.peek(1), b'"' | b'$') => {
                    let start = self.at;
                    self.text(depth)?;
                    self.check_text_boundary(start)?;
                }
                b'\'' => {
                    self.at += 1;
                    let start = self.at;
                    loop {
                        match self.peek(0) {
                            b'\\' => self.at += 2,
                            b'\'' => break,
                            0 | b'\n' => return Err(NOT_WHOLE),
                            _ => self.at += 1,
                        }
                    }
                    let mut letters = self.text.get(start..self.at).unwrap_or_default().chars();
                    let letter = match (letters.next(), letters.next()) {
                        (Some(letter), None) => What::Letter(letter),
                        _ => What::Literal,
                    };
                    self.at += 1;
                    self.push(letter, line)?;
                }
                _ if byte.is_ascii_digit() || byte == b'.' && self.peek(1).is_ascii_digit() => {
                    let number = self.number();
                    self.push(number, line)?;
                }
                _ if is_word(byte) || matches!(byte, b'@' | b'\\') => {
                    let is_plain = byte == b'@';
                    self.at += usize::from(is_plain);
                    let length = word_length(self.rest());
                    let text = self.text.get(self.at..self.at + length).ok_or(NOT_WHOLE)?;
                    self.at += length;
                    let mut text = Cow::Borrowed(text);
                    if self.peek(0) == b'\\' || !text.is_ascii() {
                        text = Cow::Owned(self.spelled(&text)?);
                    }
                    if text.is_empty() {
                        return Err(NOT_WHOLE);
                    }
                    let text = super::short(&text);
                    let mut word = self.words.number(&text);
                    if is_plain && (word as usize) < WORDS.len() {
                        word = self.words.number(&format!("@{text}"));
                    }
                    self.push(What::Name(word), line)?;
                }
                _ => {
                    let rest = self.rest();
                    let long = SIGNS
                        .iter()
                        .find(|(sign, _)| rest.starts_with(sign.as_bytes()));
                    // `a ?.5 : 1`
                    let long =
                        long.filter(|(_, sign)| *sign != MAYBE || !self.peek(2).is_ascii_digit());
                    let (sign, length) = long.map_or((byte, 1), |(sign, code)| (*code, sign.len()));
                    match sign {
                        b'(' | b'[' | b'{' => open += 1,
                        b')' | b']' | b'}' => open = open.saturating_sub(1),
                        _ if sign >= 128 && length == 1 => return Err(NOT_WHOLE),
                        _ => {}
                    }
                    self.at += length;
                    self.push(What::Sign(sign), line)?;
                }
            }
        }
        match inner {
            Some(_) => Err(NOT_WHOLE),
            None if fence.is_some() => Err(NOT_WHOLE),
            None => Ok(()),
        }
    }

    /// `#if NET8_0`. What never holds doesn't even have to be C#.
    fn directive(&mut self) -> Result<(), &'static str> {
        let (word, rest) = self.after_hash();
        let condition = rest.split("//").next().unwrap_or_default().trim();
        let mut literal = condition;
        while let Some(inner) = literal
            .strip_prefix('(')
            .and_then(|part| part.strip_suffix(')'))
        {
            literal = inner.trim();
        }
        let fixed = match literal {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        };
        if !self.for_kernel {
            let guard = || Guard {
                default: fixed.unwrap_or_else(|| holds(condition)),
                fixed,
            };
            let mark = match word {
                "if" => Mark::If(guard()),
                "elif" => Mark::Else(guard()),
                "else" => Mark::Else(Guard {
                    default: true,
                    fixed: Some(true),
                }),
                "endif" => Mark::End,
                _ => return Ok(()),
            };
            self.marks.push((self.out.len(), mark));
        }
        let condition = fixed;
        let branches = &mut self.branches;
        let active = match word {
            "if" if branches.len() < MAX_BRANCHES => {
                let outer = branches.last().map_or(Some(true), |branch| branch.active);
                let active = both(outer, condition);
                branches.push(Branch {
                    active,
                    remaining: both(outer, condition.map(|value| !value)),
                    seen_else: false,
                });
                active
            }
            "elif" | "else" => {
                let branch = branches
                    .last_mut()
                    .filter(|branch| !branch.seen_else)
                    .ok_or(NOT_WHOLE)?;
                branch.seen_else = word == "else";
                let condition = if branch.seen_else {
                    Some(true)
                } else {
                    condition
                };
                branch.active = both(branch.remaining, condition);
                branch.remaining = both(branch.remaining, condition.map(|value| !value));
                branch.active
            }
            "endif" => {
                branches.pop().ok_or(NOT_WHOLE)?;
                Some(true)
            }
            "if" => return Err(NOT_WHOLE),
            _ => return Ok(()),
        };
        if self.for_kernel {
            self.push(What::End, self.line)?;
        }
        if active == Some(false) {
            self.inactive()?;
        }
        Ok(())
    }

    fn inactive(&mut self) -> Result<(), &'static str> {
        // On to the line that ends this part, which is read like any other.
        let mut inner = 0_usize;
        loop {
            let width = LineEnds::Csharp.width(self.rest());
            if width == 0 {
                break;
            }
            self.at += width;
            self.line += 1;
            let start = self.at;
            let is_directive = csharp_trim(&self.text[start..]).starts_with('#');
            let (word, _) = self.after_hash();
            match word {
                _ if !is_directive => {}
                "if" => inner += 1,
                "elif" | "else" | "endif" if inner == 0 => {
                    self.at = start;
                    return Ok(());
                }
                "endif" => inner -= 1,
                _ => {}
            }
        }
        Err(NOT_WHOLE)
    }

    /// The first word behind the `#` of this line, and what follows it. Leads to
    /// the end of the line.
    fn after_hash(&mut self) -> (&'a str, &'a str) {
        let text = self.text;
        let end = LineEnds::Csharp.offset(self.rest());
        // A line starts and ends with a whole character.
        let line = text.get(self.at..self.at + end).unwrap_or_default();
        self.at += end;
        directive_parts(csharp_trim(line).trim_start_matches('#'))
    }

    fn number(&mut self) -> What {
        let rest = self.rest();
        let is_hex = rest.len() > 1 && rest[0] == b'0' && matches!(rest[1], b'x' | b'X');
        let mut length = 0;
        while let Some(&byte) = rest.get(length) {
            let is_part = is_word(byte)
                || byte == b'.' && rest.get(length + 1).is_some_and(u8::is_ascii_digit)
                || matches!(byte, b'+' | b'-')
                    && !is_hex
                    && length > 0
                    && matches!(rest[length - 1], b'e' | b'E');
            if !is_part || ends_word(&rest[length..]) {
                break;
            }
            length += 1;
        }
        let text: String = String::from_utf8_lossy(&rest[..length.min(80)]).into_owned();
        self.at += length;
        let text = text.replace('_', "").to_ascii_lowercase();
        let digits = text.trim_end_matches(['u', 'l']);
        let value = if let Some(hex) = digits.strip_prefix("0x") {
            // All 64 bits can be in it.
            u64::from_str_radix(hex, 16).map(u64::cast_signed)
        } else if let Some(bits) = digits.strip_prefix("0b") {
            i64::from_str_radix(bits, 2)
        } else {
            digits
                .parse()
                .or_else(|_| digits.parse().map(u64::cast_signed))
        };
        value.map_or(What::Literal, What::Number)
    }

    /// Any text: `"a"`, `@"a"`, `$"{a}"`, `"""a"""`.
    fn text(&mut self, depth: usize) -> Result<(), &'static str> {
        let line = self.line;
        let (mut holes, mut is_plain) = (0, false);
        loop {
            match self.peek(0) {
                b'$' => holes += 1,
                b'@' => is_plain = true,
                b'"' => break,
                _ => return Err(NOT_WHOLE),
            }
            self.at += 1;
        }
        let quotes = self.rest().iter().take_while(|b| **b == b'"').count();
        let raw = (quotes >= 3 && !is_plain).then_some(quotes);
        self.at += raw.unwrap_or(1);
        let mut value = String::new();
        // Code in it makes it a list of its parts.
        let mut is_list = false;
        // Where the text behind the last code starts.
        let mut from = 0;
        loop {
            let rest = self.rest();
            let Some(&byte) = rest.first() else {
                return Err(NOT_WHOLE);
            };
            if byte == b'"' {
                match raw {
                    Some(raw) => {
                        let count = rest.iter().take_while(|b| **b == b'"').count();
                        self.at += count;
                        if count >= raw {
                            break;
                        }
                        value.extend(std::iter::repeat_n('"', count.min(MAX_TEXT)));
                    }
                    None if is_plain && self.peek(1) == b'"' => {
                        value.push('"');
                        self.at += 2;
                    }
                    None => {
                        self.at += 1;
                        break;
                    }
                }
                continue;
            }
            if holes > 0 && matches!(byte, b'{' | b'}') {
                let count = rest.iter().take_while(|b| **b == byte).count();
                // As many as there are `$` open code. In others two are one.
                let opens = match raw {
                    Some(_) => count >= holes && byte == b'{',
                    None => count % 2 == 1 && byte == b'{',
                };
                self.at += count;
                value.extend(std::iter::repeat_n(byte as char, count.min(MAX_TEXT) / 2));
                if opens {
                    if !is_list {
                        self.push(What::Sign(b'('), line)?;
                    }
                    self.piece(&value[from..], is_list, line)?;
                    is_list = true;
                    from = value.len();
                    self.push(What::Sign(b','), self.line)?;
                    self.run(Some(if raw.is_some() { holes } else { 1 }), depth + 1, None)?;
                }
                continue;
            }
            match byte {
                b'\n' if raw.is_none() && !is_plain => return Err(NOT_WHOLE),
                b'\\' if raw.is_none() && !is_plain => self.escape(&mut value)?,
                _ => {
                    let length = rest.iter().position(|b| {
                        matches!(b, b'"' | b'\\' | b'\n') || holes > 0 && matches!(b, b'{' | b'}')
                    });
                    let length = length.unwrap_or(rest.len()).max(1);
                    let part = self.text.get(self.at..self.at + length).ok_or(NOT_WHOLE)?;
                    if value.len() <= MAX_READ {
                        value.push_str(&crate::shortened(part, MAX_READ + 1));
                    }
                    self.skip(length);
                }
            }
        }
        // `"a"u8` is bytes.
        if let Some(after) = self.rest().strip_prefix(b"u8") {
            if !is_word(self.peek(2)) || ends_word(after) {
                self.at += 2;
            }
        }
        // The rest of the text isn't kept.
        let is_cut = is_list || value.len() > MAX_TEXT;
        let setting =
            (is_cut && checks::trusts(&value)).then(|| self.words.number(checks::TRUSTING));
        if is_list {
            self.piece(&value[from..], true, line)?;
            if let Some(setting) = setting {
                self.push(What::Sign(b','), line)?;
                self.push(What::Text(setting), line)?;
            }
            return self.push(What::Sign(b')'), line);
        }
        let value = if raw.is_some() { value.trim() } else { &value };
        let word = match value.get(..MAX_TEXT) {
            // What a long number starts with tells what it is for.
            Some(start) if start.bytes().all(|digit| digit.is_ascii_hexdigit()) => {
                self.words.number(start)
            }
            Some(_) if value.len() > MAX_TEXT => setting.unwrap_or(LONG),
            _ => self.words.number(value),
        };
        self.push(What::Text(word), line)
    }

    /// Text between the code that is in it.
    fn piece(&mut self, text: &str, is_later: bool, line: u32) -> Result<(), &'static str> {
        if is_later && text.is_empty() {
            return Ok(());
        }
        if is_later {
            self.push(What::Sign(b','), line)?;
        }
        let word = match text.len() > MAX_TEXT {
            true => LONG,
            false => self.words.number(text),
        };
        self.push(What::Text(word), line)
    }

    /// A name that goes on after `start`, as the compiler compares it: letters can
    /// be written by their numbers, and those that only say how to join or break
    /// text don't count.
    fn spelled(&mut self, start: &str) -> Result<String, &'static str> {
        let mut name = start.to_owned();
        while self.peek(0) == b'\\' {
            if !matches!(self.peek(1), b'u' | b'U') {
                return Err(NOT_WHOLE);
            }
            let mut letter = String::new();
            self.escape(&mut letter)?;
            let length = word_length(self.rest());
            let more = self.text.get(self.at..self.at + length).ok_or(NOT_WHOLE)?;
            name.push_str(&letter);
            name.push_str(more);
            self.at += length;
        }
        name.retain(|c| !is_format(c));
        Ok(name)
    }

    fn escape(&mut self, value: &mut String) -> Result<(), &'static str> {
        let kind = self.peek(1);
        self.at += 2;
        let digits = match kind {
            b'u' => 4,
            b'U' => 8,
            b'x' => {
                let digits = self.rest().iter().take(4);
                digits.take_while(|b| b.is_ascii_hexdigit()).count()
            }
            _ => 0,
        };
        let c = if digits > 0 {
            let code = self.text.get(self.at..self.at + digits).ok_or(NOT_WHOLE)?;
            let code = u32::from_str_radix(code, 16).map_err(|_| NOT_WHOLE)?;
            self.at += digits;
            char::from_u32(code).unwrap_or('\u{fffd}')
        } else {
            match kind {
                b'n' => '\n',
                b't' => '\t',
                b'r' => '\r',
                b'0' => '\0',
                b'\n' | 0 => return Err(NOT_WHOLE),
                _ if kind.is_ascii() => kind as char,
                _ => return Err(NOT_WHOLE),
            }
        };
        if value.len() <= MAX_TEXT {
            value.push(c);
        }
        Ok(())
    }
}

fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte >= 0x80
}

fn word_length(rest: &[u8]) -> usize {
    (0..rest.len())
        .take_while(|&at| is_word(rest[at]) && !ends_word(&rest[at..]))
        .count()
}

fn ends_word(rest: &[u8]) -> bool {
    rest.first().is_some_and(|&byte| byte >= 0x80)
        && (csharp_space(rest) != 0 || LineEnds::Csharp.width(rest) != 0)
}

/// The characters of Unicode's class for these (Cf) that text has in practice.
fn is_format(c: char) -> bool {
    matches!(c, '\u{ad}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}' | '\u{70f}'
        | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
        | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{206f}' | '\u{feff}'
        | '\u{fff9}'..='\u{fffb}' | '\u{e0001}' | '\u{e0020}'..='\u{e007f}')
}

fn memchr(byte: u8, bytes: &[u8]) -> Option<usize> {
    bytes.iter().position(|b| *b == byte)
}
