//! What a C# file declares: its types, what they have in them, and where the
//! code of each method is. The code itself is read once all files are known.
//!
//! Nothing here fails on what it doesn't know. The language grows every year,
//! and only what is told apart from everything around it is taken from a file.

use super::super::address::is_tls;
use super::{
    checks,
    tokens::{self, *},
};
use crate::{
    crypto::{marks::Table, settings},
    Budget, SPENT,
};
use std::{collections::BTreeMap, ops::Range};

/// How deep the types in others may go, as in `List<List<string>>`.
pub(super) const MAX_TYPES: usize = 32;
/// The same for one type inside of another.
const MAX_OUTER: usize = 64;
/// More parameters are not looked at.
const MAX_PARAMETERS: usize = 255;

/// A type as it was written.
#[derive(Clone, Default, Debug)]
pub(super) struct Written {
    /// Nothing for a type that is of no interest.
    pub path: Vec<Word>,
    pub arguments: Vec<Written>,
    pub arrays: u8,
    pub root: Root,
    pub at: u32,
}

impl PartialEq for Written {
    fn eq(&self, other: &Self) -> bool {
        self.path == other.path
            && self.arguments == other.arguments
            && self.arrays == other.arrays
            && self.root == other.root
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(super) enum Root {
    #[default]
    Relative,
    Global,
    External(Word),
}

/// `using System.Security.Cryptography;` and its kind.
#[derive(Clone, Debug, PartialEq)]
pub(super) enum Using {
    Space(Written),
    /// The members of a type can be named without it.
    Static(Written),
    /// Visual Basic imports the contents of a type or of a namespace.
    Basic(Written),
    Alias(Word, Written),
}

impl Using {
    /// What it names, from the first part on.
    pub(super) fn path(&self) -> &[Word] {
        match self {
            Self::Space(written)
            | Self::Basic(written)
            | Self::Static(written)
            | Self::Alias(_, written) => &written.path,
        }
    }
}

pub(super) struct ScopedUsing {
    pub scope: Range<u32>,
    pub namespace: Vec<Word>,
    pub using: Using,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub(super) enum Form {
    Class,
    /// It can't be made.
    Static,
    Struct,
    Interface,
    Enum,
    /// With the type of what it gives back as its only method.
    Delegate,
}

#[derive(PartialEq)]
pub(super) struct Kind {
    /// With the namespace, and the types around it. One that takes types has
    /// how many in its name, like in an assembly.
    pub path: Vec<Word>,
    /// How many of these are the namespace.
    pub space: usize,
    pub form: Form,
    pub bases: Vec<Written>,
    /// It says itself how it is made.
    pub has_constructor: bool,
    /// The token of its name.
    pub at: usize,
}

pub(super) struct Field {
    pub kind: u32,
    pub name: Word,
    pub of: Written,
    /// The tokens of what it always is.
    pub constant: Option<Span>,
    pub reach: Reach,
}

/// How others get to a method or property, besides calling it by its name.
#[derive(Clone, Copy, Default, PartialEq, Debug)]
pub(super) struct Reach {
    /// One below it can take its place, or it takes the place of one above.
    pub is_virtual: bool,
    pub is_public: bool,
    /// It is a property that all can set.
    pub is_setting: bool,
}

#[derive(PartialEq)]
pub(super) struct Method {
    pub kind: u32,
    pub name: Word,
    pub takes: Vec<Written>,
    /// How many of these have to be given, and whether there can be more.
    pub least: usize,
    pub is_open: bool,
    pub gives: Written,
    /// It can be called on what it takes first.
    pub extends: bool,
    pub reach: Reach,
}

/// From one token up to another.
pub(super) type Span = (u32, u32);

/// Some code.
pub(super) struct Body {
    pub kind: u32,
    pub name: Word,
    pub takes: Vec<(Word, Written)>,
    pub gives: Written,
    pub code: Span,
    /// It is the value of a field, and not statements.
    pub is_value: bool,
    /// Which field or property that is.
    pub field: Option<Word>,
    /// It makes an object, with what the type above is given for that if it
    /// says so.
    pub makes: Option<Made>,
}

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Made {
    /// `: base(…)`
    Base(Span),
    /// `: this(…)`
    This,
    Plain,
}

#[derive(PartialEq)]
pub(super) struct GlobalUsing {
    pub using: Using,
    pub conditional: bool,
}

#[derive(Default)]
pub(super) struct Unit {
    pub usings: Vec<Using>,
    pub scoped_usings: Vec<ScopedUsing>,
    /// Those that hold for the whole project.
    pub globals: Vec<GlobalUsing>,
    pub kinds: Vec<Kind>,
    pub fields: Vec<Field>,
    pub methods: Vec<Method>,
    pub bodies: Vec<Body>,
    pub code: Code,
    /// Libraries of other languages that it calls.
    pub native: Vec<Word>,
    pub left_out: Option<&'static str>,
    pub read_bodies: bool,
    /// Algorithms by the numbers that they need, and the type and line they are in.
    /// Code can stand outside of all types.
    pub marks: Vec<(&'static str, Option<u32>, u32)>,
}

/// Tokens, and where each bracket ends.
#[derive(Default)]
pub(super) struct Code {
    pub tokens: Vec<Token>,
    closes: Vec<u32>,
    extern_roots: BTreeMap<Word, Vec<Range<usize>>>,
    kept: Vec<(Span, usize)>,
}

impl Code {
    fn new(tokens: Vec<Token>) -> std::result::Result<Self, &'static str> {
        let mut closes = vec![0; tokens.len()];
        let mut open: Vec<(usize, u8)> = Vec::new();
        for (at, token) in tokens.iter().enumerate() {
            match token.what {
                What::Sign(sign @ (b'(' | b'[' | b'{')) => open.push((at, sign)),
                What::Sign(sign @ (b')' | b']' | b'}')) => {
                    let (from, with) = open.pop().ok_or(NOT_WHOLE)?;
                    if !matches!((with, sign), (b'(', b')') | (b'[', b']') | (b'{', b'}')) {
                        return Err(NOT_WHOLE);
                    }
                    closes[from] = at as u32;
                }
                _ => {}
            }
        }
        match open.is_empty() {
            true => Ok(Self {
                tokens,
                closes,
                ..Self::default()
            }),
            false => Err(NOT_WHOLE),
        }
    }

    fn index(&self, at: usize) -> Option<usize> {
        if self.kept.is_empty() {
            return Some(at);
        }
        let after = self
            .kept
            .partition_point(|&((start, _), _)| start as usize <= at);
        let &((start, end), index) = self.kept.get(after.checked_sub(1)?)?;
        (at < end as usize).then_some(index + (at - start as usize))
    }

    pub fn what(&self, at: usize) -> What {
        self.index(at)
            .and_then(|at| self.tokens.get(at))
            .map_or(What::End, |token| token.what)
    }

    pub fn is(&self, at: usize, sign: u8) -> bool {
        self.what(at) == What::Sign(sign)
    }

    pub fn is_word(&self, at: usize, word: Word) -> bool {
        self.what(at) == What::Name(word)
    }

    pub fn root(&self, at: usize) -> Root {
        let What::Name(word) = self.what(at) else {
            return Root::Relative;
        };
        if word == GLOBAL && self.is(at + 1, SCOPE) {
            return Root::Global;
        }
        if matches!(self.what(at + 1), What::Sign(SCOPE | b'.'))
            && self.extern_roots.get(&word).is_some_and(|scopes| {
                let after = scopes.partition_point(|scope| scope.start <= at);
                after > 0 && scopes[after - 1].contains(&at)
            })
        {
            return Root::External(word);
        }
        Root::Relative
    }

    pub fn line(&self, at: usize) -> u32 {
        self.index(at)
            .and_then(|at| self.tokens.get(at))
            .map_or(0, |token| token.line)
    }

    /// Where the bracket that is here ends.
    pub fn close(&self, at: usize) -> usize {
        let Some(index) = self.index(at) else {
            return at;
        };
        self.closes
            .get(index)
            .map_or(at, |&close| at + (close as usize).saturating_sub(index))
    }

    /// A name that isn't a word of the language.
    pub fn name(&self, at: usize) -> Option<Word> {
        match self.what(at) {
            What::Name(word) if is_free(word) => Some(word),
            _ => None,
        }
    }

    /// The type that is written here, and what comes behind it. `is_whole` says
    /// that a `?` is a part of it, and can't start a choice.
    pub fn written(&self, at: usize, is_whole: bool, budget: &Budget) -> Option<(Written, usize)> {
        self.written_in(at, is_whole, budget, 0)
    }

    fn written_in(
        &self,
        mut at: usize,
        is_whole: bool,
        budget: &Budget,
        depth: usize,
    ) -> Option<(Written, usize)> {
        if depth > MAX_TYPES {
            return None;
        }
        let mut written = Written {
            at: at as u32,
            ..Written::default()
        };
        let mut is_built_in = false;
        if self.is(at, b'(') && is_whole {
            at = self.close(at) + 1;
        } else {
            written.root = self.root(at);
            if written.root != Root::Relative {
                at += 2;
            }
            loop {
                budget.spend(4)?;
                let What::Name(word) = self.what(at) else {
                    return None;
                };
                is_built_in = tokens::is_built_in(word);
                if !is_free(word) && !is_built_in {
                    return None;
                }
                written.path.push(word);
                at += 1;
                if self.is(at, b'<') {
                    match self.arguments(at, budget, depth) {
                        Some((arguments, end)) => (written.arguments, at) = (arguments, end),
                        None => return Some((written, at)),
                    }
                }
                if !(self.is(at, b'.') || self.is(at, SCOPE)) {
                    break;
                }
                at += 1;
            }
        }
        loop {
            match self.what(at) {
                What::Sign(b'?') if is_whole => at += 1,
                What::Sign(b'*') if is_built_in => at += 1,
                What::Sign(b'[') => {
                    let close = self.close(at);
                    if !(at + 1..close).all(|at| self.is(at, b',')) {
                        break;
                    }
                    budget.spend(close - at)?;
                    written.arrays = written.arrays.saturating_add(1);
                    at = close + 1;
                }
                _ => break,
            }
        }
        Some((written, at))
    }

    /// `<string, int>`, or `<,>` for types that aren't said.
    pub fn arguments(
        &self,
        mut at: usize,
        budget: &Budget,
        depth: usize,
    ) -> Option<(Vec<Written>, usize)> {
        let mut out = Vec::new();
        loop {
            // Behind the bracket or a comma.
            at += 1;
            budget.spend(1)?;
            // `in T`, `out T`, and attributes.
            while self.is(at, b'[') {
                at = self.close(at) + 1;
            }
            if self.is_word(at, IN) || self.is_word(at, OUT) {
                at += 1;
            }
            if self.is(at, b',') || self.is(at, b'>') {
                out.push(Written::default());
            } else {
                let (written, end) = self.written_in(at, true, budget, depth + 1)?;
                // `(int a, int b)` has been jumped over.
                out.push(written);
                at = end;
            }
            match self.what(at) {
                What::Sign(b',') => {}
                What::Sign(b'>') => return Some((out, at + 1)),
                _ => return None,
            }
        }
    }
}

struct Parser<'a> {
    code: Code,
    at: usize,
    unit: Unit,
    words: &'a mut Words,
    budget: &'a Budget,
    space: Vec<Word>,
    /// Algorithms by their numbers, and the tokens with those.
    marks: Vec<(&'static str, u32)>,
}

#[derive(Default)]
struct Modifiers {
    reach: Reach,
    is_static: bool,
    is_constant: bool,
    is_partial: bool,
}

pub(super) fn declared(
    text: &str,
    words: &mut Words,
    budget: &Budget,
) -> std::result::Result<Unit, &'static str> {
    let (tokens, left_out) = tokens::tokens(text, words, budget)?;
    from_tokens(tokens, left_out, words, budget, false)
}

pub(super) fn from_tokens(
    tokens: Vec<Token>,
    left_out: Option<&'static str>,
    words: &mut Words,
    budget: &Budget,
    basic: bool,
) -> Result<Unit> {
    let is_telling = tokens.iter().any(|token| match token.what {
        What::Name(word) => words.is_telling(word),
        What::Text(word) => {
            let text = words.text(word);
            text.starts_with("http://www.w3.org/")
                || text.starts_with(super::CRYPTOGRAPHY)
                || is_tls(text.as_bytes())
                || checks::trusts(text)
                // It can be for a method that starts a program with it.
                || settings::word(text.as_bytes()).is_some()
        }
        _ => false,
    });
    let table = numbers(&tokens, words, budget).ok_or(SPENT)?;
    let code = Code::new(tokens)?;
    let mut parser = Parser {
        code,
        at: 0,
        unit: Unit {
            left_out,
            read_bodies: is_telling || basic,
            ..Unit::default()
        },
        words,
        budget,
        space: Vec::new(),
        marks: table.marks(),
    };
    parser.spaces(0, parser.end())?;
    if parser.at < parser.code.tokens.len() {
        return Err(NOT_WHOLE);
    }
    let left = std::mem::take(&mut parser.marks);
    parser.marked(left, None);
    let Parser { code, mut unit, .. } = parser;
    unit.code = code;
    Ok(unit)
}

/// The numbers and texts of a file, with the tokens that they are.
fn numbers(tokens: &[Token], words: &Words, budget: &Budget) -> Option<Table> {
    let mut table = Table::default();
    for (at, token) in tokens.iter().enumerate() {
        match token.what {
            What::Text(word) => {
                let text = words.text(word).as_bytes();
                // Many places can have the same long text.
                budget.spend(text.len())?;
                table.text(text, at as u32);
            }
            What::Number(number) => {
                let before = |back: usize| at.checked_sub(back).map(|at| tokens[at].what);
                let starts = |what| !matches!(what, Some(What::Name(_) | What::Number(_)));
                let is_negative = before(1) == Some(What::Sign(b'-')) && starts(before(2));
                let number = match is_negative {
                    true => number.wrapping_neg(),
                    false => number,
                };
                table.number(number, at as u32);
                // `a - 680876936` adds the number of MD5 that is written so.
                if before(1) == Some(What::Sign(b'-')) && !is_negative {
                    table.taken(number, at as u32);
                }
            }
            _ => {}
        }
    }
    budget.spend(table.len())?;
    Some(table)
}

impl Unit {
    /// Keep constants available at their original token positions.
    pub fn compact(&mut self) -> Result<()> {
        let mut spans: Vec<_> = self
            .fields
            .iter()
            .filter_map(|field| field.constant)
            .collect();
        spans.sort_unstable();
        spans.dedup();
        let mut kept = Vec::with_capacity(spans.len());
        let mut tokens = Vec::new();
        for (start, end) in spans {
            kept.push(((start, end), tokens.len()));
            tokens.extend_from_slice(&self.code.tokens[start as usize..end as usize]);
        }
        let mut compact = Code::new(tokens)?;
        compact.kept = kept;
        compact.extern_roots = std::mem::take(&mut self.code.extern_roots);
        self.code = compact;
        self.bodies = Vec::new();
        Ok(())
    }

    /// What it takes in memory.
    pub fn size(&self) -> usize {
        self.code.tokens.len() * (size_of::<Token>() + 4)
            + size_of_val(self.globals.as_slice())
            + size_of_val(self.code.kept.as_slice())
            + self
                .code
                .extern_roots
                .values()
                .map(|ranges| 64 + size_of_val(ranges.as_slice()))
                .sum::<usize>()
            + self.kinds.len() * 160
            + self.fields.len() * (size_of::<Field>() + 32)
            + self.methods.len() * (size_of::<Method>() + 128)
            + self.bodies.len() * (size_of::<Body>() + 64)
            + self
                .scoped_usings
                .iter()
                .map(|using| {
                    size_of::<ScopedUsing>() + size_of_val(using.namespace.as_slice()) + 64
                })
                .sum::<usize>()
            + size_of_val(self.marks.as_slice())
    }
}

type Result<T> = std::result::Result<T, &'static str>;

impl Parser<'_> {
    fn is(&self, sign: u8) -> bool {
        self.code.is(self.at, sign)
    }

    fn is_word(&self, word: Word) -> bool {
        self.code.is_word(self.at, word)
    }

    fn end(&self) -> usize {
        self.code.tokens.len()
    }

    /// Past the bracket that is here, with all that is in it.
    fn skip(&mut self) -> Span {
        let close = self.code.close(self.at);
        let inside = (self.at as u32 + 1, close as u32);
        self.at = close + 1;
        inside
    }

    fn written(&mut self) -> Option<Written> {
        let (written, end) = self.code.written(self.at, true, self.budget)?;
        self.at = end;
        Some(written)
    }

    /// Past the next `;`, or to the end of what is around.
    fn finish(&mut self) -> usize {
        while self.at < self.end() {
            match self.code.what(self.at) {
                What::Sign(b'(' | b'[' | b'{') => {
                    self.skip();
                }
                What::Sign(b';') => {
                    self.at += 1;
                    return self.at - 1;
                }
                What::Sign(b')' | b']' | b'}') => return self.at,
                _ => self.at += 1,
            }
        }
        self.at
    }

    /// `[DllImport("bcrypt.dll")]`
    fn attributes(&mut self) {
        while self.is(b'[') {
            let (from, to) = self.skip();
            let (from, to) = (from as usize, to as usize);
            for at in from..to.min(from + 64) {
                let What::Name(word) = self.code.what(at) else {
                    continue;
                };
                let calls = self.words.text(word).trim_end_matches("Attribute");
                if !matches!(calls, "DllImport" | "LibraryImport") {
                    continue;
                }
                match self.code.what(at + 2) {
                    What::Text(name) | What::Name(name) if self.unit.native.len() < 1 << 10 => {
                        self.unit.native.push(name);
                    }
                    _ => {}
                }
            }
        }
    }

    fn modifiers(&mut self) -> Modifiers {
        let mut out = Modifiers::default();
        loop {
            let What::Name(word) = self.code.what(self.at) else {
                return out;
            };
            match word {
                PUBLIC => out.reach.is_public = true,
                ABSTRACT | VIRTUAL | OVERRIDE => out.reach.is_virtual = true,
                PRIVATE | PROTECTED | INTERNAL | SEALED | EXTERN | UNSAFE | VOLATILE | READONLY
                | NEW | FIXED | REF => {}
                STATIC => out.is_static = true,
                CONST => (out.is_static, out.is_constant) = (true, true),
                // Names too, unless more follows.
                PARTIAL | ASYNC | FILE | REQUIRED | SCOPED
                    if matches!(self.code.what(self.at + 1), What::Name(_)) =>
                {
                    out.is_partial |= word == PARTIAL;
                }
                _ => return out,
            }
            self.at += 1;
        }
    }

    /// Namespaces, and what is in them.
    fn spaces(&mut self, depth: usize, end: usize) -> Result<()> {
        if depth > MAX_OUTER {
            return Err(NOT_WHOLE);
        }
        let mut scope = (depth > 0).then_some(self.at as u32..end as u32);
        while self.at < self.end() && !self.is(b'}') {
            self.budget.spend(1).ok_or(SPENT)?;
            let start = self.at;
            self.attributes();
            if self.is(b';') {
                self.at += 1;
                continue;
            }
            if self.is_word(EXTERN) && self.code.is_word(self.at + 1, ALIAS) {
                if let Some(alias) = self
                    .code
                    .name(self.at + 2)
                    .filter(|_| self.code.is(self.at + 3, b';'))
                {
                    let ranges = self.code.extern_roots.entry(alias).or_default();
                    if ranges.last().is_none_or(|last| last.end <= self.at) {
                        ranges.push(self.at + 4..end);
                    }
                }
                self.finish();
                continue;
            }
            if self.using(scope.as_ref()) {
                continue;
            }
            if self.is_word(NAMESPACE) {
                self.at += 1;
                let written = self.written().ok_or(NOT_WHOLE)?;
                let before = self.space.len();
                self.space.extend(written.path);
                if self.is(b'{') {
                    let end = self.code.close(self.at);
                    self.at += 1;
                    self.spaces(depth + 1, end)?;
                    self.at += 1;
                    self.space.truncate(before);
                } else if self.is(b';') {
                    scope = Some(self.at as u32 + 1..end as u32);
                }
                continue;
            }
            self.modifiers();
            if self.kind(None, depth)? {
                continue;
            }
            self.at = start;
            self.statements();
            if self.at == start {
                self.at += 1;
            }
        }
        Ok(())
    }

    /// Code in no type, which is all of `Main`.
    fn statements(&mut self) {
        let start = self.at;
        while self.at < self.end() && !self.is(b'}') {
            let before = self.at;
            while self.is(b'[') {
                self.skip();
            }
            self.modifiers();
            let is_kind = self.starts_kind() || self.is_word(NAMESPACE);
            self.at = before;
            if is_kind {
                break;
            }
            // Up to the end of a statement or a block.
            loop {
                match self.code.what(self.at) {
                    What::Sign(b'{') => {
                        self.skip();
                        break;
                    }
                    What::Sign(b'(' | b'[') => {
                        self.skip();
                    }
                    What::Sign(b';') => {
                        self.at += 1;
                        break;
                    }
                    What::Sign(b'}') | What::End => break,
                    _ => self.at += 1,
                }
            }
        }
        if self.at == start {
            return;
        }
        let program = self.words.number("Program");
        let main = self.words.number("<Main>$");
        let kind = self.push_kind(None, program, Form::Class, Vec::new(), self.at);
        self.unit.kinds[kind as usize].path = vec![program];
        self.unit.kinds[kind as usize].space = 0;
        self.unit.bodies.push(Body {
            kind,
            name: main,
            takes: Vec::new(),
            gives: Written::default(),
            code: (start as u32, self.at as u32),
            is_value: false,
            field: None,
            makes: None,
        });
    }

    fn using(&mut self, scope: Option<&Range<u32>>) -> bool {
        let start = self.at;
        let is_global = self.is_word(GLOBAL) && self.code.is_word(self.at + 1, USING);
        self.at += usize::from(is_global);
        if !self.is_word(USING) {
            self.at = start;
            return false;
        }
        self.at += 1;
        let is_static = self.is_word(STATIC);
        self.at += usize::from(is_static);
        self.at += usize::from(self.is_word(UNSAFE));
        let alias = self.code.name(self.at);
        let alias = alias.filter(|_| self.code.is(self.at + 1, b'='));
        if alias.is_some() {
            self.at += 2;
        }
        let written = self.written();
        let (Some(written), true) = (written, self.is(b';')) else {
            // `using var a = …;` is code.
            self.at = start;
            return false;
        };
        self.at += 1;
        let using = match alias {
            Some(alias) => Using::Alias(alias, written),
            None if is_static => Using::Static(written),
            None => Using::Space(written),
        };
        if is_global {
            let conditional = self.code.tokens[start..self.at]
                .iter()
                .any(|token| token.guard_depth != 0);
            self.unit.globals.push(GlobalUsing { using, conditional });
        } else if let Some(scope) = scope {
            self.budget.spend(self.space.len() * size_of::<Word>());
            self.unit.scoped_usings.push(ScopedUsing {
                scope: scope.clone(),
                namespace: self.space.clone(),
                using,
            });
        } else {
            self.unit.usings.push(using);
        }
        true
    }

    fn starts_kind(&self) -> bool {
        match self.code.what(self.at) {
            What::Name(CLASS | STRUCT | INTERFACE | ENUM) => true,
            What::Name(DELEGATE) => !self.code.is(self.at + 1, b'*'),
            What::Name(RECORD) => {
                matches!(self.code.what(self.at + 1), What::Name(STRUCT | CLASS))
                    || self.code.name(self.at + 1).is_some()
                        && matches!(
                            self.code.what(self.at + 2),
                            What::Sign(b'(' | b'{' | b';' | b':' | b'<')
                        )
                        // `record Load() {…}` would be a method.
                        && !self.is_method_of_record()
            }
            _ => false,
        }
    }

    /// In old code `record` can be the type of what a method gives back. A
    /// record's header ends with `;`, `{` or `:`, like that of a method, so only
    /// where it is in small letters it is one.
    fn is_method_of_record(&self) -> bool {
        self.code.is(self.at + 2, b'(') && self.code.is(self.code.close(self.at + 2) + 1, ARROW)
    }

    fn push_kind(
        &mut self,
        outer: Option<u32>,
        name: Word,
        form: Form,
        bases: Vec<Written>,
        at: usize,
    ) -> u32 {
        let (mut path, space) = match outer {
            Some(outer) => {
                let outer = &self.unit.kinds[outer as usize];
                (outer.path.clone(), outer.space)
            }
            None => (self.space.clone(), self.space.len()),
        };
        path.push(name);
        self.unit.kinds.push(Kind {
            path,
            space,
            form,
            bases,
            has_constructor: false,
            at,
        });
        self.unit.kinds.len() as u32 - 1
    }

    /// `false` when what is here declares no type.
    fn kind(&mut self, outer: Option<u32>, depth: usize) -> Result<bool> {
        if !self.starts_kind() {
            return Ok(false);
        }
        if depth > MAX_OUTER {
            return Err(NOT_WHOLE);
        }
        let is_static = (self.at.saturating_sub(8)..self.at)
            .rev()
            .take_while(|at| matches!(self.code.what(*at), What::Name(_)))
            .any(|at| self.code.is_word(at, STATIC));
        let What::Name(word) = self.code.what(self.at) else {
            return Ok(false);
        };
        self.at += 1;
        let mut form = match word {
            STRUCT => Form::Struct,
            INTERFACE => Form::Interface,
            ENUM => Form::Enum,
            DELEGATE => Form::Delegate,
            _ if is_static => Form::Static,
            _ => Form::Class,
        };
        if word == RECORD {
            if self.is_word(STRUCT) {
                form = Form::Struct;
            }
            self.at += usize::from(self.is_word(STRUCT) || self.is_word(CLASS));
        }
        let gives = match form {
            Form::Delegate => {
                self.modifiers();
                self.written().ok_or(NOT_WHOLE)?
            }
            _ => Written::default(),
        };
        let name_at = self.at;
        let own = self.code.name(self.at).ok_or(NOT_WHOLE)?;
        self.at += 1;
        let name = self.parameters_of_type(own)?;
        let kind = self.push_kind(outer, name, form, Vec::new(), name_at);
        let mut takes = Vec::new();
        if self.is(b'(') {
            let (parameters, least, is_open, _) = self.parameters();
            if form == Form::Delegate {
                self.unit.methods.push(Method {
                    kind,
                    name: INVOKE,
                    takes: parameters.into_iter().map(|(_, kind)| kind).collect(),
                    least,
                    is_open,
                    gives,
                    extends: false,
                    reach: Reach::default(),
                });
                self.finish();
                return Ok(true);
            }
            // They can be used everywhere in it.
            for (name, of) in &parameters {
                self.unit.fields.push(Field {
                    kind,
                    name: *name,
                    of: of.clone(),
                    constant: None,
                    reach: Reach::default(),
                });
            }
            self.unit.kinds[kind as usize].has_constructor = true;
            takes = parameters;
        }
        let mut made = Made::Plain;
        let start = self.at;
        if self.is(b':') {
            loop {
                self.at += 1;
                let Some(base) = self.written() else { break };
                self.unit.kinds[kind as usize].bases.push(base);
                if self.is(b'(') {
                    let open = self.at as u32;
                    self.skip();
                    made = Made::Base((open, self.at as u32));
                }
                if !self.is(b',') {
                    break;
                }
            }
        }
        if !takes.is_empty() || made != Made::Plain {
            self.unit.kinds[kind as usize].has_constructor = true;
            self.unit.bodies.push(Body {
                kind,
                name: CTOR,
                takes,
                gives: Written::default(),
                code: (start as u32, start as u32),
                is_value: false,
                field: None,
                makes: Some(made),
            });
        }
        // `where T : class`
        while !matches!(
            self.code.what(self.at),
            What::Sign(b'{' | b';' | b'}') | What::End
        ) {
            match self.is(b'(') || self.is(b'[') {
                true => {
                    self.skip();
                }
                false => self.at += 1,
            }
        }
        if !self.is(b'{') {
            self.at += usize::from(self.is(b';'));
            return Ok(true);
        }
        let close = self.code.close(self.at);
        let inside = self.at as u32..close as u32;
        self.at += 1;
        if form != Form::Enum {
            while self.at < close {
                self.budget.spend(2).ok_or(SPENT)?;
                let before = self.at;
                self.member(kind, own, depth)?;
                if self.at == before {
                    self.at += 1;
                }
            }
        }
        self.at = close + 1;
        self.budget.spend(self.marks.len()).ok_or(SPENT)?;
        // Those of the types in it are theirs already.
        let (own, others) = std::mem::take(&mut self.marks)
            .into_iter()
            .partition::<Vec<_>, _>(|(_, at)| inside.contains(at));
        self.marks = others;
        self.marked(own, Some(kind));
        Ok(true)
    }

    fn marked(&mut self, marks: Vec<(&'static str, u32)>, kind: Option<u32>) {
        let mut names = Vec::new();
        for (name, at) in marks {
            if !names.contains(&name) {
                names.push(name);
                let line = self.code.line(at as usize);
                self.unit.marks.push((name, kind, line));
            }
        }
    }

    /// The name of a type or method that takes types as an assembly has it:
    /// ``Box`1``.
    fn parameters_of_type(&mut self, name: Word) -> Result<Word> {
        if !self.is(b'<') {
            return Ok(name);
        }
        let arguments = self.code.arguments(self.at, self.budget, 0);
        let (arguments, end) = arguments.ok_or(NOT_WHOLE)?;
        self.at = end;
        let name = format!("{}`{}", self.words.text(name), arguments.len());
        Ok(self.words.number(&name))
    }

    /// The names and types in `(this RSA key, int size = 2048)`, how many have to
    /// be given, whether more can be, and whether it is called on the first.
    #[allow(clippy::type_complexity)]
    fn parameters(&mut self) -> (Vec<(Word, Written)>, usize, bool, bool) {
        let close = self.code.close(self.at);
        self.at += 1;
        let (mut out, mut least) = (Vec::new(), 0);
        let (mut is_open, mut extends) = (false, false);
        while self.at < close {
            while self.is(b'[') {
                self.skip();
            }
            while let What::Name(word @ (THIS | REF | OUT | IN | PARAMS | SCOPED | READONLY)) =
                self.code.what(self.at)
            {
                is_open |= word == PARAMS;
                extends |= word == THIS;
                self.at += 1;
            }
            let written = self.written().unwrap_or_default();
            let name = self.code.name(self.at).unwrap_or(EMPTY);
            let mut has_default = false;
            while self.at < close && !self.is(b',') {
                has_default |= self.is(b'=');
                match matches!(self.code.what(self.at), What::Sign(b'(' | b'[' | b'{')) {
                    true => {
                        self.skip();
                    }
                    false => self.at += 1,
                }
            }
            self.at += 1;
            if out.len() < MAX_PARAMETERS {
                least += usize::from(!has_default && !is_open);
                out.push((name, written));
            }
        }
        self.at = close + 1;
        (out, least, is_open, extends)
    }

    fn member(&mut self, kind: u32, own: Word, depth: usize) -> Result<()> {
        self.attributes();
        let modifiers = self.modifiers();
        if self.kind(Some(kind), depth + 1)? {
            return Ok(());
        }
        let made = if modifiers.is_static {
            self.words.number(".cctor")
        } else {
            CTOR
        };
        // `extension(RSA key) {…}`
        if self.is_word(EXTENSION) && self.code.is(self.at + 1, b'(') {
            self.at += 1;
            let (parameters, ..) = self.parameters();
            if self.is(b'{') {
                let close = self.code.close(self.at);
                let (fields, methods) = (self.unit.fields.len(), self.unit.methods.len());
                self.at += 1;
                while self.at < close {
                    let before = self.at;
                    self.budget.spend(2).ok_or(SPENT)?;
                    if depth >= MAX_OUTER {
                        return Err(NOT_WHOLE);
                    }
                    self.member(kind, own, depth + 1)?;
                    if self.at == before {
                        self.at += 1;
                    }
                }
                self.at = close + 1;
                let _ = fields;
                for method in &mut self.unit.methods[methods..] {
                    if let Some((_, on)) = parameters.first() {
                        method.takes.insert(0, on.clone());
                        method.least += 1;
                        method.extends = true;
                    }
                }
                for (name, of) in parameters {
                    self.unit.fields.push(Field {
                        kind,
                        name,
                        of,
                        constant: None,
                        reach: Reach::default(),
                    });
                }
            }
            return Ok(());
        }
        if self.is(b'~') {
            self.at += 2;
            if self.is(b'(') {
                self.skip();
            }
            let name = self.words.number("Finalize");
            self.code_of(kind, name, Vec::new(), Written::default(), None);
            return Ok(());
        }
        if self.is_word(own) && self.code.is(self.at + 1, b'(') {
            self.at += 1;
            let (takes, least, is_open, _) = self.parameters();
            self.unit.methods.push(Method {
                kind,
                name: made,
                takes: takes.iter().map(|(_, kind)| kind.clone()).collect(),
                least,
                is_open,
                gives: Written::default(),
                extends: false,
                reach: Reach::default(),
            });
            let mut makes = Made::Plain;
            if self.is(b':') {
                let is_base = self.code.is_word(self.at + 1, BASE);
                self.at += 2;
                let open = self.at as u32;
                if self.is(b'(') {
                    self.skip();
                }
                makes = match is_base {
                    true => Made::Base((open, self.at as u32)),
                    false => Made::This,
                };
            }
            if !modifiers.is_static {
                self.unit.kinds[kind as usize].has_constructor = true;
            }
            let makes = (!modifiers.is_static).then_some(makes);
            self.code_of(kind, made, takes, Written::default(), makes);
            return Ok(());
        }
        if self.is_word(EVENT) {
            self.at += 1;
        }
        // `public static implicit operator Key(string text)`
        let mut converts = None;
        if self.is_word(IMPLICIT) || self.is_word(EXPLICIT) {
            converts = Some(match self.is_word(IMPLICIT) {
                true => "op_Implicit",
                false => "op_Explicit",
            });
            self.at += 1;
            if self.is_word(OPERATOR) {
                self.at += 1;
            }
            self.at += usize::from(self.is_word(CHECKED));
        }
        if self.is_word(DELEGATE) {
            // `delegate*<int, void> call;`
            self.finish();
            return Ok(());
        }
        let Some(of) = self.written() else {
            return Ok(());
        };
        // The interface that a member is for.
        let mut from = None;
        let name = if let Some(name) = converts {
            self.words.number(name)
        } else if self.is_word(OPERATOR) {
            while self.at < self.end() && !self.is(b'(') {
                self.at += 1;
            }
            self.words.number("op_Other")
        } else if self.is_word(THIS) {
            // `this[int index]`
            self.at += 1;
            let mut takes = Vec::new();
            if self.is(b'[') {
                (takes, ..) = self.parameters();
            }
            self.property(kind, "Item", None, of, takes);
            return Ok(());
        } else {
            // `IFactory.Create`, and `Create<T>`.
            let start = self.at;
            let Some(written) = self.written() else {
                self.at = start;
                return Ok(());
            };
            let last = written.path.last().copied().unwrap_or(EMPTY);
            from = written.path.iter().rev().nth(1).copied();
            if written.path.len() > 1 {
                let path = written.path.iter().map(|word| self.words.text(*word));
                let whole = path.collect::<Vec<_>>().join(".");
                let whole = self.words.number(&super::short(&whole));
                if self.is(b'(') {
                    // Only who has the interface can call it.
                    let (takes, ..) = self.parameters();
                    self.code_of(kind, whole, takes, of, None);
                    return Ok(());
                }
            }
            last
        };
        if self.is(b'(') {
            let (takes, least, is_open, extends) = self.parameters();
            self.unit.methods.push(Method {
                kind,
                name,
                takes: takes.iter().map(|(_, kind)| kind.clone()).collect(),
                least,
                is_open,
                gives: of.clone(),
                extends,
                reach: Reach {
                    is_public: modifiers.reach.is_public && !modifiers.is_static,
                    ..modifiers.reach
                },
            });
            self.code_of(kind, name, takes, of, None);
            return Ok(());
        }
        if self.is(b'{') || self.is(ARROW) {
            let text = self.words.text(name).to_owned();
            let at = self.unit.fields.len();
            self.unit.fields.push(Field {
                kind,
                name,
                of: of.clone(),
                constant: None,
                reach: modifiers.reach,
            });
            let is_set = self.property(kind, &text, from, of.clone(), Vec::new());
            let reach = &mut self.unit.fields[at].reach;
            reach.is_setting = is_set && reach.is_public;
            if self.is(b'=') {
                self.value(kind, made, name, of);
                self.finish();
            }
            return Ok(());
        }
        // `RSA one = …, two;`
        let mut name = name;
        loop {
            // `fixed byte data[16]`
            if self.is(b'[') {
                self.skip();
            }
            let mut constant = None;
            if self.is(b'=') {
                let code = self.value(kind, made, name, of.clone());
                constant = modifiers.is_constant.then_some(code);
            }
            self.unit.fields.push(Field {
                kind,
                name,
                of: of.clone(),
                constant,
                reach: Reach::default(),
            });
            if !self.is(b',') {
                break;
            }
            self.at += 1;
            let Some(next) = self.code.name(self.at) else {
                break;
            };
            name = next;
            self.at += 1;
        }
        if !self.is(b'}') {
            self.finish();
        }
        Ok(())
    }

    /// `= RSA.Create()`, up to the comma or the end of the declaration.
    fn value(&mut self, kind: u32, name: Word, field: Word, of: Written) -> Span {
        self.at += 1;
        let start = self.at;
        while self.at < self.end() {
            match self.code.what(self.at) {
                What::Sign(b'(' | b'[' | b'{') => {
                    self.skip();
                }
                What::Sign(b';' | b'}' | b')' | b']') => break,
                // In `f<a, b>()` it is no end, so what follows has to be a name
                // that gets a value, or ends it.
                What::Sign(b',')
                    if self.code.name(self.at + 1).is_some()
                        && matches!(
                            self.code.what(self.at + 2),
                            What::Sign(b'=' | b',' | b';')
                        ) =>
                {
                    break;
                }
                _ => self.at += 1,
            }
        }
        let code = (start as u32, self.at as u32);
        self.unit.bodies.push(Body {
            kind,
            name,
            takes: Vec::new(),
            gives: of,
            code,
            is_value: true,
            field: Some(field),
            makes: None,
        });
        code
    }

    /// `{ get => …; set {…} }`, or `=> …;`.
    /// It can be `from` an interface.
    fn property(
        &mut self,
        kind: u32,
        name: &str,
        from: Option<Word>,
        of: Written,
        takes: Vec<(Word, Written)>,
    ) -> bool {
        let from = match from {
            Some(from) => format!("{}.", self.words.text(from)),
            None => String::new(),
        };
        if self.is(ARROW) {
            let name = self.words.number(&format!("{from}get_{name}"));
            self.code_of(kind, name, takes, of, None);
            return false;
        }
        if !self.is(b'{') {
            return false;
        }
        let mut is_set = false;
        let close = self.code.close(self.at);
        self.at += 1;
        while self.at < close {
            self.attributes();
            let from_at = self.at;
            self.modifiers();
            // `private set;`
            let is_open = self.at == from_at;
            let start = match self.code.what(self.at) {
                What::Name(GET) => "get",
                What::Name(SET | INIT) => "set",
                What::Name(ADD) => "add",
                What::Name(REMOVE) => "remove",
                What::Name(RAISE) => "raise",
                _ => {
                    self.at += 1;
                    continue;
                }
            };
            self.at += 1;
            is_set |= is_open && start == "set";
            let mut takes = takes.clone();
            if start != "get" {
                takes.push((self.words.number("value"), of.clone()));
            }
            let gives = match start {
                "get" => of.clone(),
                _ => Written::default(),
            };
            let name = self.words.number(&format!("{from}{start}_{name}"));
            self.code_of(kind, name, takes, gives, None);
        }
        self.at = close + 1;
        is_set
    }

    /// The code of a method, if it has some.
    fn code_of(
        &mut self,
        kind: u32,
        name: Word,
        takes: Vec<(Word, Written)>,
        gives: Written,
        makes: Option<Made>,
    ) {
        // `where T : new()`
        while !matches!(
            self.code.what(self.at),
            What::Sign(b'{' | b';' | b'}' | ARROW) | What::End
        ) {
            match self.is(b'(') || self.is(b'[') {
                true => {
                    self.skip();
                }
                false => self.at += 1,
            }
        }
        let mut is_value = false;
        let code = if self.is(b'{') {
            self.skip()
        } else if self.is(ARROW) {
            is_value = true;
            let start = self.at as u32 + 1;
            self.at += 1;
            (start, self.finish() as u32)
        } else {
            self.at += usize::from(self.is(b';'));
            if makes.is_none() {
                return;
            }
            (self.at as u32, self.at as u32)
        };
        self.unit.bodies.push(Body {
            kind,
            name,
            takes,
            gives,
            code,
            is_value,
            field: None,
            makes,
        });
    }
}
