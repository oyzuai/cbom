//! What the names in a JavaScript file stand for. Nothing is run: a name has
//! every value that the file gives it somewhere, and is *open* when it can have
//! another that isn't in the file.

use super::super::algorithms::{names_secret, test_name, GeneratorPart};
use super::super::linux_kernel::source_code::LineEnds;
use super::tokens::{is_before_value, unescaped, Dialect, Kind, Token};
use crate::{mark, turned, Budget};
use std::{
    cell::{Cell, RefCell},
    collections::{BTreeSet, HashMap, HashSet},
    sync::Arc,
};

/// What an expression can be, as far as it matters here.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub(super) enum Value {
    /// With [`HOLE`] for each part that isn't known.
    Text(Arc<str>),
    Number(i64),
    Null,
    /// Something of a module: its name, and the names that lead to the thing.
    Module(Arc<str>, Vec<Arc<str>>),
    /// These begin at that token.
    Object(u32),
    Array(u32),
    Function(u32),
    /// The object that the code belongs to, or a class of the file.
    Own,
    Math,
    MathRandom,
    MathRound,
    Convert,
    /// The generator call and whether its result crossed a function return.
    Random(u32, bool),
    RandomMethod(u32, bool),
}

pub(super) const HOLE: char = '\0';

#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub(super) struct Values {
    pub known: BTreeSet<Value>,
    pub open: bool,
}

impl Values {
    pub fn open() -> Self {
        Self {
            known: BTreeSet::new(),
            open: true,
        }
    }

    fn one(value: Value) -> Self {
        Self {
            known: [value].into(),
            open: false,
        }
    }

    fn add(&mut self, other: Self) {
        self.open |= other.open;
        self.known.extend(other.known);
        while self.known.len() > MAX_VALUES {
            self.open = true;
            self.known.pop_last();
        }
    }

    pub fn modules(&self) -> impl Iterator<Item = (&Arc<str>, &Vec<Arc<str>>)> {
        self.known.iter().filter_map(|value| match value {
            Value::Module(name, path) => Some((name, path)),
            _ => None,
        })
    }

    pub fn random(&self) -> Option<(u32, bool)> {
        match (self.open, self.known.len(), self.known.first()) {
            (false, 1, Some(Value::Random(call, returned))) => Some((*call, *returned)),
            _ => None,
        }
    }

    fn generator_part(&self) -> GeneratorPart<(u32, bool)> {
        if self.open || self.known.len() != 1 {
            return GeneratorPart::Open;
        }
        match self.known.first() {
            Some(Value::Random(call, returned)) => GeneratorPart::From((*call, *returned)),
            Some(Value::Text(text)) if !text.contains(HOLE) => GeneratorPart::Fixed,
            Some(Value::Number(_) | Value::Null) => GeneratorPart::Fixed,
            _ => GeneratorPart::Open,
        }
    }
}

const MATH: [u8; 4] = turned(b"Math");
const RANDOM: [u8; 6] = turned(b"random");
const FLOOR: [u8; 5] = turned(b"floor");
const CEIL: [u8; 4] = turned(b"ceil");
const ROUND: [u8; 5] = turned(b"round");
const TRUNC: [u8; 5] = turned(b"trunc");
const STRING: [u8; 6] = turned(b"String");
const NUMBER: [u8; 6] = turned(b"Number");
const PARSE_INT: [u8; 8] = turned(b"parseInt");
const LENGTH: [u8; 6] = turned(b"length");
const CHAR_AT: [u8; 6] = turned(b"charAt");
const REPLACE: [u8; 7] = turned(b"replace");

fn generator_method(name: &[u8]) -> bool {
    const METHODS: &[&[u8]] = &[
        &turned(b"toString"),
        &turned(b"slice"),
        &turned(b"substring"),
        &turned(b"substr"),
        &turned(b"padStart"),
        &turned(b"padEnd"),
        &turned(b"toUpperCase"),
        &turned(b"toLowerCase"),
        &REPLACE,
    ];
    std::hint::black_box(METHODS)
        .iter()
        .any(|known| known.len() == name.len() && known.iter().zip(name).all(|(a, b)| *a == !b))
}

/// How many values of one name are told apart.
const MAX_VALUES: usize = 64;
/// How deep expressions, and names that stand for others, are followed.
const MAX_DEPTH: usize = 40;
/// How many functions around a use are looked at for one with a name.
const MAX_CALLERS: usize = 8;
const MAX_NAMES: usize = 1_000_000;
/// The longest text that could be the name of anything.
const MAX_TEXT: u32 = 300;
const NONE: u32 = u32::MAX;
const OUTSIDE: u32 = u32::MAX - 1;
/// The longest value, in tokens, that only gives a module another name.
const MAX_ALIAS: u32 = 40;

enum Known {
    /// It is being told, as the so many-th at once.
    Asked(u32),
    Told(Arc<Values>),
}

/// The names that show that something could be cryptography.
#[derive(Clone, Copy)]
pub(super) struct Marks {
    pub is_module: fn(&str) -> bool,
    pub is_member: fn(&[u8]) -> bool,
    /// What only matters for the address that it is given.
    pub is_connecting: fn(&[u8]) -> bool,
}

struct Scope {
    start: u32,
    end: u32,
    parent: u32,
    is_function: bool,
}

struct Function {
    /// The names between the brackets, or the only one.
    parameters: (u32, u32),
    body: (u32, u32),
    name: Option<u32>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Base {
    Value(u32, u32),
    Append(u32, u32),
    Parameter(u32, u32),
    /// The text that names it. The path says which part.
    Import(u32),
    Function(u32),
    Class,
    Open,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Step<'a> {
    Name(&'a [u8]),
    Index(usize),
}

#[derive(Clone, Debug)]
struct Source<'a> {
    base: Base,
    path: Vec<Step<'a>>,
    /// What it is when nothing was given.
    default: Option<(u32, u32)>,
}

const OPEN: Source = Source {
    base: Base::Open,
    path: Vec::new(),
    default: None,
};

/// How `a.b[c]` ends: with a name, with `[c]`, or it is only `a`.
#[derive(Clone, Copy)]
enum Last {
    Itself,
    Name(u32),
    Computed,
}

/// One call, or one thing that is named without calling it.
pub(super) struct Use<'a> {
    pub callee: Values,
    /// The name before the arguments.
    pub name: &'a [u8],
    pub token: u32,
    pub last: u32,
    /// Where each argument begins and ends.
    pub arguments: Option<Vec<(u32, u32)>>,
}

pub(super) struct Program<'a> {
    bytes: &'a [u8],
    tokens: &'a [Token],
    dialect: Dialect,
    budget: &'a Budget,
    marks: Marks,
    scopes: Vec<Scope>,
    scope_of: Vec<u32>,
    functions: Vec<Function>,
    /// By the token each begins with.
    function_at: HashMap<u32, u32>,
    classes: BTreeSet<u32>,
    /// Where names are declared, and not used.
    declared: HashSet<u32>,
    names: Vec<Vec<Source<'a>>>,
    /// By the scope and the word. The scope is [`NONE`] for `x` in `a.x = value`, and
    /// [`OUTSIDE`] too where `a` isn't `this`.
    by_name: HashMap<(u32, u32), u32>,
    /// A number for each word, and that of each token that is a name.
    words: HashMap<&'a [u8], u32>,
    word_of: Vec<u32>,
    /// Names that get a value, looked up when all declarations are known.
    later: Vec<(u32, Source<'a>)>,
    /// Where `this` is written.
    this: Vec<u32>,
    /// Lists and objects that are changed in ways that aren't followed, in order,
    /// each with the furthest end so far.
    loose: Vec<(u32, u32)>,
    /// The same for the object that the code belongs to.
    is_own_loose: bool,
    /// `arguments[0] = a` is somewhere, which changes a parameter.
    changes_arguments: bool,
    /// The parts of a bundle that only stand for a module.
    modules: HashMap<Vec<u8>, Arc<str>>,
    /// Where each name of the file is used.
    uses: HashMap<u32, Vec<u32>>,
    /// The other way around, until the names that matter are found.
    reference_at: HashMap<u32, u32>,
    known: RefCell<HashMap<u32, Known>>,
    /// How many names are being told at once, and the first of them that another
    /// one needs again.
    asked: Cell<u32>,
    circle: Cell<u32>,
    /// Names that can be a module for cryptography or something of it.
    hot: HashSet<u32>,
    /// What esbuild calls its own `require`, which can be any name.
    helper: Option<u32>,
    math_changed: bool,
    /// First assignment to the loader supplied by CommonJS.
    require_write: Option<u32>,
    /// First member write or escape by binding, so later writes cannot
    /// invalidate a constant already selected at an earlier call.
    changed_at: HashMap<u32, u32>,
    signature_writes: HashMap<(u32, &'a [u8]), u32>,
    /// Whether anything can give the generator of `Math`.
    draws: bool,
    /// The generator call that a function gives back, once it was looked for.
    returned: RefCell<HashMap<u32, Option<u32>>>,
}

impl<'a> Program<'a> {
    /// `None` when that takes too much work or memory.
    pub fn new(
        bytes: &'a [u8],
        tokens: &'a [Token],
        dialect: Dialect,
        budget: &'a Budget,
        marks: Marks,
    ) -> Option<Self> {
        let mut program = Self {
            bytes,
            tokens,
            dialect,
            budget,
            marks,
            scopes: Vec::new(),
            scope_of: Vec::new(),
            functions: Vec::new(),
            function_at: HashMap::new(),
            classes: BTreeSet::new(),
            declared: HashSet::new(),
            names: Vec::new(),
            by_name: HashMap::new(),
            words: HashMap::new(),
            word_of: Vec::new(),
            later: Vec::new(),
            this: Vec::new(),
            loose: Vec::new(),
            is_own_loose: false,
            changes_arguments: false,
            modules: HashMap::new(),
            uses: HashMap::new(),
            reference_at: HashMap::new(),
            known: RefCell::default(),
            asked: Cell::new(0),
            circle: Cell::new(NONE),
            hot: HashSet::new(),
            helper: None,
            math_changed: false,
            require_write: None,
            changed_at: HashMap::new(),
            signature_writes: HashMap::new(),
            draws: false,
            returned: RefCell::new(HashMap::new()),
        };
        program.find_words()?;
        program.find_scopes()?;
        program.find_names()?;
        program.find_modules();
        for index in 0..program.count() {
            if program.is_reference(index) {
                if let Some(name) = program.resolve(index) {
                    program.reference_at.insert(index, name);
                    program.uses.entry(name).or_default().push(index);
                }
            }
        }
        program.find_loose()?;
        program.helper = program.find_helper();
        program.find_hot();
        (!budget.is_spent()).then_some(program)
    }

    pub fn count(&self) -> u32 {
        self.tokens.len() as u32
    }

    pub fn has_random_source(&self) -> bool {
        self.draws && !self.math_changed
    }

    pub fn generator_reaches(&self, value: Values, sink: u32) -> Option<u32> {
        let (call, returned) = value.random()?;
        let scope = |at: u32| self.function_scope(self.scope_of[at as usize]);
        let is_test = |at| {
            self.callers(at)
                .iter()
                .any(|name| test_name(self.text(*name)))
        };
        (!self.budget.is_spent()
            && (returned || scope(call)? == scope(sink)?)
            && !is_test(call)
            && !is_test(sink))
        .then_some(call)
    }

    pub fn named_generator(&self, index: u32) -> Option<u32> {
        let word = self.text(index);
        let from = if word == b"return" && !self.is_member(index) {
            let name = self.callers(index).first().copied()?;
            (names_secret(self.text(name), true) && !self.line_before(index + 1))
                .then_some(index + 1)?
        } else if !self.is_member(index) && names_secret(word, false) {
            let sign = self.text(index + 1);
            let typed = sign == b":" && self.declared.contains(&index);
            if matches!(sign, b"=" | b"+=") || typed {
                let binding = self.resolve(index)?;
                return self.generator_reaches(self.name(binding, MAX_DEPTH), index);
            }
            return None;
        } else {
            return None;
        };
        self.generator_reaches(self.value_of(from, self.value_end(from)), index)
    }

    pub fn kind(&self, index: u32) -> Option<Kind> {
        Some(self.tokens.get(index as usize)?.kind)
    }

    /// What is written there; nothing outside of the file.
    pub fn text(&self, index: u32) -> &'a [u8] {
        match self.tokens.get(index as usize) {
            Some(token) => &self.bytes[token.start as usize..token.end as usize],
            None => b"",
        }
    }

    pub fn has_word(&self, word: &[u8]) -> bool {
        self.words.contains_key(word)
    }

    pub fn before(&self, index: u32) -> &'a [u8] {
        index.checked_sub(1).map_or(b"", |index| self.text(index))
    }

    pub fn start(&self, index: u32) -> usize {
        self.tokens[index as usize].start as usize
    }

    fn line_before(&self, index: u32) -> bool {
        let Some(next) = self.tokens.get(index as usize) else {
            return true;
        };
        let before = self.tokens[index as usize - 1].end as usize;
        let between = &self.bytes[before..next.start as usize];
        self.budget.spend(between.len()).is_none()
            || LineEnds::JavaScript.offset(between) < between.len()
    }

    pub fn pair(&self, index: u32) -> u32 {
        self.tokens[index as usize].pair
    }

    fn is_open(&self, index: u32, bracket: &[u8]) -> bool {
        self.kind(index) == Some(Kind::Open) && self.text(index) == bracket
    }

    /// Whether the name follows a dot.
    pub fn is_member(&self, index: u32) -> bool {
        matches!(self.before(index), b"." | b"?.")
    }

    /// Whether a value can end with this token.
    fn ends_value(&self, index: u32) -> bool {
        match self.kind(index) {
            Some(Kind::Name) => {
                self.is_member(index) || !is_operator(self.text(index), self.dialect)
            }
            Some(Kind::Sign) => matches!(self.text(index), b"++" | b"--"),
            Some(Kind::Open) | None => false,
            Some(_) => true,
        }
    }

    /// The token after a whole bracket, or after a single token.
    fn next(&self, index: u32) -> u32 {
        match self.kind(index) {
            Some(Kind::Open) => self.pair(index) + 1,
            _ => index + 1,
        }
    }

    /// Where the value that starts here ends: before a comma, a bracket that was
    /// opened earlier, or the next statement, which can follow without a sign.
    pub fn value_end(&self, start: u32) -> u32 {
        let mut at = start;
        let mut choices = 0;
        while at < self.count() && self.budget.spend(1).is_some() {
            let text = self.text(at);
            match self.kind(at) {
                Some(Kind::Close) => break,
                Some(Kind::Sign) => match text {
                    b"," | b";" => break,
                    b"?" => choices += 1,
                    b":" if choices == 0 => break,
                    b":" => choices -= 1,
                    _ => {}
                },
                Some(Kind::Name | Kind::Text | Kind::Number | Kind::Regex) => {
                    let follows = at > start && self.ends_value(at - 1);
                    if follows && !is_operator(text, self.dialect) {
                        let is_async = self.text(at - 1) == b"async";
                        if !is_async {
                            break;
                        }
                    }
                    if self.kind(at) == Some(Kind::Name) && !self.is_member(at) {
                        let end = match text {
                            b"function" => self.function(at).map(|function| function.body.1),
                            b"class" => self.class_body(at).map(|body| self.pair(body) + 1),
                            _ => None,
                        };
                        if let Some(end) = end {
                            at = end;
                            continue;
                        }
                    }
                }
                Some(Kind::Open) if text == b"{" && at > start && self.ends_value(at - 1) => break,
                _ => {}
            }
            at = self.next(at);
        }
        at
    }

    fn class_body(&self, class: u32) -> Option<u32> {
        let mut at = class + 1;
        while at < class + 200 && self.kind(at)? != Kind::Close {
            self.budget.spend(1)?;
            if self.is_open(at, b"{") {
                return Some(at);
            }
            at = self.next(at);
        }
        None
    }

    /// Where the body begins after the brackets with the parameters. TypeScript
    /// can have the type of the result between them.
    fn body(&self, after: u32, begins: &[u8]) -> Option<u32> {
        if self.text(after) == begins {
            return Some(after);
        }
        if self.dialect == Dialect::Script || self.text(after) != b":" {
            return None;
        }
        // The type itself can be in brackets.
        let mut at = after + 1;
        if self.is_open(at, b"{") {
            at = self.next(at);
        }
        while at < after + 200 && self.kind(at)? != Kind::Close {
            self.budget.spend(1)?;
            let text = self.text(at);
            if text == begins {
                return Some(at);
            }
            if matches!(text, b";" | b"," | b"=" | b"=>" | b"{" | b"?") {
                return None;
            }
            at = self.next(at);
        }
        None
    }

    /// The function that begins with this token.
    fn function(&self, start: u32) -> Option<Function> {
        let text = self.text(start);
        let is_name = self.kind(start) == Some(Kind::Name);
        if is_name && text == b"function" && !self.is_member(start) {
            let mut at = start + 1;
            at += u32::from(self.text(at) == b"*");
            let name = (self.kind(at) == Some(Kind::Name)).then_some(at);
            at += u32::from(name.is_some());
            // Types that it takes.
            let end = at + 100;
            while !self.is_open(at, b"(") {
                if at > end || self.kind(at)? == Kind::Close {
                    return None;
                }
                at += 1;
            }
            let body = self.body(self.pair(at) + 1, b"{")?;
            return Some(Function {
                parameters: (at + 1, self.pair(at)),
                body: (body, self.pair(body) + 1),
                name,
            });
        }
        // `(a, b) => a`, `a => a`
        let (parameters, arrow) = if is_name && self.text(start + 1) == b"=>" {
            ((start, start + 1), start + 1)
        } else if self.is_open(start, b"(") {
            let end = self.pair(start);
            ((start + 1, end), self.body(end + 1, b"=>")?)
        } else {
            return None;
        };
        let body = arrow + 1;
        let is_value = !self.is_open(body, b"{");
        let end = if is_value {
            self.value_end(body)
        } else {
            self.pair(body) + 1
        };
        Some(Function {
            parameters,
            body: (body, end),
            name: None,
        })
    }

    /// `name(a) { }` in a class or object.
    fn method(&self, start: u32) -> Option<Function> {
        if !matches!(self.kind(start)?, Kind::Name | Kind::Text | Kind::Number)
            || !self.is_open(start + 1, b"(")
            || self.is_member(start)
            || matches!(self.before(start), b"function" | b"new")
            || is_control(self.text(start))
        {
            return None;
        }
        let end = self.pair(start + 1);
        let body = self.body(end + 1, b"{")?;
        Some(Function {
            parameters: (start + 2, end),
            body: (body, self.pair(body) + 1),
            name: Some(start),
        })
    }

    fn find_scopes(&mut self) -> Option<()> {
        let mut found = vec![(0, self.count(), true)];
        for index in 0..self.count() {
            self.budget.spend(1)?;
            if let Some(function) = self.function(index).or_else(|| self.method(index)) {
                found.push((function.parameters.0, function.body.1, true));
                self.function_at.insert(index, self.functions.len() as u32);
                self.functions.push(function);
            }
            if self.is_open(index, b"{") {
                found.push((index, self.pair(index) + 1, false));
            }
            let is_word = self.kind(index) == Some(Kind::Name) && !self.is_member(index);
            if !is_word {
                continue;
            }
            match self.text(index) {
                b"for" | b"catch" if self.is_open(index + 1, b"(") => {
                    let after = self.pair(index + 1) + 1;
                    let end = if self.is_open(after, b"{") {
                        self.pair(after) + 1
                    } else {
                        self.value_end(after)
                    };
                    found.push((index + 1, end, false));
                }
                b"class" => {
                    self.classes.extend(self.class_body(index));
                }
                _ => {}
            }
        }
        found.sort_by_key(|(start, end, _)| (*start, std::cmp::Reverse(*end)));
        self.scope_of = vec![0; self.tokens.len()];
        let mut inside: Vec<u32> = Vec::new();
        let mut found = found.into_iter().peekable();
        for index in 0..self.count() {
            while inside
                .last()
                .is_some_and(|scope| self.scopes[*scope as usize].end <= index)
            {
                inside.pop();
            }
            while let Some((start, end, is_function)) = found.next_if(|scope| scope.0 <= index) {
                let parent = inside.last().copied().unwrap_or(NONE);
                let most = self
                    .scopes
                    .get(parent as usize)
                    .map_or(end, |scope| scope.end);
                inside.push(self.scopes.len() as u32);
                self.scopes.push(Scope {
                    start,
                    end: end.min(most),
                    parent,
                    is_function,
                });
            }
            self.scope_of[index as usize] = inside.last().copied().unwrap_or(0);
        }
        Some(())
    }

    /// The scope that `var` declares in.
    fn function_scope(&self, mut scope: u32) -> Option<u32> {
        while !self.scopes[scope as usize].is_function {
            self.budget.spend(1)?;
            scope = self.scopes[scope as usize].parent;
        }
        Some(scope)
    }

    /// Looking up a long text again and again takes long, and a number doesn't.
    fn find_words(&mut self) -> Option<()> {
        self.word_of = vec![NONE; self.tokens.len()];
        for index in 0..self.count() {
            let name = match self.kind(index) {
                Some(Kind::Name) => self.text(index),
                // `a["name"]`
                Some(Kind::Text) if self.before(index) == b"[" => self.quoted(index),
                _ => continue,
            };
            if name == b"this" {
                self.this.push(index);
            }
            let next = self.words.len() as u32;
            self.word_of[index as usize] = *self.words.entry(name).or_insert(next);
        }
        Some(())
    }

    fn declare(&mut self, scope: u32, name: u32, source: Option<Source<'a>>) -> Option<()> {
        let name = self.word_of[name as usize];
        let next = self.names.len() as u32;
        let index = *self.by_name.entry((scope, name)).or_insert(next);
        if index == next {
            if self.names.len() >= MAX_NAMES {
                return None;
            }
            self.names.push(Vec::new());
        }
        self.names[index as usize].extend(source);
        Some(())
    }

    /// A property gets a value. Whose it is isn't told, so everything with one of
    /// that name can have it. What only `this` gets is kept apart, since that is
    /// seldom an object that is written out.
    fn field(&mut self, name: u32, base: Base, is_own: bool) -> Option<()> {
        let source = Source {
            base,
            path: Vec::new(),
            default: None,
        };
        if !is_own {
            self.declare(OUTSIDE, name, Some(source.clone()))?;
        }
        self.declare(NONE, name, Some(source))
    }

    /// The parts of what is between two tokens, at each comma that isn't in
    /// brackets of its own.
    pub fn parts(&self, start: u32, end: u32) -> Vec<(u32, u32)> {
        let mut parts = Vec::new();
        let (mut from, mut at) = (start, start);
        while at < end && self.budget.spend(1).is_some() {
            if self.kind(at) == Some(Kind::Sign) && self.text(at) == b"," {
                parts.push((from, at));
                from = at + 1;
            }
            at = self.next(at);
        }
        if from < end {
            parts.push((from, end));
        }
        parts
    }

    fn find_sign(&self, start: u32, end: u32, sign: &[u8]) -> Option<u32> {
        let mut at = start;
        while at < end {
            self.budget.spend(1)?;
            if self.kind(at) == Some(Kind::Sign) && self.text(at) == sign {
                return Some(at);
            }
            at = self.next(at);
        }
        None
    }

    /// The names in `a`, `{a, b: c = 1}` or `[a, b]`, and what each is of the
    /// whole.
    fn pattern(
        &mut self,
        (start, end): (u32, u32),
        scope: u32,
        source: &Source<'a>,
        depth: usize,
    ) -> Option<()> {
        self.budget.spend(1 + source.path.len())?;
        // A name that is left out would be one that nobody looks for.
        let depth = depth.checked_sub(1)?;
        if start >= end {
            return Some(());
        }
        let mut source = source.clone();
        let assigned = self.find_sign(start, end, b"=");
        if let Some(sign) = assigned {
            source.default = Some((sign + 1, end));
        }
        if self.kind(start) == Some(Kind::Name) {
            self.declared.insert(start);
            return self.declare(scope, start, Some(source));
        }
        let rest = Source {
            base: Base::Open,
            path: Vec::new(),
            default: None,
        };
        if self.text(start) == b"..." {
            return self.pattern((start + 1, end), scope, &rest, depth);
        }
        let is_list = self.is_open(start, b"[");
        if !is_list && !self.is_open(start, b"{") {
            return Some(());
        }
        let parts = self.parts(start + 1, self.pair(start));
        for (index, (from, to)) in parts.into_iter().enumerate() {
            let mut part = source.clone();
            // The default of the whole isn't that of a part.
            if part.default.take().is_some() {
                part.base = Base::Open;
            }
            if self.text(from) == b"..." {
                self.pattern((from + 1, to), scope, &rest, depth)?;
            } else if is_list {
                part.path.push(Step::Index(index));
                self.pattern((from, to), scope, &part, depth)?;
            } else {
                let target = if self.text(from + 1) == b":" {
                    from + 2
                } else {
                    from
                };
                match self.kind(from) {
                    Some(Kind::Name) => part.path.push(Step::Name(self.text(from))),
                    Some(Kind::Text) => part.path.push(Step::Name(self.quoted(from))),
                    _ => {
                        let after = self.find_sign(from, to, b":").map_or(to, |sign| sign + 1);
                        self.pattern((after, to), scope, &rest, depth)?;
                        continue;
                    }
                }
                self.pattern((target, to), scope, &part, depth)?;
            }
        }
        Some(())
    }

    /// What is between the quotes, as it is written.
    pub fn quoted(&self, index: u32) -> &'a [u8] {
        let text = self.text(index);
        text.get(1..text.len().saturating_sub(1))
            .unwrap_or_default()
    }

    fn find_names(&mut self) -> Option<()> {
        for index in 0..self.count() {
            self.budget.spend(1)?;
            if let Some(function) = self.function_at.get(&index).copied() {
                self.parameters(index, function)?;
            }
            if self.kind(index) == Some(Kind::Open) {
                self.changed(index)?;
            }
            if self.kind(index) != Some(Kind::Name) {
                continue;
            }
            if self.text(index) == mark(&MATH) && self.is_reference(index) {
                self.draws |= self.is_random_source(index);
                let (end, _) = self.members(index)?;
                if self.given_by(end).is_some() {
                    self.math_changed = true;
                }
            }
            if self.is_member(index) {
                let is_own =
                    index >= 2 && matches!(self.text(index - 2), b"this" | b"_this" | b"exports");
                if let Some(base) = self.given_by(index + 1) {
                    self.field(index, base, is_own)?;
                }
                continue;
            }
            let scope = self.scope_of[index as usize];
            match self.text(index) {
                word @ (b"var" | b"let" | b"const") => {
                    let scope = if word == b"var" {
                        self.function_scope(scope)?
                    } else {
                        scope
                    };
                    self.declarations(index + 1, scope)?;
                }
                b"class" if self.kind(index + 1) == Some(Kind::Name) => {
                    let source = Source {
                        base: Base::Class,
                        path: Vec::new(),
                        default: None,
                    };
                    self.declare(scope, index + 1, Some(source))?;
                }
                b"import" => self.imports(index, scope)?,
                _ => self.assignment(index, scope)?,
            }
        }
        // They can come before the line that declares the name.
        for (index, source) in std::mem::take(&mut self.later) {
            if let Some(name) = self.resolve(index) {
                self.names[name as usize].push(source);
            } else if self.text(index) == b"require" {
                self.require_write.get_or_insert(index);
            }
        }
        Some(())
    }

    /// What `= value` gives, or another sign that changes what is before it.
    fn given_by(&self, sign: u32) -> Option<Base> {
        match self.text(sign) {
            b"=" => Some(Base::Value(sign + 1, self.value_end(sign + 1))),
            b"+=" | b"||=" | b"??=" | b"&&=" => Some(Base::Open),
            // `for (a.b of c)`
            b"of" if self.kind(sign + 1) != Some(Kind::Sign) => Some(Base::Open),
            _ => None,
        }
    }

    /// `["a"] = b` behind something, and `[a, b.c] = d` or `{a: b} = c` by itself.
    fn changed(&mut self, open: u32) -> Option<()> {
        let end = self.pair(open);
        let is_index = open > 0 && self.ends_value(open - 1);
        if is_index {
            let is_name = self.is_open(open, b"[")
                && end == open + 2
                && self.kind(open + 1) == Some(Kind::Text);
            if let Some(base) = self.given_by(end + 1).filter(|_| is_name) {
                let is_own = matches!(self.before(open), b"this" | b"_this" | b"exports");
                self.field(open + 1, base, is_own)?;
            }
            self.changes_arguments |=
                self.before(open) == b"arguments" && self.given_by(end + 1).is_some();
            return Some(());
        }
        let is_pattern =
            !self.is_open(open, b"(") && matches!(self.text(end + 1), b"=" | b"of" | b"in");
        if !is_pattern {
            return Some(());
        }
        self.budget.spend((end - open) as usize)?;
        for at in open + 1..end {
            if self.kind(at) != Some(Kind::Name) || self.text(at + 1) == b":" {
                continue;
            }
            if self.is_member(at) {
                if matches!(self.text(at + 1), b"," | b"]" | b"}" | b"=") {
                    self.field(at, Base::Open, false)?;
                }
            } else if self.before(at) != b"=" && !self.declared.contains(&at) {
                self.later.push((at, OPEN));
            }
        }
        Some(())
    }

    /// Which lists and objects can be other than they are written: a list that
    /// something is put into, and what is handed to code that isn't in the file.
    fn find_loose(&mut self) -> Option<()> {
        // The function that each name stands for, if it is always the same.
        let mut function_of = HashMap::new();
        for (number, function) in (0..).zip(&self.functions) {
            let name = self.name_of(function).and_then(|name| self.resolve(name));
            if let Some(name) = name.filter(|name| self.names[*name as usize].len() == 1) {
                function_of.insert(name, number);
            }
        }
        let mut loose = Vec::new();
        let padding = self.words.contains_key(b"padding".as_slice())
            || self.words.contains_key(b"RSA_PKCS1_PSS_PADDING".as_slice())
            || self.words.contains_key(b"RSA_PKCS1_PADDING".as_slice());
        let mut changes = Vec::new();
        // A name that is loose makes these loose too.
        let mut with: HashMap<u32, Vec<u32>> = HashMap::new();
        // The brackets around a token, and how many commas were in each.
        let mut inside: Vec<(u32, usize)> = Vec::new();
        for index in 0..self.count() {
            self.budget.spend(1)?;
            match self.kind(index) {
                Some(Kind::Open) => inside.push((index, 0)),
                Some(Kind::Close) => {
                    inside.pop();
                }
                Some(Kind::Sign) if self.text(index) == b"," => {
                    if let Some(last) = inside.last_mut() {
                        last.1 += 1;
                    }
                }
                _ => {}
            }
            let is_own = self.text(index) == b"this" && !self.is_member(index);
            let name = self.reference_at.get(&index).copied();
            if name.is_none() && !is_own {
                continue;
            }
            let (end, last) = self.members(index)?;
            if let Some(id) = name {
                if let Last::Name(member) = last {
                    let method = self.member_name(member);
                    if matches!(
                        method,
                        b"sign" | b"verify" | b"createSign" | b"createVerify"
                    ) && self.given_by(end).is_some()
                    {
                        self.signature_writes.entry((id, method)).or_insert(index);
                    }
                }
                if padding && self.may_change(index, end, &inside)? {
                    changes.push((id, index));
                }
            }
            let is_changed = match last {
                Last::Computed => self.given_by(end).is_some(),
                Last::Name(name) => {
                    self.is_open(end, b"(")
                        && matches!(
                            self.text(name),
                            b"push"
                                | b"unshift"
                                | b"splice"
                                | b"fill"
                                | b"reverse"
                                | b"sort"
                                | b"pop"
                                | b"shift"
                                | b"copyWithin"
                        )
                }
                Last::Itself => false,
            };
            if is_changed {
                loose.extend(name);
                continue;
            }
            // `b` in `a(b)` and `a(c, b.d)`
            let is_whole =
                matches!(self.before(index), b"(" | b",") && matches!(self.text(end), b"," | b")");
            let Some((open, number)) = inside.last().copied().filter(|_| is_whole) else {
                continue;
            };
            let Some(callee) = open.checked_sub(1).filter(|callee| {
                self.is_open(open, b"(")
                    && self.ends_value(*callee)
                    && !is_control(self.text(*callee))
            }) else {
                continue;
            };
            if is_assigning(self.text(callee)) {
                if number == 0 && !self.assigns(open)? {
                    loose.extend(name);
                    self.is_own_loose |= is_own;
                }
                continue;
            }
            let Some(name) = name else { continue };
            let function = self.reference_at.get(&callee);
            if let Some(function) = function.and_then(|name| function_of.get(name)) {
                let (from, to) = self.functions[*function as usize].parameters;
                let given = self.parts(from, to).get(number).copied();
                let given = given.filter(|(from, _)| self.kind(*from) == Some(Kind::Name));
                if let Some(given) = given.and_then(|(from, _)| self.resolve(from)) {
                    with.entry(given).or_default().push(name);
                }
            } else if !self.leaves_alone(callee) {
                loose.push(name);
            }
        }
        for (name, sources) in (0..).zip(&self.names) {
            for source in sources {
                let Base::Value(start, end) = source.base else {
                    continue;
                };
                if let Some(of) = self.reference_at.get(&start) {
                    if self.members(start)?.0 == end {
                        with.entry(name).or_default().push(*of);
                    }
                }
            }
        }
        // In source order, follow the same aliases as the ordinary object
        // reader. Visit each binding once, even in cycles.
        let mut affected = Vec::new();
        for (name, at) in changes {
            affected.push(name);
            while let Some(id) = affected.pop() {
                self.budget.spend(1)?;
                if let std::collections::hash_map::Entry::Vacant(first) = self.changed_at.entry(id)
                {
                    first.insert(at);
                    affected.extend(with.get(&id).into_iter().flatten());
                }
            }
        }
        let mut all = HashSet::new();
        while let Some(name) = loose.pop() {
            if !all.insert(name) {
                continue;
            }
            loose.extend(with.get(&name).into_iter().flatten());
            for source in &self.names[name as usize] {
                if let Base::Value(start, end) = source.base {
                    let is_literal = self.is_open(start, b"{") || self.is_open(start, b"[");
                    if is_literal || end - start <= MAX_ALIAS {
                        self.loose.push((start, end));
                    }
                }
            }
        }
        self.loose.sort_unstable();
        let mut furthest = 0;
        for (_, end) in &mut self.loose {
            furthest = furthest.max(*end);
            *end = furthest;
        }
        Some(())
    }

    /// A grouped receiver can still be written through, or handed to
    /// another function. Keep the enclosing call distinct from a group.
    fn may_change(&self, index: u32, mut end: u32, mut inside: &[(u32, usize)]) -> Option<bool> {
        let mut start = index;
        while self.is_group(start, end, self.count()) {
            start = self.pair(end);
            end = self.members(end)?.0;
            inside = inside.split_last()?.1;
        }
        let sign = self.text(end);
        if matches!(self.before(start), b"delete" | b"++" | b"--")
            || matches!(sign, b"++" | b"--" | b"of")
            || sign.ends_with(b"=")
                && !matches!(sign, b"==" | b"===" | b"!=" | b"!==" | b"<=" | b">=")
        {
            return Some(true);
        }
        if !matches!(self.before(start), b"(" | b",") || !matches!(sign, b"," | b")") {
            return Some(false);
        }
        Some(inside.last().is_some_and(|&(open, number)| {
            open > 0
                && self.is_open(open, b"(")
                && self.ends_value(open - 1)
                && !is_control(self.text(open - 1))
                && (!self.leaves_alone(open - 1)
                    || number == 0 && is_assigning(self.text(open - 1)))
        }))
    }

    /// Whether something else than what is written can be in it.
    fn is_loose(&self, open: u32) -> bool {
        let behind = self.loose.partition_point(|(start, _)| *start <= open);
        behind > 0 && open < self.loose[behind - 1].1
    }

    /// Where `a.b["c"][d]` ends, and what the last part of it is.
    fn members(&self, start: u32) -> Option<(u32, Last)> {
        let (mut at, mut last) = (start + 1, Last::Itself);
        loop {
            self.budget.spend(1)?;
            if matches!(self.text(at), b"." | b"?.") && self.kind(at + 1) == Some(Kind::Name) {
                last = Last::Name(at + 1);
                at += 2;
            } else if self.is_open(at, b"[") {
                let is_text = self.kind(at + 1) == Some(Kind::Text) && self.pair(at) == at + 2;
                last = match is_text {
                    true => Last::Name(at + 1),
                    false => Last::Computed,
                };
                at = self.next(at);
            } else {
                return Some((at, last));
            }
        }
    }

    /// `Object.assign(a, {b: c})` gives `b` to `a`. Whether that is all it does.
    fn assigns(&mut self, open: u32) -> Option<bool> {
        let mut is_all = true;
        for (start, end) in self.parts(open + 1, self.pair(open)).into_iter().skip(1) {
            if !self.is_open(start, b"{") || self.next(start) != end {
                is_all = false;
                continue;
            }
            for (start, end) in self.parts(start + 1, end - 1) {
                let base = match self.text(start + 1) {
                    b":" => Base::Value(start + 2, end),
                    _ if end - start == 1 => Base::Value(start, end),
                    _ => {
                        is_all = false;
                        continue;
                    }
                };
                match self.word_of[start as usize] {
                    NONE => is_all = false,
                    _ => self.field(start, base, false)?,
                }
            }
        }
        Some(is_all)
    }

    /// Functions that change nothing of what they are given.
    fn leaves_alone(&self, callee: u32) -> bool {
        let name = self.text(callee);
        if (self.marks.is_member)(name) || is_asking(name) {
            return true;
        }
        let of = match self.is_member(callee) && callee >= 2 {
            true => self.text(callee - 2),
            false => b"",
        };
        match of {
            b"console" | b"JSON" | b"Math" | b"Buffer" | b"Number" | b"String" => true,
            b"Object" => !name.starts_with(b"define") && name != b"setPrototypeOf",
            b"Array" => true,
            b"" => matches!(
                name,
                b"String"
                    | b"Number"
                    | b"Boolean"
                    | b"Symbol"
                    | b"BigInt"
                    | b"parseInt"
                    | b"parseFloat"
                    | b"isNaN"
                    | b"Set"
                    | b"Map"
                    | b"Error"
                    | b"TypeError"
                    | b"RangeError"
                    | b"structuredClone"
                    | b"Uint8Array"
                    | b"Array"
            ),
            // Cryptography only reads what it is told, and others compare or look
            // something up.
            _ => matches!(
                name,
                b"importKey"
                    | b"exportKey"
                    | b"generateKey"
                    | b"deriveKey"
                    | b"deriveBits"
                    | b"wrapKey"
                    | b"unwrapKey"
                    | b"encrypt"
                    | b"decrypt"
                    | b"sign"
                    | b"verify"
                    | b"digest"
                    | b"includes"
                    | b"indexOf"
                    | b"test"
                    | b"has"
                    | b"get"
                    | b"concat"
                    | b"join"
                    | b"startsWith"
                    | b"endsWith"
                    | b"equals"
            ),
        }
    }

    fn parameters(&mut self, start: u32, number: u32) -> Option<()> {
        let function = &self.functions[number as usize];
        let ((from, to), name) = (function.parameters, function.name);
        let own = self.scope_at(from, start);
        for (index, (mut from, to)) in self.parts(from, to).into_iter().enumerate() {
            // `private readonly a: string`
            while self.kind(from) == Some(Kind::Name) && self.kind(from + 1) == Some(Kind::Name) {
                from += 1;
            }
            let source = Source {
                base: Base::Parameter(number, index as u32),
                path: Vec::new(),
                default: None,
            };
            self.pattern((from, to), own, &source, 16)?;
        }
        let is_function = self.text(start) == b"function";
        if let Some(name) = name.filter(|_| is_function) {
            let before = start.checked_sub(1);
            let is_statement = before.is_none_or(|before| {
                self.kind(before) != Some(Kind::Open) && self.ends_value(before)
                    || matches!(self.text(before), b";" | b"{" | b"default" | b"async")
            });
            let scope = if is_statement {
                self.scope_of[start as usize]
            } else {
                own
            };
            let source = Source {
                base: Base::Function(number),
                path: Vec::new(),
                default: None,
            };
            self.declared.insert(name);
            self.declare(scope, name, Some(source))?;
        }
        Some(())
    }

    /// The scope of the function whose parameters begin here. One without any
    /// begins with the closing bracket, which can't be told by the token alone.
    fn scope_at(&self, first: u32, start: u32) -> u32 {
        let mut scope = self.scope_of.get(first as usize).copied().unwrap_or(0);
        while scope != 0 && self.scopes[scope as usize].start > start {
            let parent = self.scopes[scope as usize].parent;
            if self.scopes[scope as usize].is_function || self.budget.spend(1).is_none() {
                return scope;
            }
            scope = parent;
        }
        scope
    }

    /// `a = 1, {b} = c` after `var`, `let` or `const`.
    fn declarations(&mut self, start: u32, scope: u32) -> Option<()> {
        let mut at = start;
        loop {
            if !matches!(self.kind(at), Some(Kind::Name | Kind::Open)) {
                return Some(());
            }
            let pattern = (at, self.next(at));
            at = pattern.1;
            // The type in TypeScript.
            if self.dialect != Dialect::Script && matches!(self.text(at), b":" | b"!") {
                let end = at + 200;
                while at < end && !matches!(self.text(at), b"=" | b";" | b"," | b"of" | b"in") {
                    if matches!(self.kind(at), None | Some(Kind::Close)) {
                        break;
                    }
                    at = self.next(at);
                }
            }
            let base = match self.text(at) {
                b"=" => {
                    let value = at + 1;
                    at = self.value_end(value);
                    Some(Base::Value(value, at))
                }
                b"of" | b"in" => Some(Base::Open),
                _ => None,
            };
            let source = Source {
                base: base.unwrap_or(Base::Open),
                path: Vec::new(),
                default: None,
            };
            if base.is_none() && self.kind(pattern.0) == Some(Kind::Name) {
                self.declared.insert(pattern.0);
                self.declare(scope, pattern.0, None)?;
            } else {
                self.pattern(pattern, scope, &source, 16)?;
            }
            if self.text(at) != b"," {
                return Some(());
            }
            at += 1;
        }
    }

    /// `import a, {b as c} from "d"`, `import * as a from "b"`
    fn imports(&mut self, start: u32, scope: u32) -> Option<()> {
        // `import a = require("b")` in TypeScript
        if self.text(start + 2) == b"=" {
            return self.declarations(start + 1, scope);
        }
        let mut end = start + 1;
        while self.kind(end) != Some(Kind::Text) {
            let text = self.text(end);
            if !matches!(self.kind(end), Some(Kind::Name | Kind::Open | Kind::Sign))
                || matches!(text, b"(" | b"." | b";")
            {
                return Some(());
            }
            end = self.next(end);
        }
        let mut at = start + 1;
        while at < end {
            self.budget.spend(1)?;
            let is_name = self.kind(at) == Some(Kind::Name);
            let is_listed = self.scope_of[at as usize] != self.scope_of[start as usize];
            let (name, member) = if self.text(at + 1) == b"as" && at + 2 < end {
                let member = (self.text(at) != b"*").then(|| self.member_name(at));
                (at + 2, member)
            } else if is_name && !matches!(self.text(at), b"from" | b"type") {
                (at, is_listed.then(|| self.text(at)))
            } else {
                at += 1;
                continue;
            };
            let source = Source {
                base: Base::Import(end),
                path: member.map(Step::Name).into_iter().collect(),
                default: None,
            };
            self.declared.extend(at..=name);
            self.declare(scope, name, Some(source))?;
            at = name + 1;
        }
        Some(())
    }

    pub(super) fn imported(&self) -> impl Iterator<Item = String> + '_ {
        (0..self.count()).filter_map(|at| {
            if self.kind(at) != Some(Kind::Text) || self.budget.spend(1).is_none() {
                return None;
            }
            let previous = self.before(at);
            let named = matches!(previous, b"import" | b"from")
                || previous == b"("
                    && at >= 2
                    && matches!(self.text(at - 2), b"require" | b"import");
            named.then(|| self.decoded(self.quoted(at))).flatten()
        })
    }

    fn member_name(&self, index: u32) -> &'a [u8] {
        match self.kind(index) {
            Some(Kind::Text) => self.quoted(index),
            _ => self.text(index),
        }
    }

    /// `name = value`, for a name that was declared before, or a field of a class.
    fn assignment(&mut self, index: u32, scope: u32) -> Option<()> {
        let sign = self.text(index + 1);
        let class = self.scopes[scope as usize].start;
        if self.classes.contains(&class) {
            // `private alg: string = "x"` has a type in between.
            let starts = matches!(sign, b"=") || sign == b":" && self.dialect != Dialect::Script;
            let last = index + 20;
            let mut at = index + 1;
            while starts && at < last && !matches!(self.text(at), b"=" | b";" | b"(" | b"") {
                at = self.next(at);
            }
            if starts && self.text(at) == b"=" {
                let value = Base::Value(at + 1, self.value_end(at + 1));
                self.field(index, value, true)?;
            }
            return Some(());
        }
        // Its declaration has told that already.
        if self.declared.contains(&index) {
            return Some(());
        }
        if self.text(index) == b"require" && sign == b")" {
            let (mut start, mut end) = (index, index + 1);
            while self.is_group(start, end, self.count()) {
                self.budget.spend(1)?;
                start = self.pair(end);
                end += 1;
            }
            if self.given_by(end).is_some() {
                self.later.push((index, OPEN));
                return Some(());
            }
        }
        let is_each = matches!(sign, b"of" | b"in") && self.before(index) == b"(";
        let base = match self.given_by(index + 1) {
            Some(Base::Open) if sign == b"+=" => Base::Append(index + 2, self.value_end(index + 2)),
            None if is_each => Base::Open,
            Some(base) => base,
            None => return Some(()),
        };
        self.later.push((index, Source { base, ..OPEN }));
        Some(())
    }

    /// `123: (e) => { e.exports = require("crypto") }`, which is how webpack
    /// writes a module that isn't in the bundle.
    fn find_modules(&mut self) {
        for index in 6..self.count() {
            if self.text(index) != b"require"
                || self.text(index - 1) != b"="
                || self.text(index - 2) != b"exports"
                || self.kind(index + 2) != Some(Kind::Text)
            {
                continue;
            }
            let mut at = self.scopes[self.scope_of[index as usize] as usize].start;
            // Before the body are `(e, t) =>`, `e =>` or `function (e)`, all with
            // `123:` before them, or only `123(e)`.
            for _ in 0..5 {
                at = match at.checked_sub(1) {
                    Some(before) if self.kind(before) == Some(Kind::Close) => self.pair(before),
                    Some(before) => before,
                    None => break,
                };
                let before = self.before(at);
                let is_method = self.is_open(at, b"(") && before != b"function" && before != b":";
                if is_method || self.text(at) == b":" {
                    break;
                }
            }
            let key = match at
                .checked_sub(1)
                .and_then(|key| Some((key, self.kind(key)?)))
            {
                Some((key, Kind::Text)) => self.quoted(key),
                Some((key, Kind::Number | Kind::Name)) => self.text(key),
                _ => continue,
            };
            if let Ok(name) = std::str::from_utf8(self.quoted(index + 2)) {
                self.modules.insert(key.to_vec(), module(name));
            }
        }
    }

    /// Whether something in a short value shows that it could be cryptography.
    fn is_marked(&self, start: u32, end: u32) -> bool {
        (start..end).any(|at| match self.kind(at) {
            Some(Kind::Name) => {
                (self.marks.is_member)(self.text(at))
                    || self.text(at) == b"crypto" && self.is_reference(at)
                    || self.is_random_source(at)
            }
            Some(Kind::Text) if self.before(at) == b"(" => {
                self.modules.contains_key(self.quoted(at)) || self.is_module(at)
            }
            Some(Kind::Number) => {
                self.before(at) == b"(" && self.modules.contains_key(self.text(at))
            }
            _ => false,
        })
    }

    /// Whether `Math` can give its generator here. Large programs round numbers
    /// everywhere, and following all of these would leave no time for the rest.
    fn is_random_source(&self, at: u32) -> bool {
        self.text(at) == mark(&MATH)
            && self.is_reference(at)
            && (!matches!(self.text(at + 1), b"." | b"?.")
                || self.member_name(at + 2) == mark(&RANDOM))
    }

    fn is_module(&self, text: u32) -> bool {
        self.decoded(self.quoted(text))
            .is_some_and(|name| (self.marks.is_module)(&module(&name)))
    }

    /// It is told by what it says when it fails.
    fn find_helper(&self) -> Option<u32> {
        let says = b"Dynamic require of \"";
        let mut all = 0..self.count();
        let place = all.find(|index| {
            let text = self.text(*index);
            matches!(self.kind(*index), Some(Kind::Text | Kind::Chunk))
                && (text.starts_with(says) || text.get(1..).is_some_and(|t| t.starts_with(says)))
        })?;
        let sources = (0..).zip(&self.names).flat_map(|(name, sources)| {
            let ranges = sources.iter().filter_map(|source| match source.base {
                Base::Value(start, end) if (start..end).contains(&place) => Some(end - start),
                _ => None,
            });
            ranges.map(move |length| (length, name))
        });
        sources.min().map(|(_, name)| name)
    }

    pub fn is_helper(&self, index: u32) -> bool {
        self.helper.is_some() && self.resolve(index) == self.helper
    }

    /// Following every name of a file would take long, and few lead anywhere.
    fn find_hot(&mut self) {
        let mut given: HashMap<u32, Vec<u32>> = HashMap::new();
        let mut hot = Vec::new();
        for (name, sources) in (0..).zip(&self.names) {
            for source in sources {
                let is_hot = match source.base {
                    Base::Import(text) => self.is_module(text),
                    Base::Value(start, end) if end - start <= MAX_ALIAS => {
                        if self.budget.spend((end - start) as usize).is_none() {
                            return;
                        }
                        for at in start..end {
                            if let Some(of) = self.reference_at.get(&at) {
                                given.entry(*of).or_default().push(name);
                            }
                        }
                        self.is_marked(start, end)
                    }
                    _ => false,
                };
                let is_named = |step: &Step| match step {
                    Step::Name(name) => (self.marks.is_member)(name),
                    Step::Index(_) => false,
                };
                if is_hot || source.path.iter().any(is_named) {
                    hot.push(name);
                }
            }
        }
        let mut all = HashSet::new();
        while let Some(name) = hot.pop() {
            if all.insert(name) {
                hot.extend(given.get(&name).into_iter().flatten());
            }
        }
        self.hot = all;
        self.reference_at = HashMap::new();
    }

    /// Whether anything that begins with this token could be cryptography.
    fn is_hot(&self, start: u32) -> bool {
        let text = self.text(start);
        let first = start + 1;
        match self.resolve(start) {
            Some(name) if self.hot.contains(&name) => return true,
            Some(_) => {}
            None if self.is_random_source(start) => return true,
            None if matches!(
                text,
                b"crypto" | b"require" | b"import" | b"eval" | b"Function" | b"Object"
            ) =>
            {
                return true
            }
            None => {}
        }
        if self.is_open(first, b"(") && self.pair(first) == first + 2 {
            let key = match self.kind(first + 1) {
                Some(Kind::Text) => self.quoted(first + 1),
                _ => self.text(first + 1),
            };
            if self.modules.contains_key(key) {
                return true;
            }
        }
        let is_named =
            |name: &[u8]| (self.marks.is_member)(name) || (self.marks.is_connecting)(name);
        if is_named(text) || self.is_open(first, b"(") && self.is_given_tls(first) {
            return true;
        }
        let mut at = first;
        while self.budget.spend(1).is_some() {
            let is_hot = match self.text(at) {
                b"." | b"?." => {
                    at += 1;
                    is_named(self.text(at))
                }
                b"[" => is_named(self.member_name(at + 1)),
                b"(" | b"!" => false,
                _ => return false,
            };
            if is_hot {
                return true;
            }
            at = self.next(at);
        }
        false
    }

    /// The name a token stands for, if the file declares it.
    fn resolve(&self, index: u32) -> Option<u32> {
        let word = self.word_of[index as usize];
        let mut scope = self.scope_of[index as usize];
        while scope != NONE {
            self.budget.spend(1)?;
            if let Some(name) = self.by_name.get(&(scope, word)) {
                return Some(*name);
            }
            scope = self.scopes[scope as usize].parent;
        }
        None
    }

    pub fn replaced_require(&self, at: u32) -> bool {
        self.text(at) == b"require"
            && (self.resolve(at).is_some()
                || self.require_write.is_some_and(|write| write < at)
                || self.budget.is_spent())
    }

    pub fn without_groups(&self, mut start: u32, mut end: u32) -> (u32, u32) {
        while self.is_open(start, b"(")
            && self.pair(start) + 1 == end
            && self.budget.spend(1).is_some()
        {
            start += 1;
            end -= 1;
        }
        (start, end)
    }

    /// The ordinary value reader also recognizes the browser global `crypto`,
    /// and bundlers can supply their own loaders. Neither establishes a Node
    /// constant. Require a direct binding and a chain of named members.
    pub fn node_constant(&self, start: u32, end: u32) -> bool {
        let (mut root, mut stop) = self.without_groups(start, end);
        while stop > root + 2
            && self.text(stop - 2) == b"."
            && self.kind(stop - 1) == Some(Kind::Name)
        {
            if self.budget.spend(1).is_none() {
                return false;
            }
            (root, stop) = self.without_groups(root, stop - 2);
        }
        if root + 1 != stop || self.kind(root) != Some(Kind::Name) {
            return false;
        }
        let Some(id) = self.resolve(root) else {
            return false;
        };
        let [source] = self.names[id as usize].as_slice() else {
            return false;
        };
        if source.default.is_some() || self.changed_at.get(&id).is_some_and(|at| *at < root) {
            return false;
        }
        match source.base {
            Base::Import(_) => {}
            Base::Value(from, to) if to <= root => {
                let (loader, mut after) = self.without_groups(from, to);
                if after >= loader + 2
                    && self.text(after - 2) == b"."
                    && self.text(after - 1) == b"constants"
                {
                    after -= 2;
                }
                if self.text(loader) != b"require"
                    || self.replaced_require(loader)
                    || !self.is_open(loader + 1, b"(")
                    || self.pair(loader + 1) + 1 != after
                {
                    return false;
                }
                let args = self.parts(loader + 2, after - 1);
                let &[(first, last)] = args.as_slice() else {
                    return false;
                };
                let (first, last) = self.without_groups(first, last);
                if first + 1 != last || self.kind(first) != Some(Kind::Text) {
                    return false;
                }
            }
            _ => return false,
        }
        let value = self.value_of(start, end);
        !self.budget.is_spent()
            && !value.open
            && value.known.len() == 1
            && value.modules().any(|(module, path)| {
                module.as_ref() == "crypto"
                    && path.len() == 2
                    && path[0].as_ref() == "constants"
                    && path[1].as_bytes() == self.text(end - 1)
            })
    }

    pub fn replaced_signature(&self, root: u32, last: u32) -> bool {
        root != last
            && self.resolve(root).is_some_and(|id| {
                self.signature_writes
                    .get(&(id, self.member_name(last)))
                    .is_some_and(|at| *at < root)
            })
    }

    /// A literal options object, and whether a write or escape can have
    /// changed it. Even then, its padding is evidence of a relevant choice.
    pub fn signature_options(&self, start: u32, end: u32) -> Option<(u32, bool)> {
        let (mut from, mut to) = self.without_groups(start, end);
        let mut changed = false;
        if from + 1 == to && self.kind(from) == Some(Kind::Name) {
            let id = self.resolve(from)?;
            let [source] = self.names[id as usize].as_slice() else {
                return None;
            };
            let Base::Value(first, last) = source.base else {
                return None;
            };
            if last > from || !source.path.is_empty() || source.default.is_some() {
                return None;
            }
            changed = self.changed_at.get(&id).is_some_and(|at| *at < from);
            (from, to) = self.without_groups(first, last);
        }
        (self.is_open(from, b"{") && self.pair(from) + 1 == to).then_some((from, changed))
    }

    /// Follow a directly created Sign or Verify, either chained or stored
    /// in a single local. Only updates to the stream can precede its use.
    pub fn signature_arguments(
        &self,
        start: u32,
        last: u32,
        method: &[u8],
    ) -> Option<Vec<(u32, u32)>> {
        if !self.is_open(last + 1, b"(") {
            return None;
        }
        let after = self.next(last + 1);
        let mut at = after;
        let mut uses = [].iter();
        if start >= 2 && self.text(start - 1) == b"=" && self.declared.contains(&(start - 2)) {
            let binding = self.resolve(start - 2)?;
            let [source] = self.names[binding as usize].as_slice() else {
                return None;
            };
            if matches!(source.base, Base::Value(from, to) if from == start && to == after)
                && source.path.is_empty()
            {
                uses = self.uses.get(&binding)?.iter();
                at = *uses.next()? + 1;
            }
        }
        loop {
            self.budget.spend(1)?;
            if at < after || self.text(at) != b"." || !self.is_open(at + 2, b"(") {
                return None;
            }
            let name = self.text(at + 1);
            if name == method {
                return Some(self.parts(at + 3, self.pair(at + 2)));
            }
            if !matches!(name, b"update" | b"end") {
                return None;
            }
            at = self.next(at + 2);
            if self.text(at) != b"." {
                at = *uses.next()? + 1;
            }
        }
    }

    /// The declaration that a direct call can reach, if the name has no other value.
    pub fn function_binding(&self, index: u32) -> Option<u32> {
        if self.kind(index) != Some(Kind::Name) || self.is_member(index) {
            return None;
        }
        let id = self.resolve(index)?;
        let [source] = self.names[id as usize].as_slice() else {
            return None;
        };
        matches!(source.base, Base::Function(_)).then_some(id)
    }

    /// Whether a word is a name that stands for something, and not a member, the
    /// key of an object or a word of the language.
    fn is_reference(&self, index: u32) -> bool {
        if self.kind(index) != Some(Kind::Name)
            || self.is_member(index)
            || self.declared.contains(&index)
        {
            return false;
        }
        let text = self.text(index);
        let is_called = text == b"of" && self.is_open(index + 1, b"(");
        if is_operator(text, self.dialect) && !is_called || is_control(text) {
            return false;
        }
        let is_key = self.text(index + 1) == b":" && matches!(self.before(index), b"{" | b",");
        // `name(a) { }`, also without its body in TypeScript.
        let class = self.scopes[self.scope_of[index as usize] as usize].start;
        let is_method = self.is_open(index + 1, b"(")
            && (self.function_at.contains_key(&index) || self.classes.contains(&class));
        !is_key
            && !is_method
            && !matches!(text, b"var" | b"let" | b"const" | b"function" | b"class")
    }

    /// The names of the functions around a token, the nearest first.
    pub fn callers(&self, index: u32) -> Vec<u32> {
        let mut names = Vec::new();
        self.find_callers(index, &mut names);
        names
    }

    fn find_callers(&self, index: u32, names: &mut Vec<u32>) -> Option<()> {
        let mut scope = self.scope_of[index as usize];
        while scope != NONE && scope != 0 && names.len() < MAX_CALLERS {
            self.budget.spend(1)?;
            let of = &self.scopes[scope as usize];
            if of.is_function {
                let start = of.start;
                // The scope begins behind `name(` or `name = (`, or at `a =>`.
                let mut at = start.checked_sub(1)?;
                if !self.is_open(at, b"(") {
                    at = start;
                }
                let mut before = at.checked_sub(1)?;
                if self.text(before) == b"function" || self.text(before) == b"async" {
                    before = before.checked_sub(1)?;
                }
                if matches!(self.text(before), b"=" | b":") {
                    before = before.checked_sub(1)?;
                }
                let name = self.text(before);
                let is_name =
                    self.kind(before) == Some(Kind::Name) && !is_operator(name, self.dialect);
                if is_name && !is_control(name) {
                    names.push(before);
                }
            }
            scope = of.parent;
        }
        Some(())
    }

    fn decoded(&self, raw: &[u8]) -> Option<String> {
        if raw.len() > MAX_TEXT as usize {
            return None;
        }
        let text = String::from_utf8(unescaped(raw)?).ok()?;
        Some(text.replace(HOLE, "\u{fffd}"))
    }

    /// Everything that a name can be.
    fn name(&self, name: u32, depth: usize) -> Values {
        match self.known.borrow().get(&name) {
            Some(Known::Told(known)) => {
                self.budget.spend(known.known.len() * 32);
                return (**known).clone();
            }
            // It is given itself, which adds nothing.
            Some(Known::Asked(place)) => {
                self.circle.set(self.circle.get().min(*place));
                return Values::default();
            }
            None => {}
        }
        let place = self.asked.get();
        self.asked.set(place + 1);
        self.known.borrow_mut().insert(name, Known::Asked(place));
        let sources = &self.names[name as usize];
        let mut values = Values::default();
        let mut generation = GeneratorPart::Fixed;
        let mut appended = false;
        for source in sources {
            if self.budget.spend(8).is_none() {
                values.open = true;
                break;
            }
            let from = self.source(source, depth);
            generation = generation.with(from.generator_part());
            if matches!(source.base, Base::Append(..)) {
                appended = true;
                values.open = true;
            } else {
                values.add(from);
            }
        }
        self.asked.set(place);
        if appended
            && !values.known.is_empty()
            && self.circle.get() >= place
            && !self.budget.is_spent()
        {
            if let Some((call, returned)) = generation.source() {
                values = Values::one(Value::Random(call, returned));
            }
        }
        // What was told inside of a circle can lack what the rest of it adds.
        if self.circle.get() < place {
            values.open = true;
        } else {
            self.circle.set(NONE);
        }
        values.open |= values.known.is_empty();
        let told = Known::Told(Arc::new(values.clone()));
        self.known.borrow_mut().insert(name, told);
        values
    }

    fn source(&self, source: &Source, depth: usize) -> Values {
        let mut values = match source.base {
            Base::Value(start, end) | Base::Append(start, end) => self.value(start, end, depth),
            Base::Import(text) => match self.decoded(self.quoted(text)) {
                Some(name) => Values::one(Value::Module(module(&name), Vec::new())),
                None => Values::open(),
            },
            Base::Function(function) => Values::one(Value::Function(function)),
            Base::Class => Values::one(Value::Own),
            Base::Parameter(function, index) => self.given(function, index, depth),
            Base::Open => Values::open(),
        };
        for step in &source.path {
            values = match step {
                Step::Name(name) => self.member(&values, name, depth),
                Step::Index(index) => self.element(&values, *index, depth),
            };
        }
        if let Some((start, end)) = source.default {
            values.add(self.value(start, end, depth));
        }
        values
    }

    /// The name a function is declared with, or that it is assigned to.
    fn name_of(&self, function: &Function) -> Option<u32> {
        let start = function.parameters.0;
        let name = function.name.or_else(|| {
            let mut begins = start.saturating_sub(u32::from(self.before(start) == b"("));
            while matches!(self.before(begins), b"async" | b"function" | b"*") {
                begins -= 1;
            }
            let before = begins.saturating_sub(1);
            (before > 0 && self.text(before) == b"=" && !self.is_member(before - 1))
                .then(|| before - 1)
        });
        name.filter(|name| self.kind(*name) == Some(Kind::Name))
    }

    /// What a function is given for a parameter, where the file has all calls.
    fn given(&self, function: u32, index: u32, depth: usize) -> Values {
        let Some(name) = self.name_of(&self.functions[function as usize]) else {
            return Values::open();
        };
        let Some(binding) = self.resolve(name) else {
            return Values::open();
        };
        // Other files can call it.
        let mut before = name;
        while let Some(at) = before.checked_sub(1).filter(|_| name - before < 4) {
            before = at;
            match self.text(at) {
                b"export" => return Values::open(),
                b"function" | b"*" | b"async" | b"const" | b"let" | b"var" | b"default" => {}
                _ => break,
            }
        }
        // With another value it isn't always this function that is called.
        if self.names[binding as usize].len() != 1 {
            return Values::open();
        }
        let mut values = Values {
            open: self.changes_arguments,
            ..Values::default()
        };
        for used in self.uses.get(&binding).into_iter().flatten() {
            if *used == name {
                continue;
            }
            let is_call = self.is_open(used + 1, b"(") && self.before(*used) != b"function";
            if !is_call || self.budget.spend(1).is_none() {
                values.open = true;
                continue;
            }
            let given = self.parts(used + 2, self.pair(used + 1));
            let spread = given.iter().any(|part| self.text(part.0) == b"...");
            match given.get(index as usize) {
                _ if spread => values.open = true,
                Some((start, end)) => values.add(self.value(*start, *end, depth)),
                None => {}
            }
        }
        values
    }

    /// The value between two tokens.
    pub fn value_of(&self, start: u32, end: u32) -> Values {
        self.value(start, end, MAX_DEPTH)
    }

    fn value(&self, mut start: u32, mut end: u32, depth: usize) -> Values {
        let Some(depth) = depth.checked_sub(1) else {
            return Values::open();
        };
        if start >= end || self.budget.is_spent() {
            return Values::open();
        }
        if matches!(self.text(start), b"await" | b"async") && start + 1 < end {
            start += 1;
        }
        let is_function = self.text(start) == b"function"
            || self.text(start + 1) == b"=>"
            || self.is_open(start, b"(") && self.function_at.contains_key(&start);
        if is_function {
            return Values::one(Value::Function(NONE));
        }
        if end - start == 3
            && matches!(self.text(start + 1), b"<<" | b"**")
            && !self.text(start).ends_with(b"n")
            && !self.text(start + 2).ends_with(b"n")
        {
            let numbers = self.number(start).zip(self.number(start + 2));
            let result = match (self.text(start + 1), numbers) {
                (b"**", Some((2, exponent @ 0..=52))) => Some(1_i64 << exponent),
                (b"<<", Some((left, right)))
                    if left.unsigned_abs() <= (1 << 53) && right.unsigned_abs() <= (1 << 53) =>
                {
                    Some(i64::from((left as i32).wrapping_shl(right as u32)))
                }
                _ => None,
            };
            if let Some(number) = result {
                return Values::one(Value::Number(number));
            }
        }
        let (mut comma, mut choice, mut either, mut both) = (None, None, None, None);
        let (mut assigned, mut plus, mut other) = (None, Vec::new(), false);
        let mut scale = None;
        let mut at = start;
        while at < end {
            if self.budget.spend(1).is_none() {
                return Values::open();
            }
            let text = self.text(at);
            match self.kind(at) {
                Some(Kind::Sign) => match text {
                    b"," => comma = Some(at),
                    b"?" => choice = choice.or(Some(at)),
                    b"||" | b"??" => either = Some(at),
                    b"&&" => both = Some(at),
                    b"=" => assigned = assigned.or(Some(at)),
                    b"+" if at > start => plus.push(at),
                    b"*" if scale.is_none() => scale = Some(at),
                    b"." | b"?." | b"!" | b":" | b"..." => {}
                    b"-" if at == start => {}
                    _ => other = true,
                },
                Some(Kind::Name) if at > start && !self.is_member(at) => match text {
                    b"as" | b"satisfies" if self.dialect != Dialect::Script => {
                        end = at;
                        break;
                    }
                    b"in" | b"instanceof" => other = true,
                    _ => {}
                },
                _ => {}
            }
            at = self.next(at);
        }
        if let Some(sign) = comma.or(assigned) {
            return self.value(sign + 1, end, depth);
        }
        if let Some(sign) = choice {
            // The colon that belongs to it.
            let (mut inside, mut at) = (0, sign + 1);
            while at < end {
                match self.text(at) {
                    b"?" if self.kind(at) == Some(Kind::Sign) => inside += 1,
                    b":" if self.kind(at) == Some(Kind::Sign) && inside == 0 => break,
                    b":" if self.kind(at) == Some(Kind::Sign) => inside -= 1,
                    _ => {}
                }
                at = self.next(at);
            }
            let mut values = self.value(sign + 1, at, depth);
            values.add(self.value(at + 1, end, depth));
            return values;
        }
        if let Some(sign) = either {
            let mut values = self.value(start, sign, depth);
            values.known.remove(&Value::Null);
            values.add(self.value(sign + 1, end, depth));
            return values;
        }
        if let Some(sign) = both {
            let mut values = self.value(sign + 1, end, depth);
            values.open |= values.random().is_some();
            return values;
        }
        if other {
            return Values::open();
        }
        if !plus.is_empty() {
            let mut text = Joined::new(self.budget);
            let mut from = start;
            for sign in plus.into_iter().chain([end]) {
                if text.add(self.value(from, sign, depth)).is_none() {
                    break;
                }
                from = sign + 1;
            }
            let values = text.values();
            return if scale.is_some() && values.random().is_none() {
                Values::open()
            } else {
                values
            };
        }
        if let Some(sign) = scale.filter(|_| self.has_random_source()) {
            let left = self.value(start, sign, depth);
            let right = self.value(sign + 1, end, depth);
            let number = |values: &Values| {
                !values.open
                    && values.known.len() == 1
                    && matches!(values.known.first(), Some(Value::Number(_)))
            };
            if number(&right) && left.random().is_some() {
                return left;
            }
            if number(&left) && right.random().is_some() {
                return right;
            }
        }
        if scale.is_some() {
            return Values::open();
        }
        if self.text(start) == b"-" {
            return match self.number(start + 1) {
                Some(number) if start + 2 == end => {
                    Values::one(Value::Number(number.wrapping_neg()))
                }
                _ => Values::open(),
            };
        }
        let (values, after) = self.follow(start, end, depth, &mut |_| {});
        if after < end && !(self.text(after) == b"!" && after + 1 == end) {
            return Values::open();
        }
        values
    }

    pub fn number(&self, index: u32) -> Option<i64> {
        if self.kind(index) != Some(Kind::Number) {
            return None;
        }
        let text = std::str::from_utf8(self.text(index)).ok()?.replace('_', "");
        let text = text.trim_end_matches('n').to_ascii_lowercase();
        match text.strip_prefix("0x") {
            Some(digits) => u64::from_str_radix(digits, 16).ok().map(|n| n as i64),
            // Made smaller, `1000000` is `1e6`.
            None if text.contains('e') => {
                let number: f64 = text.parse().ok()?;
                let is_whole = number.fract() == 0.0 && number.abs() < 1e15;
                is_whole.then_some(number as i64)
            }
            None => text.parse().ok(),
        }
    }

    /// Every use that begins with this token: `a`, `a.b` and `a.b(c)` of
    /// `a.b(c).d`.
    pub fn visit(&self, start: u32, visitor: &mut dyn FnMut(Use<'a>)) {
        if self.is_reference(start) && self.is_hot(start) {
            self.follow(start, self.count(), MAX_DEPTH, visitor);
        }
    }

    /// The value that begins here with all that is taken from it, and where that
    /// ends.
    fn follow(
        &self,
        start: u32,
        end: u32,
        depth: usize,
        visitor: &mut dyn FnMut(Use<'a>),
    ) -> (Values, u32) {
        let Some(depth) = depth.checked_sub(1) else {
            return (Values::open(), start + 1);
        };
        let mut at = start + 1;
        let text = self.text(start);
        let mut values = match self.kind(start) {
            Some(Kind::Text) => match self.decoded(self.quoted(start)) {
                Some(text) => Values::one(Value::Text(text.into())),
                None => Values::open(),
            },
            Some(Kind::Number) => match self.number(start) {
                Some(number) => Values::one(Value::Number(number)),
                None => Values::open(),
            },
            Some(Kind::Open) => {
                at = self.next(start);
                match text {
                    b"(" => self.value(start + 1, at - 1, depth),
                    b"[" => Values::one(Value::Array(start)),
                    b"{" => Values::one(Value::Object(start)),
                    b"`" => self.template(start, depth),
                    _ => Values::open(),
                }
            }
            Some(Kind::Name) => match text {
                b"new" => return self.follow(start + 1, end, depth, visitor),
                b"this" => Values::one(Value::Own),
                b"null" | b"undefined" => Values::one(Value::Null),
                b"void" if self.kind(at) == Some(Kind::Number) => {
                    at += 1;
                    Values::one(Value::Null)
                }
                _ => match self.resolve(start) {
                    Some(name) => self.name(name, depth),
                    None if text == b"exports" => Values::one(Value::Own),
                    None if !self.math_changed && text == mark(&MATH) => Values::one(Value::Math),
                    None if text == mark(&STRING)
                        || text == mark(&NUMBER)
                        || text == mark(&PARSE_INT) =>
                    {
                        Values::one(Value::Convert)
                    }
                    // Node.js and browsers have it without asking for it.
                    None if text == b"crypto" => {
                        Values::one(Value::Module("crypto".into(), Vec::new()))
                    }
                    None => Values::open(),
                },
            },
            _ => Values::open(),
        };
        let mut last = start;
        // Whether the last thing was named and not used yet.
        let mut named = self.kind(start) == Some(Kind::Name);
        loop {
            if self.budget.spend(1).is_none() {
                return (Values::open(), at);
            }
            let sign = if at < end { self.text(at) } else { b"" };
            let is_optional = sign == b"?." && self.kind(at + 1) == Some(Kind::Open);
            if is_optional {
                at += 1;
            }
            let bracket = if at < end && self.kind(at) == Some(Kind::Open) {
                self.text(at)
            } else {
                b""
            };
            if !is_optional && matches!(sign, b"." | b"?.") {
                if self.kind(at + 1) != Some(Kind::Name) {
                    return (Values::open(), at);
                }
                last = at + 1;
                at += 2;
                named = true;
                values = self.member(&values, self.text(last), depth);
            } else if bracket == b"[" {
                let inside = self.value(at + 1, self.pair(at), depth);
                values = self.chosen(&values, &inside, depth);
                if let (Some(Kind::Text), 3) = (self.kind(at + 1), self.next(at) - at) {
                    last = at + 1;
                    named = true;
                } else {
                    named = false;
                }
                at = self.next(at);
            } else if bracket == b"(" {
                let arguments = self.parts(at + 1, self.pair(at));
                let result = self.result(start, last, &values, &arguments, depth);
                visitor(Use {
                    callee: values.clone(),
                    name: self.member_name(last),
                    token: start,
                    last,
                    arguments: Some(arguments),
                });
                values = result;
                named = false;
                at = self.next(at);
            } else if bracket == b"`" {
                values = Values::open();
                named = false;
                at = self.next(at);
            } else if sign == b"!"
                && !matches!(self.text(at + 1), b"=" | b"==")
                && at + 1 < end
                && self.dialect != Dialect::Script
            {
                at += 1;
            } else if self.is_group(start, at, end) {
                // `(0, a.b)(c)` calls `a.b`.
                at += 1;
            } else {
                break;
            }
        }
        if named {
            visitor(Use {
                callee: values.clone(),
                name: self.member_name(last),
                token: start,
                last,
                arguments: None,
            });
        }
        (values, at)
    }

    /// Whether the token closes brackets that have nothing else in them than
    /// what began at `start`.
    fn is_group(&self, start: u32, at: u32, end: u32) -> bool {
        if at >= end || self.kind(at) != Some(Kind::Close) || self.text(at) != b")" {
            return false;
        }
        let open = self.pair(at);
        let is_whole = match start.checked_sub(open + 1) {
            Some(0) => true,
            Some(1) => self.text(open + 1) == b"await",
            Some(2) => self.text(open + 2) == b",",
            _ => false,
        };
        // Those of a call or an `if` belong to what is before them.
        is_whole
            && open.checked_sub(1).is_none_or(|before| {
                !self.ends_value(before) && !is_control(self.text(before))
                    || matches!(
                        self.text(before),
                        b"return" | b"typeof" | b"await" | b"yield"
                    )
            })
    }

    fn template(&self, start: u32, depth: usize) -> Values {
        let end = self.pair(start);
        let mut whole = Joined::new(self.budget);
        let mut at = start + 1;
        while at < end {
            let part = match self.kind(at) {
                Some(Kind::Chunk) => match self.decoded(self.text(at)) {
                    Some(text) => Values::one(Value::Text(text.into())),
                    None => Values::open(),
                },
                _ => self.value(at + 1, self.pair(at), depth),
            };
            if whole.add(part).is_none() {
                break;
            }
            at = self.next(at);
        }
        whole.values()
    }

    /// What a call gives back.
    fn result(
        &self,
        start: u32,
        last: u32,
        callee: &Values,
        arguments: &[(u32, u32)],
        depth: usize,
    ) -> Values {
        let first = arguments.first().copied();
        let name = self.text(last);
        if !callee.open && callee.known.len() == 1 {
            match callee.known.first() {
                Some(Value::MathRandom) => return Values::one(Value::Random(start, false)),
                Some(Value::RandomMethod(call, returned))
                    if start != last && generator_method(self.member_name(last)) =>
                {
                    let method = self.member_name(last);
                    let rest = if method == mark(&REPLACE)
                        && first.is_some_and(|(from, to)| {
                            to == from + 1 && self.kind(from) == Some(Kind::Regex)
                        }) {
                        &arguments[1..]
                    } else {
                        arguments
                    };
                    if rest.iter().all(|&(from, to)| {
                        self.value(from, to, depth).generator_part() == GeneratorPart::Fixed
                    }) {
                        return Values::one(Value::Random(*call, *returned));
                    }
                    return Values::open();
                }
                Some(Value::Convert) => {
                    if let Some((from, to)) = first {
                        let values = self.value(from, to, depth);
                        if values.random().is_some()
                            && arguments[1..].iter().all(|&(from, to)| {
                                self.value(from, to, depth).generator_part() == GeneratorPart::Fixed
                            })
                        {
                            return values;
                        }
                    }
                    return Values::open();
                }
                Some(Value::Text(text))
                    if start != last
                        && self.member_name(last) == mark(&CHAR_AT)
                        && !text.contains(HOLE)
                        && text.encode_utf16().nth(1).is_some() =>
                {
                    if let Some((from, to)) = first {
                        let values = self.value(from, to, depth);
                        if values.random().is_some() {
                            return values;
                        }
                    }
                }
                Some(Value::MathRound) => {
                    if let Some((from, to)) = first {
                        let values = self.value(from, to, depth);
                        if values.random().is_some() {
                            return values;
                        }
                    }
                    return Values::open();
                }
                Some(Value::Function(function)) if self.has_random_source() => {
                    if let Some(call) = self.returned_generator(*function, depth) {
                        return Values::one(Value::Random(call, true));
                    }
                }
                _ => {}
            }
        }
        if start == last && is_asking(name) {
            if self.replaced_require(start) {
                return Values::open();
            }
            let Some((start, end)) = first else {
                return Values::open();
            };
            let asked = self.value(start, end, depth);
            let mut values = Values {
                open: asked.open,
                ..Values::default()
            };
            for value in asked.known {
                match value {
                    Value::Text(name) if !name.contains(HOLE) => {
                        values
                            .known
                            .insert(Value::Module(module(&name), Vec::new()));
                    }
                    _ => values.open = true,
                }
            }
            return values;
        }
        // The parts of a bundle ask for each other by a number or path.
        if let Some((start, end)) = first.filter(|(start, end)| end - start == 1 && callee.open) {
            let key = match self.kind(start) {
                Some(Kind::Text) => self.quoted(start),
                Some(Kind::Number) => self.text(start),
                _ => b"",
            };
            if let Some(module) = self.modules.get(key).filter(|_| end > start) {
                return Values::one(Value::Module(module.clone(), Vec::new()));
            }
        }
        // The same function with a shorter name, for what Node.js has itself.
        if let Some((start, end)) = first.filter(|_| start == last) {
            let text = self.quoted(start);
            let name = text.strip_prefix(b"node:").unwrap_or(text);
            let is_module =
                matches!(name, b"crypto" | b"https" | b"tls" | b"http2") || self.is_helper(last);
            if is_module && self.kind(start) == Some(Kind::Text) && end - start == 1 {
                let name = String::from_utf8_lossy(name);
                return Values {
                    known: [Value::Module(module(&name), Vec::new())].into(),
                    open: true,
                };
            }
        }
        // `n.n(a)()` and `__importStar(a)` are the module `a`.
        let whole = callee.modules().filter(|(_, path)| path.is_empty());
        let mut values = Values::open();
        values
            .known
            .extend(whole.map(|(name, path)| Value::Module(name.clone(), path.clone())));
        // Names are compared without regard to that.
        if start != last && matches!(name, b"toLowerCase" | b"toUpperCase" | b"trim") {
            return callee.clone();
        }
        // What cryptography gives back isn't what it was given.
        let hands_on = matches!(name, b"Object" | b"promisify");
        let is_other = |of: &Value| match of {
            Value::Function(_) => true,
            Value::Module(module, _) => hands_on && !(self.marks.is_module)(module),
            _ => false,
        };
        if !callee.known.iter().all(is_other) {
            return values;
        }
        let is_short = first.is_some_and(|(start, end)| end - start <= 12);
        if let Some((start, end)) = first.filter(|_| is_short) {
            let given = self.value(start, end, depth);
            let modules = given.modules();
            let modules = modules.filter(|(_, path)| path.is_empty() || hands_on);
            values
                .known
                .extend(modules.map(|(name, path)| Value::Module(name.clone(), path.clone())));
            if name == b"getBuiltinModule" {
                values
                    .known
                    .extend(given.known.iter().filter_map(|v| match v {
                        Value::Text(name) => Some(Value::Module(module(name), Vec::new())),
                        _ => None,
                    }));
            }
        }
        values
    }

    fn returned_generator(&self, function: u32, depth: usize) -> Option<u32> {
        if let Some(known) = self.returned.borrow().get(&function) {
            return *known;
        }
        // One that calls itself gives nothing new.
        self.returned.borrow_mut().insert(function, None);
        let found = self.find_returned(function, depth);
        self.returned.borrow_mut().insert(function, found);
        found
    }

    fn find_returned(&self, function: u32, depth: usize) -> Option<u32> {
        let (from, end) = self.functions.get(function as usize)?.body;
        let (start, end) = if self.is_open(from, b"{") {
            let start = from + 2;
            if self.text(from + 1) != b"return" || self.line_before(start) {
                return None;
            }
            (start, self.value_end(start).min(end - 1))
        } else {
            (from, end)
        };
        let (call, returned) = self.value(start, end, depth).random()?;
        (!returned && (start..end).contains(&call)).then_some(call)
    }

    /// A member of something that isn't known. Some have a name that nothing
    /// else has.
    fn guess(&self, name: &[u8]) -> Values {
        let mut values = Values::open();
        if (self.marks.is_member)(name) {
            let name = String::from_utf8_lossy(name).into();
            let of = Value::Module("crypto".into(), vec![name]);
            values.known.insert(of);
        }
        values
    }

    /// `values.name`
    fn member(&self, values: &Values, name: &[u8], depth: usize) -> Values {
        let mut out = Values::default();
        // Each of them is copied.
        if self.budget.spend(8 * values.known.len()).is_none() {
            return Values::open();
        }
        if values.open {
            out.add(self.guess(name));
        }
        for value in &values.known {
            out.add(match value {
                Value::Module(module, _) if !(self.marks.is_module)(module) => {
                    let mut guess = self.guess(name);
                    if guess.known.is_empty() {
                        guess.known.insert(value.clone());
                    }
                    guess
                }
                Value::Module(module, path) => {
                    let mut path = path.clone();
                    // Those that bundlers put around a module.
                    if !(name == b"default" && path.is_empty()) {
                        path.push(String::from_utf8_lossy(name).into());
                    }
                    if path.len() > 4 {
                        Values::open()
                    } else {
                        Values::one(Value::Module(module.clone(), path))
                    }
                }
                Value::Object(open) => match self.option(*open, name, None, depth) {
                    Some(found) => found,
                    None => self.guess(name),
                },
                Value::Own => {
                    let mut found = match self.set(NONE, name) {
                        Some(name) => self.name(name, depth),
                        None => self.guess(name),
                    };
                    found.open |= self.is_own_loose;
                    found
                }
                Value::Math if name == mark(&RANDOM) => Values::one(Value::MathRandom),
                Value::Math
                    if name == mark(&FLOOR)
                        || name == mark(&CEIL)
                        || name == mark(&ROUND)
                        || name == mark(&TRUNC) =>
                {
                    Values::one(Value::MathRound)
                }
                Value::Random(call, returned) if generator_method(name) => {
                    Values::one(Value::RandomMethod(*call, *returned))
                }
                Value::Text(text) if name == mark(&LENGTH) && !text.contains(HOLE) => {
                    Values::one(Value::Number(text.encode_utf16().count() as i64))
                }
                // It is given back as it is by the calls that change nothing.
                Value::Text(_) => Values::one(value.clone()),
                _ => Values::open(),
            });
        }
        out
    }

    fn element(&self, values: &Values, index: usize, depth: usize) -> Values {
        let mut out = Values {
            open: values.open,
            ..Values::default()
        };
        for value in &values.known {
            out.add(match value {
                Value::Array(open) => {
                    let parts = self.parts(open + 1, self.pair(*open));
                    let mut found = match parts.get(index) {
                        Some((start, end)) => self.value(*start, *end, depth),
                        None => Values::open(),
                    };
                    found.open |= self.is_loose(*open);
                    found
                }
                _ => Values::open(),
            });
        }
        out
    }

    /// `values[inside]`
    fn chosen(&self, values: &Values, inside: &Values, depth: usize) -> Values {
        if !values.open
            && values.known.len() == 1
            && matches!(values.known.first(), Some(Value::Text(text))
            if !text.contains(HOLE) && text.encode_utf16().nth(1).is_some())
            && inside.random().is_some()
        {
            return inside.clone();
        }
        let mut out = Values::default();
        for key in &inside.known {
            out.add(match key {
                Value::Text(name) if !name.contains(HOLE) => {
                    self.member(values, name.as_bytes(), depth)
                }
                Value::Number(index) => {
                    self.element(values, usize::try_from(*index).unwrap_or(usize::MAX), depth)
                }
                _ => Values::open(),
            });
        }
        if inside.open {
            // It is one of them. Of a module it's still something of that one.
            let is_of_module = |value: &Value| matches!(value, Value::Module(..));
            out.open |= values.open || !values.known.iter().all(is_of_module);
            for value in &values.known {
                out.add(match value {
                    Value::Module(..) => self.member(&Values::one(value.clone()), b"*", depth),
                    _ => self.all(value, depth),
                });
            }
        }
        out
    }

    /// Everything in a list or object.
    fn all(&self, value: &Value, depth: usize) -> Values {
        let mut out = Values::default();
        let (Value::Array(open) | Value::Object(open)) = value else {
            return Values::open();
        };
        // Any of its properties can have been given another value.
        out.open = self.is_loose(*open) || matches!(value, Value::Object(_));
        for (start, end) in self.parts(open + 1, self.pair(*open)) {
            let start = match value {
                Value::Object(_) => match self.find_sign(start, end, b":") {
                    Some(sign) => sign + 1,
                    None => continue,
                },
                _ => start,
            };
            if self.budget.is_spent() {
                return Values::open();
            }
            out.add(self.value(start, end, depth));
        }
        out
    }

    /// Whether a function that isn't called gets a name of the file here, which
    /// is then followed, or is only looked at.
    pub fn is_followed(&self, start: u32, last: u32) -> bool {
        let next = self.text(last + 1);
        let before = self.before(start);
        let gets_name = before == b"="
            && start > 1
            && !self.is_member(start - 2)
            && !self.is_member(start.saturating_sub(3));
        let is_test = matches!(
            next,
            b"=" | b"?" | b"&&" | b"||" | b"??" | b"===" | b"!==" | b"==" | b"!="
        ) || matches!(before, b"typeof" | b"!");
        let is_handed_on = before == b"("
            && start > 1
            && matches!(
                self.text(start - 2),
                b"promisify" | b"Object" | b"if" | b"bind"
            );
        gets_name || is_test || is_handed_on
    }

    /// All values of the list at this token.
    pub fn listed(&self, open: u32) -> Values {
        self.all(&Value::Array(open), MAX_DEPTH)
    }

    /// What a property of an object can be, if it has one. An object that is
    /// written where it is used, between the tokens `here`, can't have been changed.
    pub fn option(
        &self,
        open: u32,
        name: &[u8],
        here: Option<(u32, u32)>,
        depth: usize,
    ) -> Option<Values> {
        let is_here = here.is_some_and(|(start, end)| (start..end).contains(&open));
        let (place, others) = self.property(open, name);
        let mut found = place.map(|(start, end)| self.value(start, end, depth));
        if let Some(found) = &mut found {
            found.open |= others;
        }
        if is_here {
            return found;
        }
        let end = self.pair(open);
        let this = self.this.partition_point(|this| *this < open);
        let is_own = self.this.get(this).is_some_and(|this| *this < end);
        let outside = self.set(OUTSIDE, name);
        let given = outside.or_else(|| self.set(NONE, name).filter(|_| is_own));
        if let Some(given) = given {
            let given = self.name(given, depth);
            found.get_or_insert_with(Values::default).add(given);
        }
        if self.is_loose(open) {
            found.get_or_insert_with(Values::default).open = true;
        }
        found
    }

    /// Whether an object can have another value for this than it is written with.
    pub fn is_changed(&self, open: u32, name: &[u8], here: Option<(u32, u32)>) -> bool {
        let is_here = here.is_some_and(|(start, end)| (start..end).contains(&open));
        !is_here && (self.is_loose(open) || self.set(OUTSIDE, name).is_some())
    }

    /// What a name is called with, if it is: `a(b)`, `c.a(b)` and `(0, a)(b)`.
    pub fn called_with(&self, name: u32) -> Option<Vec<(u32, u32)>> {
        let mut open = name + 1;
        if self.text(open) == b")" && self.before(name) == b"," {
            open += 1;
        }
        open += u32::from(self.text(open) == b"?.");
        let is_called = self.is_open(open, b"(") && !self.function_at.contains_key(&name);
        is_called.then(|| self.parts(open + 1, self.pair(open)))
    }

    pub const DEPTH: usize = MAX_DEPTH;

    /// The values that a property gets somewhere.
    fn set(&self, scope: u32, name: &[u8]) -> Option<u32> {
        self.budget.spend(name.len() / 8)?;
        let word = self.words.get(name)?;
        self.by_name.get(&(scope, *word)).copied()
    }

    /// Whether the object that this key is written in has another key too.
    pub fn has_beside(&self, key: u32, name: &[u8]) -> bool {
        const NEAR: usize = 64;
        if !self.has_word(name) {
            return false;
        }
        let mut at = key;
        for _ in 0..NEAR {
            let Some(before) = at.checked_sub(1) else {
                return false;
            };
            at = match self.kind(before) {
                Some(Kind::Close) => self.pair(before),
                Some(Kind::Open) => {
                    return self.is_open(before, b"{") && self.property(before, name).0.is_some();
                }
                _ => before,
            };
        }
        false
    }

    /// Where the value of a property is, and whether something else that isn't
    /// known can take its place.
    pub fn property(&self, open: u32, name: &[u8]) -> (Option<(u32, u32)>, bool) {
        self.object_property(open, name, false)
    }

    pub fn tls_property(&self, open: u32, name: &[u8]) -> (Option<(u32, u32)>, bool) {
        self.object_property(open, name, true)
    }

    fn object_property(&self, open: u32, name: &[u8], tls: bool) -> (Option<(u32, u32)>, bool) {
        let (mut found, mut others) = (None, false);
        for (start, end) in self.parts(open + 1, self.pair(open)) {
            let access = self.text(start) == b"get" || tls && self.text(start) == b"set";
            let member = if access && self.is_open(start + 2, b"(") {
                start + 1
            } else {
                start
            };
            if self.text(start) == b"..."
                || self.is_open(start, b"[")
                || access && self.is_open(start + 1, b"[")
                || tls && (self.text(member) == b"\\" || self.text(member + 1) == b"\\")
            {
                others = true;
                continue;
            }
            let key = self.member_name(member);
            let matches = if tls && self.kind(member) == Some(Kind::Text) && key.contains(&b'\\') {
                let unsupported = key.windows(2).any(|pair| {
                    pair[0] == b'\\' && (pair[1].is_ascii_digit() || !pair[1].is_ascii())
                });
                match (!unsupported).then(|| unescaped(key)).flatten() {
                    Some(decoded) => decoded == name,
                    None => {
                        others = true;
                        continue;
                    }
                }
            } else {
                key == name
            };
            if matches {
                found = Some(if self.text(start + 1) == b":" {
                    (start + 2, end)
                } else {
                    (start, end)
                });
                others = tls && member != start;
            }
        }
        (found, others)
    }
}

/// Texts one after another, in each way they can be.
struct Joined<'a> {
    budget: &'a Budget,
    all: Vec<String>,
    open: bool,
    generation: GeneratorPart<(u32, bool)>,
}

impl<'a> Joined<'a> {
    fn new(budget: &'a Budget) -> Self {
        Self {
            budget,
            all: vec![String::new()],
            open: false,
            generation: GeneratorPart::Fixed,
        }
    }

    /// `None` once nothing that comes behind makes a difference.
    fn add(&mut self, part: Values) -> Option<()> {
        self.generation = self.generation.with(part.generator_part());
        let mut ends: Vec<Arc<str>> = Vec::new();
        for value in part.known {
            ends.push(match value {
                Value::Text(text) => text,
                Value::Number(number) => number.to_string().into(),
                _ => HOLE.to_string().into(),
            });
        }
        if part.open {
            ends.push(HOLE.to_string().into());
        }
        let mut next = Vec::new();
        for start in std::mem::take(&mut self.all) {
            for end in &ends {
                let length = start.len() + end.len();
                if self.budget.spend(1 + length / 8).is_none() || next.len() >= MAX_VALUES {
                    self.open = true;
                    break;
                }
                if length <= MAX_TEXT as usize {
                    next.push(format!("{start}{end}"));
                } else {
                    self.open = true;
                }
            }
        }
        self.all = next;
        (!self.all.is_empty()).then_some(())
    }

    fn values(self) -> Values {
        if !self.open {
            if let Some((call, returned)) = self.generation.source() {
                return Values::one(Value::Random(call, returned));
            }
        }
        Values {
            open: self.open || self.all.is_empty(),
            known: self
                .all
                .into_iter()
                .map(|text| Value::Text(text.into()))
                .collect(),
        }
    }
}

/// The name of a module without what makes no difference.
fn module(name: &str) -> Arc<str> {
    let name = name.strip_prefix("node:").unwrap_or(name);
    let name = name.strip_suffix(".js").unwrap_or(name);
    // Bundlers can name them by where they were.
    let name = name.rsplit("node_modules/").next().unwrap_or(name);
    name.trim_end_matches('/').into()
}

/// The words between two values, or before one.
fn is_operator(word: &[u8], dialect: Dialect) -> bool {
    is_before_value(word)
        || word == b"of"
        || dialect != Dialect::Script && matches!(word, b"as" | b"satisfies")
}

/// The functions that give a module for its name.
pub(super) fn is_asking(name: &[u8]) -> bool {
    matches!(
        name,
        b"require" | b"__require" | b"import" | b"__webpack_require__"
    )
}

/// Those that put what they are given into the first of it.
fn is_assigning(name: &[u8]) -> bool {
    matches!(
        name,
        b"assign" | b"__assign" | b"_extends" | b"extend" | b"merge" | b"defaults"
    )
}

/// Words with brackets behind them that are no call.
fn is_control(word: &[u8]) -> bool {
    matches!(
        word,
        b"if"
            | b"for"
            | b"while"
            | b"switch"
            | b"with"
            | b"catch"
            | b"function"
            | b"return"
            | b"typeof"
            | b"await"
            | b"yield"
            | b"super"
    )
}
