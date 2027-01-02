//! What the names in a script stand for. Nothing is run: a name has every value
//! that the file gives it somewhere, and is *open* when it can have another that
//! isn't in the file.

pub(super) mod ruby_context;

use super::{
    super::algorithms::{names_secret, test_name, GeneratorPart},
    code::{Code, Kind, Token, HOLE, NONE, PARTS},
    shape::{self, Shape},
    Language,
};
use crate::{mark, shortened, turned, Budget};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    rc::Rc,
};

/// What an expression can be, as far as it matters here.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub(super) enum Value {
    /// With [`HOLE`] for each part that isn't known.
    Text(String),
    Number(i64),
    Null,
    /// A class, function or constant that isn't in the file, by its whole name.
    Name(String),
    /// Something that this class made.
    Object(String),
    /// The same, with the one text or number it was made from.
    Made(String, String),
    /// What stands between these tokens, with commas in between.
    List(u32, u32),
    /// A function.
    Code,
    /// The API, its call site and whether the result crossed a function return.
    Random(&'static str, u32, bool),
}

const RAND: [u8; 4] = turned(b"rand");
const MT_RAND: [u8; 7] = turned(b"mt_rand");
const KERNEL: [u8; 6] = turned(b"Kernel");
const RANDOM: [u8; 6] = turned(b"Random");

fn php_random(name: &str) -> Option<&'static str> {
    let name = name.strip_prefix('\\').unwrap_or(name).as_bytes();
    if name.eq_ignore_ascii_case(&mark(&RAND)) {
        Some("rand")
    } else if name.eq_ignore_ascii_case(&mark(&MT_RAND)) {
        Some("mt_rand")
    } else {
        None
    }
}

fn php_generator_argument(name: &str) -> Option<usize> {
    const FORMATS: &[(&[u8], usize)] = &[
        (&turned(b"md5"), 0),
        (&turned(b"sha1"), 0),
        (&turned(b"hash"), 1),
        (&turned(b"substr"), 0),
        (&turned(b"str_pad"), 0),
        (&turned(b"strval"), 0),
        (&turned(b"dechex"), 0),
        (&turned(b"base64_encode"), 0),
        (&turned(b"uniqid"), 0),
    ];
    std::hint::black_box(FORMATS)
        .iter()
        .find_map(|(known, at)| {
            let word = name.as_bytes();
            (known.len() == word.len() && known.iter().zip(word).all(|(a, b)| *a == !b))
                .then_some(*at)
        })
}

#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub(super) struct Values {
    pub known: BTreeSet<Value>,
    pub open: bool,
    /// Only what it has if nothing else was set, as in `@cost ||= 10`.
    pub usual: bool,
}

impl Values {
    pub fn open() -> Self {
        Self {
            open: true,
            ..Self::default()
        }
    }

    fn one(value: Value) -> Self {
        Self {
            known: [value].into(),
            ..Self::default()
        }
    }

    /// What it takes to copy them.
    fn cost(&self) -> usize {
        let long = |value: &Value| match value {
            Value::Text(text) => text.len() / 16,
            _ => 0,
        };
        self.known.iter().map(|value| 32 + long(value)).sum()
    }

    fn add(&mut self, other: Self) {
        self.open |= other.open;
        self.usual |= other.usual;
        self.known.extend(other.known);
        while self.known.len() > MAX_VALUES {
            self.open = true;
            self.known.pop_last();
        }
    }

    fn generator_part(&self) -> GeneratorPart<(&'static str, u32, bool)> {
        if self.open || self.known.len() != 1 {
            return GeneratorPart::Open;
        }
        match self.known.first() {
            Some(Value::Random(api, call, returned)) => {
                GeneratorPart::From((*api, *call, *returned))
            }
            Some(Value::Text(text)) if !text.contains(HOLE) => GeneratorPart::Fixed,
            Some(Value::Number(_) | Value::Null) => GeneratorPart::Fixed,
            _ => GeneratorPart::Open,
        }
    }
}

/// How many values of one name are told apart.
const MAX_VALUES: usize = 64;
/// How deep expressions, and names that stand for others, are followed.
const MAX_DEPTH: usize = 30;
const MAX_NAMES: usize = 1_000_000;
/// How long a name put together from others can become.
const MAX_LONG: usize = 1_000;
/// Of how many parts such a name can be.
const MAX_PARTS: usize = 1_000;

/// Where a name gets its value.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Source {
    Value(u32, u32),
    Append(u32, u32),
    /// Each part of a list.
    Each(u32, u32),
    /// One part of a list.
    Part(u32, u32, u32),
    /// Which function, which of what it is given, where its name is, and where
    /// what it is without begins and ends.
    Given(u32, u32, u32, (u32, u32)),
    Open,
}

/// What a name belongs to.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
enum Of {
    /// A function, or the file by itself.
    Function(u32),
    Object,
    Constant,
}

type Name<'a> = (Of, &'a [u8]);

/// What was found before, and `None` while it is looked for.
type Told<K> = HashMap<K, Option<Rc<Values>>>;

/// What has it, its name, and where that is, as in [`Use`].
type Called = (Option<String>, String, u32);

/// One call, or one thing that is asked of a class.
pub(super) struct Use {
    /// Empty for a function of its own, and `None` if it isn't known what has it.
    pub class: Option<String>,
    pub name: String,
    pub token: u32,
    /// Where the name is.
    pub last: u32,
    pub arguments: Vec<(u32, u32)>,
    /// It is asked of something that the class made, and not of the class.
    pub is_made: bool,
}

pub(super) struct Program<'a> {
    bytes: &'a [u8],
    tokens: &'a [Token],
    texts: &'a [String],
    pub language: Language,
    pub budget: &'a Budget,
    pub shape: Shape<'a>,
    /// Whether the methods of this class give back what belongs to it.
    is_library: fn(Language, &str) -> bool,
    scope_of: Vec<u32>,
    names: BTreeMap<Name<'a>, Vec<Source>>,
    /// Those that only the file itself can change.
    closed: HashSet<&'a [u8]>,
    by_name: HashMap<&'a [u8], Vec<u32>>,
    php_constants: HashSet<String>,
    calls: HashMap<&'a [u8], Vec<u32>>,
    known: RefCell<Told<Name<'a>>>,
    asked: RefCell<Vec<Name<'a>>>,
    /// The values between two tokens, and what functions give back, as they were
    /// found before.
    seen: RefCell<Told<(u32, u32)>>,
    results: RefCell<Told<u32>>,
}

impl<'a> Program<'a> {
    /// `None` when that takes too much work or memory.
    pub fn new(
        bytes: &'a [u8],
        code: &'a Code,
        language: Language,
        budget: &'a Budget,
        is_library: fn(Language, &str) -> bool,
    ) -> Option<Self> {
        let mut program = Self {
            bytes,
            tokens: &code.tokens,
            texts: &code.texts,
            language,
            budget,
            shape: Shape::default(),
            is_library,
            scope_of: Vec::new(),
            names: BTreeMap::new(),
            closed: HashSet::new(),
            by_name: HashMap::new(),
            php_constants: HashSet::new(),
            calls: HashMap::new(),
            known: RefCell::default(),
            asked: RefCell::default(),
            seen: RefCell::default(),
            results: RefCell::default(),
        };
        program.shape = shape::find(&program)?;
        program.find_scopes()?;
        for index in 0..program.count() {
            program.budget.spend(1)?;
            program.declared_at(index)?;
            if program.names.len() > MAX_NAMES {
                return None;
            }
        }
        Some(program)
    }

    pub fn has_function(&self, name: &str) -> bool {
        self.by_name.contains_key(name.as_bytes())
    }

    pub fn count(&self) -> u32 {
        self.tokens.len() as u32
    }

    pub fn reads_generators(&self) -> bool {
        matches!(self.language, Language::Php | Language::Ruby)
    }

    pub fn generator_reaches(&self, value: Values, sink: u32) -> Option<(&'static str, u32)> {
        let Some(Value::Random(api, call, returned)) = value.known.first() else {
            return None;
        };
        let scope = self.scope_of[sink as usize];
        let origin = self.scope_of[*call as usize];
        let is_test = |scope: u32| {
            self.shape
                .functions
                .get(scope as usize)
                .is_some_and(|function| test_name(function.name))
        };
        (!self.budget.is_spent()
            && !value.open
            && value.known.len() == 1
            && (*returned || scope == origin)
            && !is_test(scope)
            && !is_test(origin))
        .then_some((*api, *call))
    }

    pub fn named_generator(&self, index: u32) -> Option<(&'static str, u32)> {
        let word = self.text(index);
        let kind = self.kind(index)?;
        let from =
            if kind == Kind::Name && word.eq_ignore_ascii_case(b"return") && !self.is_member(index)
            {
                let function = self
                    .shape
                    .functions
                    .get(self.scope_of[index as usize] as usize)?;
                names_secret(function.name, true).then_some(index + 1)?
            } else if matches!(self.text(index + 1), b"=" | b".=")
                && !self.is_member(index)
                && matches!(
                    (self.language, kind),
                    (Language::Php, Kind::Variable) | (Language::Ruby, Kind::Name)
                )
                && names_secret(word, false)
            {
                let owner = self.owner(self.scope(index), word)?;
                return self.generator_reaches(self.name(owner, MAX_DEPTH), index);
            } else {
                return None;
            };
        self.generator_reaches(self.value_of(from, self.value_end(from)), index)
    }

    pub fn ruby_returned_generator(&self, number: u32) -> Option<(&'static str, u32)> {
        let function = &self.shape.functions[number as usize];
        if !names_secret(function.name, true) {
            return None;
        }
        let values = self.result_of(number, MAX_DEPTH);
        self.generator_reaches(values, function.body.0)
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

    pub fn before(&self, index: u32) -> &'a [u8] {
        index.checked_sub(1).map_or(b"", |index| self.text(index))
    }

    pub fn start(&self, index: u32) -> usize {
        let token = self.tokens.get(index as usize);
        token.map_or(self.bytes.len(), |token| token.start as usize)
    }

    pub fn is_spaced(&self, index: u32) -> bool {
        let token = self.tokens.get(index as usize);
        token.is_none_or(|token| token.spaced)
    }

    /// The bracket on the other side of an open one.
    pub fn pair(&self, index: u32) -> u32 {
        self.tokens[index as usize].pair
    }

    pub fn is_open(&self, index: u32, bracket: &[u8]) -> bool {
        self.kind(index) == Some(Kind::Open) && !self.is_parts(index) && self.text(index) == bracket
    }

    /// Whether a text with values in it begins here.
    fn is_parts(&self, index: u32) -> bool {
        let token = self.tokens.get(index as usize);
        token.is_some_and(|token| token.text == PARTS)
    }

    fn is_sign(&self, index: u32, sign: &[u8]) -> bool {
        self.kind(index) == Some(Kind::Sign) && self.text(index) == sign
    }

    /// A text without values in it, if its value is known.
    pub fn fixed(&self, index: u32) -> Option<&'a str> {
        let token = self.tokens.get(index as usize)?;
        let number = if token.text == PARTS {
            // One part, and nothing else.
            let inside = self.tokens.get(index as usize + 1)?;
            (token.pair == index + 2).then_some(inside.text)?
        } else {
            token.text
        };
        self.texts.get(number as usize).map(|text| &**text)
    }

    fn is_member_sign(&self, index: u32) -> bool {
        if self.kind(index) != Some(Kind::Sign) {
            return false;
        }
        let sign = self.text(index);
        match self.language {
            Language::Php => matches!(sign, b"->" | b"?->" | b"::"),
            Language::Ruby => matches!(sign, b"." | b"&." | b"::"),
            Language::Perl => sign == b"->",
            Language::Lua => matches!(sign, b"." | b":"),
        }
    }

    /// Whether what stands here is asked of what is before it.
    pub fn is_member(&self, index: u32) -> bool {
        let Some(before) = index.checked_sub(1) else {
            return false;
        };
        // `::A` of Ruby begins a name. Any word right before it is one too, so that
        // nobody has to ask what is before that.
        self.is_member_sign(before)
            && (self.text(before) != b"::"
                || self.language != Language::Ruby
                || before.checked_sub(1).is_some_and(|of| {
                    !matches!(
                        self.kind(of),
                        Some(Kind::Open | Kind::Sign | Kind::End) | None
                    ) && !self.is_spaced(before)
                }))
    }

    /// Whether a word is one of the language, and stands for nothing.
    fn is_word(&self, index: u32) -> bool {
        let word = self.text(index);
        let word = if self.language == Language::Php {
            &*word.to_ascii_lowercase()
        } else {
            word
        };
        self.kind(index) == Some(Kind::Name)
            && !self.is_member(index)
            && match self.language {
                Language::Php => matches!(
                    word,
                    b"and"
                        | b"or"
                        | b"xor"
                        | b"as"
                        | b"case"
                        | b"catch"
                        | b"clone"
                        | b"do"
                        | b"echo"
                        | b"else"
                        | b"elseif"
                        | b"extends"
                        | b"for"
                        | b"foreach"
                        | b"if"
                        | b"implements"
                        | b"include"
                        | b"include_once"
                        | b"instanceof"
                        | b"insteadof"
                        | b"print"
                        | b"require"
                        | b"require_once"
                        | b"return"
                        | b"switch"
                        | b"throw"
                        | b"use"
                        | b"while"
                        | b"yield"
                        | b"public"
                        | b"private"
                        | b"protected"
                        | b"static"
                        | b"const"
                        | b"final"
                        | b"abstract"
                        | b"global"
                ),
                Language::Ruby => matches!(
                    word,
                    b"and"
                        | b"or"
                        | b"not"
                        | b"if"
                        | b"unless"
                        | b"while"
                        | b"until"
                        | b"rescue"
                        | b"ensure"
                        | b"else"
                        | b"elsif"
                        | b"then"
                        | b"do"
                        | b"when"
                        | b"in"
                        | b"case"
                        | b"begin"
                        | b"end"
                        | b"return"
                        | b"def"
                        | b"class"
                        | b"module"
                        | b"yield"
                        | b"for"
                        | b"break"
                        | b"next"
                ),
                Language::Perl => matches!(
                    word,
                    b"and"
                        | b"or"
                        | b"not"
                        | b"xor"
                        | b"if"
                        | b"unless"
                        | b"while"
                        | b"until"
                        | b"for"
                        | b"foreach"
                        | b"else"
                        | b"elsif"
                        | b"return"
                        | b"my"
                        | b"our"
                        | b"local"
                        | b"state"
                        | b"sub"
                        | b"use"
                        | b"no"
                        | b"package"
                        | b"do"
                        | b"eq"
                        | b"ne"
                        | b"x"
                        | b"lt"
                        | b"gt"
                        | b"le"
                        | b"ge"
                        | b"cmp"
                ),
                Language::Lua => matches!(
                    word,
                    b"and"
                        | b"or"
                        | b"not"
                        | b"if"
                        | b"then"
                        | b"else"
                        | b"elseif"
                        | b"end"
                        | b"while"
                        | b"for"
                        | b"in"
                        | b"do"
                        | b"repeat"
                        | b"until"
                        | b"return"
                        | b"local"
                        | b"function"
                        | b"break"
                        | b"goto"
                ),
            }
    }

    /// Whether a value can end with this token.
    pub fn ends_value(&self, index: u32) -> bool {
        match self.kind(index) {
            Some(Kind::Name) => !self.is_word(index) || self.text(index) == b"end",
            Some(Kind::Open | Kind::Sign | Kind::End) | None => false,
            Some(_) => true,
        }
    }

    /// The token after a whole bracket, or after a single token.
    pub fn next(&self, index: u32) -> u32 {
        match self.kind(index) {
            Some(Kind::Open) => self.pair(index) + 1,
            _ => index + 1,
        }
    }

    /// The first of these brackets that comes, before the statement ends.
    pub fn find_open(&self, start: u32, bracket: &[u8], most: u32) -> Option<u32> {
        let mut at = start;
        while at < start + most && !matches!(self.kind(at)?, Kind::Close) {
            self.budget.spend(1)?;
            if self.is_open(at, bracket) {
                return Some(at);
            }
            if self.is_sign(at, b";") {
                return None;
            }
            at = self.next(at);
        }
        None
    }

    pub fn find_sign(&self, start: u32, end: u32, sign: &[u8]) -> Option<u32> {
        let mut at = start;
        while at < end.min(self.count()) {
            self.budget.spend(1)?;
            if self.is_sign(at, sign) {
                return Some(at);
            }
            at = self.next(at);
        }
        None
    }

    /// Where `a.b.c` begins, by its last name.
    pub fn chain_start(&self, mut index: u32) -> u32 {
        while index > 1 && self.is_member(index) && self.kind(index - 2) == Some(Kind::Name) {
            if self.budget.spend(1).is_none() {
                break;
            }
            index -= 2;
        }
        index
    }

    /// Where the value that starts here ends: before a comma, a bracket that was
    /// opened earlier, or the next statement.
    pub fn value_end(&self, start: u32) -> u32 {
        let mut at = start;
        while at < self.count() && self.budget.spend(1).is_some() {
            let text = self.text(at);
            match self.kind(at) {
                Some(Kind::Close | Kind::End) => break,
                Some(Kind::Sign) if matches!(text, b"," | b";") => break,
                Some(Kind::Name | Kind::Variable | Kind::Text) if at > start => {
                    let is_new = self.language == Language::Lua
                        && self.ends_value(at - 1)
                        && !matches!(text, b"and" | b"or" | b"not")
                        && self.kind(at) == Some(Kind::Name);
                    let word = self.is_word(at).then_some(text);
                    let ends = match self.language {
                        Language::Perl => matches!(
                            word,
                            Some(b"if" | b"unless" | b"for" | b"foreach" | b"while" | b"until")
                        ),
                        Language::Ruby => matches!(
                            word,
                            Some(
                                b"if"
                                    | b"unless"
                                    | b"while"
                                    | b"until"
                                    | b"rescue"
                                    | b"do"
                                    | b"then"
                                    | b"end"
                            )
                        ),
                        Language::Lua => {
                            is_new
                                || word.is_some()
                                    && !matches!(text, b"and" | b"or" | b"not" | b"function")
                        }
                        Language::Php => false,
                    };
                    if ends {
                        break;
                    }
                }
                _ => {}
            }
            at = self.next(at);
        }
        at
    }

    /// The parts of what is between two tokens, at each comma that isn't in
    /// brackets of its own.
    pub fn parts(&self, start: u32, end: u32) -> Vec<(u32, u32)> {
        let mut parts = Vec::new();
        let (mut from, mut at) = (start, start);
        while at < end && self.budget.spend(1).is_some() {
            let is_list = self.language == Language::Lua && self.is_sign(at, b";");
            // The words of `qw` have nothing between them.
            let is_word = at > from
                && self.kind(at) == Some(Kind::Text)
                && self.kind(at - 1) == Some(Kind::Text);
            if self.is_sign(at, b",") || is_list {
                parts.push((from, at));
                from = at + 1;
            } else if is_word {
                parts.push((from, at));
                from = at;
            }
            at = self.next(at);
        }
        if from < end {
            parts.push((from, end));
        }
        parts
    }

    fn find_scopes(&mut self) -> Option<()> {
        self.scope_of = vec![NONE; self.tokens.len()];
        let mut inside: Vec<(u32, u32)> = Vec::new();
        let mut functions = (0..).zip(&self.shape.functions).peekable();
        for index in 0..self.count() {
            self.budget.spend(1)?;
            while inside.last().is_some_and(|(_, end)| *end <= index) {
                inside.pop();
            }
            while let Some((of, function)) = functions.next_if(|(_, of)| of.start <= index) {
                inside.push((of, function.body.1));
            }
            self.scope_of[index as usize] = inside.last().map_or(NONE, |(of, _)| *of);
        }
        for (number, function) in (0..).zip(&self.shape.functions) {
            if !function.name.is_empty() {
                self.by_name.entry(function.name).or_default().push(number);
            }
        }
        // Who calls each of them.
        for index in 0..self.count() {
            let is_call = self.kind(index) == Some(Kind::Name)
                && self.is_open(index + 1, b"(")
                && !matches!(
                    self.before(index),
                    b"function" | b"def" | b"sub" | b"fn" | b"&"
                );
            if is_call {
                let name = self.text(index);
                if self.by_name.contains_key(name) {
                    self.calls.entry(name).or_default().push(index);
                }
            }
        }
        Some(())
    }

    /// The function with a name that a token is in, since what has none sees the
    /// names of what is around it.
    fn scope(&self, index: u32) -> u32 {
        let mut scope = self.scope_of.get(index as usize).copied().unwrap_or(NONE);
        let sees = matches!(self.language, Language::Perl | Language::Lua);
        while scope != NONE && !sees && self.shape.functions[scope as usize].name.is_empty() {
            if self.budget.spend(1).is_none() {
                break;
            }
            scope = self.shape.functions[scope as usize].parent;
        }
        scope
    }

    /// The function around a token, by its whole name.
    pub fn caller(&self, index: u32) -> Option<String> {
        let mut scope = self.scope_of.get(index as usize).copied()?;
        while scope != NONE {
            self.budget.spend(1)?;
            let function = &self.shape.functions[scope as usize];
            if !function.full.is_empty() {
                return Some(shortened(&function.full, MAX_LONG).into_owned());
            }
            scope = function.parent;
        }
        None
    }

    /// The class around a token.
    pub fn class(&self, index: u32) -> Option<&str> {
        let classes = &self.shape.classes;
        let last = classes.partition_point(|class| class.start <= index);
        let mut all = classes[..last].iter().rev().take(200);
        all.find(|class| class.end > index)
            .map(|class| &*class.full)
    }

    fn declare(&mut self, of: Of, name: &'a [u8], source: Source) {
        self.names.entry((of, name)).or_default().push(source);
    }

    /// Where a name belongs that is used in a function.
    fn owner(&self, scope: u32, name: &'a [u8]) -> Option<Name<'a>> {
        let mut scope = scope;
        loop {
            self.budget.spend(1)?;
            if self.names.contains_key(&(Of::Function(scope), name)) {
                return Some((Of::Function(scope), name));
            }
            if scope == NONE || !matches!(self.language, Language::Perl | Language::Lua) {
                return None;
            }
            scope = self.shape.functions[scope as usize].parent;
        }
    }

    /// Gives a value to a name that isn't said to be a new one.
    fn assign(&mut self, index: u32, source: Source) {
        let scope = self.scope(index);
        let name = self.text(index);
        let sees = matches!(self.language, Language::Perl | Language::Lua);
        let owner = if sees { self.owner(scope, name) } else { None };
        let of = owner.map_or(Of::Function(if sees { NONE } else { scope }), |owner| {
            owner.0
        });
        self.declare(of, name, source);
    }

    /// Whatever is given a value at this token.
    fn declared_at(&mut self, index: u32) -> Option<()> {
        if let Some(number) = self.function_at(index) {
            self.parameters(number)?;
        }
        let sign = self.text(index + 1);
        let is_sign = self.kind(index + 1) == Some(Kind::Sign);
        let source = match sign {
            _ if !is_sign => None,
            b"=" | b"||=" | b"??=" | b"//=" => {
                Some(Source::Value(index + 2, self.value_end(index + 2)))
            }
            b".="
                if self.language == Language::Php
                    && self.kind(index) == Some(Kind::Variable)
                    && !self.is_member(index) =>
            {
                Some(Source::Append(index + 2, self.value_end(index + 2)))
            }
            b".=" | b"+=" | b"<<" | b"&&=" | b"x=" => Some(Source::Open),
            _ => None,
        };
        match self.kind(index)? {
            Kind::Variable => self.variable_at(index, source),
            Kind::Name => self.name_at(index, source)?,
            // `[$a, $b] = $c` and `my ($a, $b) = @_`
            Kind::Close if sign == b"=" && is_sign => {
                let open = self.pair(index);
                let value = (index + 2, self.value_end(index + 2));
                let is_given = self.text(value.0) == b"@_" && value.1 == value.0 + 1;
                let is_new = matches!(self.before(open), b"my" | b"our" | b"local");
                let scope = self.scope(index);
                for (number, (from, to)) in (0..).zip(self.parts(open + 1, index)) {
                    let name = (from..to).find(|at| self.kind(*at) == Some(Kind::Variable));
                    let Some(name) = name else { continue };
                    let source = match self.function(scope) {
                        Some(_) if is_given => Source::Given(scope, number, name, (0, 0)),
                        _ => Source::Part(value.0, value.1, number),
                    };
                    if is_new {
                        self.declare(Of::Function(scope), self.text(name), source);
                    } else {
                        self.assign(name, source);
                    }
                }
            }
            _ => {}
        }
        Some(())
    }

    fn function_at(&self, index: u32) -> Option<u32> {
        let functions = &self.shape.functions;
        let place = functions.partition_point(|function| function.start < index);
        let found = functions.get(place)?;
        (found.start == index).then_some(place as u32)
    }

    fn function(&self, number: u32) -> Option<&shape::Function<'a>> {
        self.shape.functions.get(number as usize)
    }

    fn variable_at(&mut self, index: u32, source: Option<Source>) {
        let name = self.text(index);
        let scope = self.scope(index);
        let before = self.before(index);
        match self.language {
            Language::Php => {
                if before == b"::" {
                    // `self::$x = 1`
                    if let Some(source) = source {
                        self.declare(Of::Object, &name[1..], source);
                    }
                    return;
                }
                // In a class and in none of its functions it is a property.
                if scope == NONE && self.class(index).is_some() && !self.is_member(index) {
                    let mut at = index;
                    while let Some(before) = at.checked_sub(1).filter(|_| index - at < 6) {
                        at = before;
                        match self.text(at) {
                            b"private" => {
                                self.closed.insert(&name[1..]);
                            }
                            b"," | b";" | b"{" | b"}" => break,
                            _ => {}
                        }
                    }
                    self.declare(
                        Of::Object,
                        &name[1..],
                        source.unwrap_or(Source::Value(0, 0)),
                    );
                    return;
                }
                if before == b"as" || before == b"=>" && self.is_each(index) {
                    let source = self.list_before(index).unwrap_or(Source::Open);
                    self.declare(Of::Function(scope), name, source);
                }
                if before == b"global" {
                    self.declare(Of::Function(scope), name, Source::Open);
                }
                if let Some(source) = source {
                    self.declare(Of::Function(scope), name, source);
                }
            }
            Language::Ruby => {
                if let Some(source) = source {
                    self.declare(Of::Object, name, source);
                }
            }
            _ => {
                let is_new = matches!(before, b"my" | b"our" | b"local" | b"state");
                if is_new && matches!(self.before(index - 1), b"for" | b"foreach") {
                    let open = index + 1;
                    let each = self.is_open(open, b"(").then(|| {
                        // `(qw(a b))` and `qw(a b)` are the same.
                        Source::Each(open + 1, self.pair(open))
                    });
                    self.declare(Of::Function(scope), name, each.unwrap_or(Source::Open));
                    return;
                }
                let of_all = source.map(|source| match source {
                    Source::Value(from, to) if self.text(from) == b"shift" && to <= from + 3 => {
                        self.shifted(scope, index)
                    }
                    source => source,
                });
                match of_all {
                    Some(source) if is_new => self.declare(Of::Function(scope), name, source),
                    Some(source) => self.assign(index, source),
                    None if is_new => {
                        self.names.entry((Of::Function(scope), name)).or_default();
                    }
                    None => {}
                }
            }
        }
    }

    /// `my $x = shift;`, by how many of them stand before it.
    fn shifted(&self, scope: u32, index: u32) -> Source {
        let Some(function) = self.function(scope) else {
            return Source::Open;
        };
        let (body, _) = function.body;
        // It can also be what a parameter is given: `sub key ($text = shift) {`.
        if index < body || index - body > 200 {
            return Source::Open;
        }
        let before = (body..index)
            .filter(|at| self.text(*at) == b"shift")
            .count();
        Source::Given(scope, before as u32, index, (0, 0))
    }

    /// Whether `=> $x` belongs to `foreach (… as $k => $x)`.
    fn is_each(&self, index: u32) -> bool {
        index > 3 && self.kind(index - 2) == Some(Kind::Variable) && self.text(index - 3) == b"as"
    }

    /// What is before `as $x`.
    fn list_before(&self, index: u32) -> Option<Source> {
        let is_pair = self.before(index) == b"=>";
        let end = index.checked_sub(if is_pair { 3 } else { 1 })?;
        let mut start = end;
        while start > 0 && end - start < 200 {
            let before = start - 1;
            if self.kind(before) == Some(Kind::Open) {
                return Some(Source::Each(start, end));
            }
            start = match self.kind(before) {
                Some(Kind::Close) => self.pair(before),
                _ => before,
            };
        }
        None
    }

    fn name_at(&mut self, index: u32, source: Option<Source>) -> Option<()> {
        let name = self.text(index);
        let is_member = self.is_member(index);
        match self.language {
            Language::Php => {
                if !is_member && name.eq_ignore_ascii_case(b"const") {
                    let mut at = index + 1;
                    // A type can be before the name.
                    at += u32::from(self.kind(at + 1) == Some(Kind::Name));
                    while self.is_sign(at + 1, b"=") {
                        self.budget.spend(1)?;
                        let end = self.value_end(at + 2);
                        self.declare(Of::Constant, self.text(at), Source::Value(at + 2, end));
                        if self.class(index).is_none() {
                            let name = String::from_utf8_lossy(self.text(at));
                            let name = self
                                .php_namespace(index)
                                .map_or_else(|| name.to_string(), |block| block.qualify(&name));
                            self.keep_php_constant(name)?;
                        }
                        if !self.is_sign(end, b",") {
                            break;
                        }
                        at = end + 1;
                    }
                } else if !is_member && name.eq_ignore_ascii_case(b"case") {
                    // `case A = "a";` of an enum
                    if self.is_sign(index + 2, b"=") {
                        let end = self.value_end(index + 3);
                        self.declare(
                            Of::Constant,
                            self.text(index + 1),
                            Source::Value(index + 3, end),
                        );
                    }
                } else if !is_member
                    && self.is_open(index + 1, b"(")
                    && self.whole(index, true).eq_ignore_ascii_case("define")
                    && !self.php_owns_call("define", index)
                {
                    if let Some((name, (start, end))) = self.php_definition(index) {
                        self.keep_php_constant(name.to_owned())?;
                        self.declare(
                            Of::Constant,
                            name.trim_ascii().as_bytes(),
                            Source::Value(start, end),
                        );
                    }
                } else if let (true, Some(source)) = (self.is_own(index), source) {
                    self.declare(Of::Object, name, source);
                }
            }
            Language::Ruby => {
                // `{alg: 1}` and `f(alg: 1)` give nothing to a name.
                if is_member {
                    if let (true, Some(source)) = (self.is_own(index), source) {
                        self.declare(Of::Object, name, source);
                    }
                    return Some(());
                }
                if matches!(name, b"attr_accessor" | b"attr_writer") {
                    for at in index + 1..(index + 40).min(self.count()) {
                        match self.kind(at) {
                            Some(Kind::Text) => {
                                let name = &self.text(at)[1..];
                                self.declare(Of::Object, name, Source::Open);
                            }
                            Some(Kind::Sign) => {}
                            _ => break,
                        }
                    }
                }
                if let Some(source) = source {
                    let is_constant = name[0].is_ascii_uppercase();
                    let of = if is_constant {
                        Of::Constant
                    } else {
                        Of::Function(self.scope(index))
                    };
                    self.declare(of, name, source);
                }
                // `list.each do |name|`
                if name == b"each" {
                    return Some(());
                }
                let before = self.before(index);
                if before == b"|" && index > 2 && matches!(self.text(index - 2), b"do" | b"{") {
                    let each = index - 3;
                    let list = each.checked_sub(2);
                    let source = match list {
                        Some(list)
                            if self.text(each) == b"each"
                                && self.text(index + 1) == b"|"
                                && self.kind(list) == Some(Kind::Close) =>
                        {
                            Source::Each(self.pair(list), list + 1)
                        }
                        _ => Source::Open,
                    };
                    self.declare(Of::Function(self.scope(index)), name, source);
                }
            }
            Language::Perl => {
                // `use constant A => 1;`, `use constant { A => 1 };`
                if name == b"constant" && self.before(index) == b"use" {
                    let is_list = self.is_open(index + 1, b"{");
                    let (mut at, end) = if is_list {
                        (index + 2, self.pair(index + 1))
                    } else {
                        (index + 1, self.count())
                    };
                    while at < end && self.is_sign(at + 1, b"=>") {
                        self.budget.spend(1)?;
                        let end = self.value_end(at + 2);
                        self.declare(Of::Constant, self.text(at), Source::Value(at + 2, end));
                        if !is_list {
                            break;
                        }
                        at = end + 1;
                    }
                }
                // `$self->{alg} = 1`
                if self.before(index) == b"{" && self.text(index + 1) == b"}" {
                    let value = index + 3;
                    if self.is_sign(index + 2, b"=") {
                        let source = Source::Value(value, self.value_end(value));
                        self.declare(Of::Object, name, source);
                    }
                }
            }
            Language::Lua => {
                if is_member {
                    if let Some(source) = source {
                        self.declare(Of::Object, name, source);
                    }
                    return Some(());
                }
                if name == b"local" || name == b"for" {
                    return self.locals(index);
                }
                let is_new = self.before(index) == b"local"
                    || self
                        .names
                        .contains_key(&(Of::Function(self.scope(index)), name))
                        && self.before(index) == b",";
                if let Some(source) = source.filter(|_| !is_new) {
                    // `{alg = 1}` gives nothing to a name.
                    let in_table = matches!(self.before(index), b"{" | b",");
                    if !in_table {
                        self.assign(index, source);
                    }
                }
            }
        }
        Some(())
    }

    /// `local a, b = 1, 2` and `for a, b in ipairs(c) do`
    fn locals(&mut self, index: u32) -> Option<()> {
        let is_loop = self.text(index) == b"for";
        let mut names = Vec::new();
        let mut at = index + 1;
        while self.kind(at) == Some(Kind::Name) && self.text(at) != b"function" {
            self.budget.spend(1)?;
            names.push(at);
            at += 1;
            // `local a <const> = 1`
            if self.is_sign(at, b"<") {
                at += 3;
            }
            if !self.is_sign(at, b",") {
                break;
            }
            at += 1;
        }
        let scope = Of::Function(self.scope(index));
        if is_loop {
            let list = at + 1;
            let is_list = self.text(at) == b"in"
                && matches!(self.text(list), b"ipairs" | b"pairs")
                && self.is_open(list + 1, b"(");
            for (number, name) in names.into_iter().enumerate() {
                let source = match (is_list, number) {
                    (true, 1) => Source::Each(list + 2, self.pair(list + 1)),
                    _ => Source::Open,
                };
                self.declare(scope, self.text(name), source);
            }
            return Some(());
        }
        let has_values = self.is_sign(at, b"=");
        at += 1;
        for name in names {
            if !has_values {
                self.names.entry((scope, self.text(name))).or_default();
                continue;
            }
            let end = self.value_end(at);
            let is_same = end == at + 1 && self.text(at) == self.text(name);
            if is_same && !self.names.contains_key(&(scope, self.text(name))) {
                // `local ngx = ngx` only makes it faster to find.
            } else if at < end {
                self.declare(scope, self.text(name), Source::Value(at, end));
            } else {
                self.declare(scope, self.text(name), Source::Open);
            }
            if self.is_sign(end, b",") {
                at = end + 1;
            } else {
                at = end;
            }
        }
        Some(())
    }

    /// Whether a member is one of the object that the code belongs to.
    fn is_own(&self, index: u32) -> bool {
        index > 1
            && matches!(
                &*self.text(index - 2).to_ascii_lowercase(),
                b"$this" | b"self" | b"static" | b"$self" | b"$class"
            )
    }

    fn parameters(&mut self, number: u32) -> Option<()> {
        let function = self.function(number)?;
        let ((from, to), start) = (function.parameters, function.start);
        let scope = match self.language {
            Language::Perl | Language::Lua => number,
            _ => self.scope(start),
        };
        for (index, (from, to)) in (0..).zip(self.parts(from, to)) {
            let mut name = from;
            let mut is_field = None;
            while name < to {
                let text = self.text(name);
                let is_name = match self.language {
                    Language::Php | Language::Perl => self.kind(name) == Some(Kind::Variable),
                    _ => self.kind(name) == Some(Kind::Name),
                };
                if is_name {
                    break;
                }
                if matches!(text, b"private" | b"protected" | b"public" | b"readonly") {
                    is_field = Some(is_field.unwrap_or(false) || text == b"private");
                }
                name = self.next(name);
            }
            if name >= to {
                continue;
            }
            let after = self.text(name + 1);
            let usual = match after {
                b"=" | b":" | b"//=" | b"||=" if name + 2 < to => (name + 2, to),
                _ => (0, 0),
            };
            let source = Source::Given(number, index, name, usual);
            let written = self.text(name);
            self.declare(Of::Function(scope), written, source);
            if let Some(is_private) = is_field {
                self.declare(Of::Object, &written[1..], source);
                if is_private {
                    self.closed.insert(&written[1..]);
                }
            }
        }
        Some(())
    }

    /// Everything that a name can be.
    fn name(&self, name: Name<'a>, depth: usize) -> Values {
        match self.known.borrow().get(&name) {
            Some(Some(known)) => {
                self.budget.spend(known.cost());
                return (**known).clone();
            }
            Some(None) => {
                // `$a = trim($a)` adds nothing, and what goes around further isn't
                // all known yet.
                return Values {
                    known: BTreeSet::new(),
                    open: self.asked.borrow().last() != Some(&name),
                    usual: false,
                };
            }
            None => {}
        }
        let Some(sources) = self.names.get(&name) else {
            return Values::open();
        };
        self.known.borrow_mut().insert(name, None);
        self.asked.borrow_mut().push(name);
        let mut values = Values::default();
        let mut generation = GeneratorPart::Fixed;
        let mut appended = false;
        for source in sources {
            if self.budget.spend(8).is_none() {
                values.open = true;
                break;
            }
            let from = self.source(*source, depth);
            generation = generation.with(from.generator_part());
            if matches!(source, Source::Append(..)) {
                appended = true;
                values.open = true;
            } else {
                values.add(from);
            }
        }
        self.asked.borrow_mut().pop();
        // Others can give a value to what an object has.
        let is_closed = match self.language {
            Language::Php => name.0 != Of::Object || self.closed.contains(name.1),
            Language::Ruby => true,
            Language::Perl => name.0 != Of::Object,
            Language::Lua => name.0 != Of::Function(NONE) || !self.is_global(name.1),
        };
        if appended && is_closed && !values.known.is_empty() && !self.budget.is_spent() {
            if let Some((api, call, returned)) = generation.source() {
                values = Values::one(Value::Random(api, call, returned));
            }
        }
        values.open |= !is_closed || values.known.is_empty();
        let told = Some(Rc::new(values.clone()));
        self.known.borrow_mut().insert(name, told);
        values
    }

    /// Whether other files can see a name of Lua. Those that are said to be local
    /// were declared before they were given a value.
    fn is_global(&self, _name: &[u8]) -> bool {
        false
    }

    fn source(&self, source: Source, depth: usize) -> Values {
        match source {
            Source::Value(start, end) if start >= end => Values::default(),
            Source::Value(start, end) | Source::Append(start, end) => self.value(start, end, depth),
            Source::Each(start, end) => {
                let mut start = start;
                // `(qw(a b))`
                if self.is_open(start, b"(") && self.next(start) == end {
                    start += 1;
                }
                let of = self.value(start, end, depth);
                let mut all = Values {
                    known: BTreeSet::new(),
                    open: of.open,
                    usual: false,
                };
                for value in of.known {
                    match value {
                        Value::List(from, to) => all.add(self.each(from, to, depth)),
                        value @ Value::Text(_) => {
                            all.known.insert(value);
                        }
                        _ => all.open = true,
                    }
                }
                all
            }
            Source::Part(start, end, number) => {
                let of = self.value(start, end, depth);
                let mut all = Values {
                    known: BTreeSet::new(),
                    open: of.open || of.known.is_empty(),
                    usual: false,
                };
                for value in of.known {
                    let part = match value {
                        Value::List(from, to) => self.parts(from, to).get(number as usize).copied(),
                        _ => None,
                    };
                    match part {
                        Some((from, to)) => all.add(self.value(from, to, depth)),
                        None => all.open = true,
                    }
                }
                all
            }
            Source::Given(function, number, name, usual) => {
                self.given(function, number, name, usual, depth)
            }
            Source::Open => Values::open(),
        }
    }

    /// Every value of a list.
    fn each(&self, from: u32, to: u32, depth: usize) -> Values {
        let mut all = Values::default();
        for (from, to) in self.parts(from, to).into_iter().take(500) {
            let from = self.pair_sign(from, to).map_or(from, |sign| sign + 1);
            all.add(self.value(from, to, depth));
        }
        all
    }

    /// The sign between a key and its value.
    fn pair_sign(&self, from: u32, to: u32) -> Option<u32> {
        match self.language {
            Language::Php | Language::Perl => self.find_sign(from, to, b"=>"),
            Language::Ruby => self
                .is_sign(from + 1, b":")
                .then_some(from + 1)
                .or_else(|| {
                    let after = self.next(from);
                    self.is_sign(after, b":").then_some(after)
                })
                .or_else(|| self.find_sign(from, to, b"=>")),
            Language::Lua => {
                let after = self.next(from);
                (after < to && self.is_sign(after, b"=")).then_some(after)
            }
        }
    }

    /// What a key says, as far as that needs no other name.
    fn key(&self, mut at: u32) -> &'a [u8] {
        while self.is_sign(at, b"-") || self.kind(at) == Some(Kind::End) {
            at += 1;
        }
        if self.is_open(at, b"[") {
            at += 1;
        }
        match self.fixed(at) {
            Some(text) => text.as_bytes(),
            None => self.text(at),
        }
    }

    /// The value of a key between these tokens, and whether there could be
    /// others that aren't seen.
    pub fn option(&self, from: u32, to: u32, name: &str) -> (Option<(u32, u32)>, bool) {
        let (mut found, mut others) = (None, false);
        for (from, to) in self.parts(from, to) {
            match self.pair_sign(from, to) {
                Some(sign) if self.key(from) == name.as_bytes() => found = Some((sign + 1, to)),
                Some(_) => {}
                None => others |= from < to,
            }
        }
        (found, others)
    }

    /// A Ruby option given by a symbol key.
    pub fn ruby_symbol_option(&self, from: u32, to: u32, name: &str) -> (Option<(u32, u32)>, bool) {
        let (mut found, mut open) = (None, false);
        for (from, to) in self.parts(from, to) {
            if from == to {
                continue;
            }
            let Some(sign) = self
                .pair_sign(from, to)
                .filter(|&sign| self.next(from) == sign)
            else {
                open = true;
                continue;
            };
            let text = self.text(from);
            let key = if self.is_sign(sign, b":") {
                if self.kind(from) == Some(Kind::Name) {
                    Some(text)
                } else {
                    self.fixed(from).map(str::as_bytes)
                }
            } else if text.starts_with(b":") {
                self.fixed(from).map(str::as_bytes)
            } else if text.starts_with(b"\"")
                || text.starts_with(b"'")
                || self.kind(from) == Some(Kind::Number)
            {
                continue;
            } else {
                None
            };
            match key {
                Some(key) if key == name.as_bytes() => found = Some((sign + 1, to)),
                Some(_) => {}
                None => open = true,
            }
        }
        (found, open || self.budget.is_spent())
    }

    /// What a function is given, where the file has all calls.
    fn given(
        &self,
        number: u32,
        index: u32,
        name: u32,
        (from, to): (u32, u32),
        depth: usize,
    ) -> Values {
        let function = &self.shape.functions[number as usize];
        let mut values = Values {
            known: BTreeSet::new(),
            open: !function.is_private || function.name.is_empty(),
            usual: false,
        };
        if from < to {
            values.add(self.value(from, to, depth));
        }
        let own = self.text(name);
        let own = own.strip_prefix(b"$").unwrap_or(own);
        let is_method = self.language == Language::Perl;
        for call in self.calls.get(function.name).into_iter().flatten() {
            if self.budget.spend(1).is_none() {
                values.open = true;
                break;
            }
            let all = self.parts(call + 2, self.pair(call + 1));
            let by_key = all.iter().find_map(|(from, to)| {
                let is_key = matches!(self.language, Language::Php | Language::Ruby)
                    && self.is_sign(from + 1, b":")
                    && self.text(*from) == own;
                is_key.then_some((from + 2, *to))
            });
            // The object itself comes first in Perl.
            let before = u32::from(is_method && self.is_member(*call));
            let place = index.checked_sub(before);
            let positional = place.and_then(|place| all.get(place as usize)).copied();
            let is_other = positional.is_some_and(|(from, _)| {
                matches!(self.language, Language::Php | Language::Ruby)
                    && self.is_sign(from + 1, b":")
            });
            if let Some((from, to)) = by_key.or(positional.filter(|_| !is_other)) {
                values.add(self.value(from, to, depth));
            }
        }
        values
    }

    /// What a function of the file gives back.
    fn result(&self, name: &[u8], depth: usize) -> Values {
        let Some([number]) = self.by_name.get(name).map(|all| &**all) else {
            return Values::open();
        };
        if let Some(known) = self.results.borrow().get(number) {
            return known
                .as_ref()
                .map_or_else(Values::open, |known| (**known).clone());
        }
        self.results.borrow_mut().insert(*number, None);
        let mut values = self.result_of(*number, depth);
        if values
            .known
            .iter()
            .any(|value| matches!(value, Value::Random(..)))
        {
            values.known = std::mem::take(&mut values.known)
                .into_iter()
                .filter_map(|value| match value {
                    Value::Random(api, at, false) if self.scope_of[at as usize] == *number => {
                        Some(Value::Random(api, at, true))
                    }
                    Value::Random(..) => {
                        values.open = true;
                        None
                    }
                    other => Some(other),
                })
                .collect();
        }
        let told = Some(Rc::new(values.clone()));
        self.results.borrow_mut().insert(*number, told);
        values
    }

    fn result_of(&self, number: u32, depth: usize) -> Values {
        let function = &self.shape.functions[number as usize];
        let (from, to) = function.body;
        if to - from > 400 || self.budget.spend((to - from) as usize).is_none() {
            return Values::open();
        }
        let mut values = Values {
            known: BTreeSet::new(),
            open: !function.is_final && self.language == Language::Php,
            usual: false,
        };
        let mut is_told = false;
        for at in from..to {
            let is_return = self.kind(at) == Some(Kind::Name)
                && self.text(at).eq_ignore_ascii_case(b"return")
                && self.scope_of[at as usize] == number;
            if is_return {
                is_told = true;
                values.add(self.value(at + 1, self.value_end(at + 1), depth));
            }
        }
        if self.language == Language::Ruby && !is_told {
            // The last line is what it gives back, which is only simple if it is
            // the only one.
            let mut from = from;
            while self.kind(from) == Some(Kind::End) {
                from += 1;
            }
            let end = self.value_end(from);
            let is_only = (end..to).all(|at| self.kind(at) == Some(Kind::End));
            if from < end && is_only {
                return self.value(from, end, depth);
            }
            return Values::open();
        }
        values.open |= !is_told;
        values
    }

    /// The value between two tokens.
    pub fn value_of(&self, start: u32, end: u32) -> Values {
        self.value(start, end, MAX_DEPTH)
    }

    fn value(&self, start: u32, end: u32, depth: usize) -> Values {
        // What is shorter is quickly found again.
        if end.saturating_sub(start) < 3 {
            return self.value_new(start, end, depth);
        }
        if let Some(seen) = self.seen.borrow().get(&(start, end)) {
            self.budget
                .spend(4 + seen.as_ref().map_or(0, |seen| seen.cost()));
            return seen
                .as_ref()
                .map_or_else(Values::open, |seen| (**seen).clone());
        }
        self.seen.borrow_mut().insert((start, end), None);
        let values = self.value_new(start, end, depth);
        let mut seen = self.seen.borrow_mut();
        // A name in the middle of being looked for adds nothing to itself, but it
        // does elsewhere.
        let is_part = values.known.is_empty() && !values.open && !self.asked.borrow().is_empty();
        if is_part || seen.len() > MAX_NAMES {
            seen.remove(&(start, end));
        } else {
            seen.insert((start, end), Some(Rc::new(values.clone())));
        }
        values
    }

    fn value_new(&self, start: u32, end: u32, depth: usize) -> Values {
        let mut values = self.value_between(start, end, depth);
        let before = start.wrapping_sub(1);
        values.usual |= [&b"||="[..], b"??=", b"//="]
            .iter()
            .any(|sign| self.is_sign(before, sign));
        values
    }

    fn value_between(&self, mut start: u32, mut end: u32, depth: usize) -> Values {
        let Some(depth) = depth.checked_sub(1) else {
            return Values::open();
        };
        while start < end && self.kind(start) == Some(Kind::End) {
            start += 1;
        }
        while start < end && self.kind(end - 1) == Some(Kind::End) {
            end -= 1;
        }
        if start >= end || self.budget.is_spent() {
            return Values::open();
        }
        // What only passes something on.
        while start + 1 < end
            && (self.is_sign(start, b"&")
                || self.is_sign(start, b"@")
                || self.is_sign(start, b"\\"))
        {
            start += 1;
        }
        if matches!(self.language, Language::Php | Language::Ruby)
            && end - start == 3
            && self.is_sign(start + 1, b"<<")
        {
            if let Some((left, right)) = self.number(start).zip(self.number(start + 2)) {
                if let Some(shifted) = u32::try_from(right)
                    .ok()
                    .filter(|&bits| bits < 31)
                    .and_then(|bits| left.checked_mul(1 << bits))
                    .filter(|value| i32::try_from(*value).is_ok())
                {
                    return Values::one(Value::Number(shifted));
                }
            }
        }
        let (mut choice, mut either, mut both) = (None, None, None);
        let (mut assigned, mut joins, mut other) = (None, Vec::new(), false);
        let mut comma = false;
        let mut at = start;
        while at < end {
            if self.budget.spend(1).is_none() {
                return Values::open();
            }
            let text = self.text(at);
            match self.kind(at) {
                Some(Kind::Sign) if at > start => match text {
                    b"," | b"=>" => comma = true,
                    b"?" => choice = choice.or(Some(at)),
                    b"||" | b"??" | b"//" => either = Some(at),
                    b"&&" => both = Some(at),
                    b"=" | b"||=" | b"??=" => assigned = assigned.or(Some(at)),
                    b"." if matches!(self.language, Language::Php | Language::Perl) => {
                        joins.push(at);
                    }
                    b"+" if self.language == Language::Ruby => joins.push(at),
                    b".." if self.language == Language::Lua => joins.push(at),
                    b":" if choice.is_some() => {}
                    b":" if self.language == Language::Ruby => comma = true,
                    _ if self.is_member_sign(at) => {}
                    _ => other = true,
                },
                Some(Kind::Name) if at > start && self.is_word(at) => match text {
                    b"or" => either = Some(at),
                    b"and" => both = Some(at),
                    b"if" | b"unless" | b"rescue" | b"while" | b"until" => {
                        end = at;
                        break;
                    }
                    _ => {}
                },
                _ => {}
            }
            at = self.next(at);
        }
        if let Some(sign) = assigned {
            return self.value(sign + 1, end, depth);
        }
        if comma {
            return Values::one(Value::List(start, end));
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
            // `a ?: b` is `a` or `b`.
            let first = if at == sign + 1 {
                self.value(start, sign, depth)
            } else {
                self.value(sign + 1, at, depth)
            };
            let mut values = first;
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
            return self.value(sign + 1, end, depth);
        }
        if other {
            return Values::open();
        }
        if joins.len() > MAX_PARTS {
            return Values::open();
        }
        if !joins.is_empty() {
            let mut parts = Vec::new();
            let mut from = start;
            for sign in joins.into_iter().chain([end]) {
                parts.push(self.value(from, sign, depth));
                from = sign + 1;
            }
            return joined(parts);
        }
        if self.is_sign(start, b"-") {
            return match self.number(start + 1) {
                Some(number) if start + 2 == end => {
                    Values::one(Value::Number(number.wrapping_neg()))
                }
                // `-name` is a text in Perl.
                _ => Values::open(),
            };
        }
        let (values, after) = self.follow(start, end, depth, &mut |_| {});
        if after < end {
            return Values::open();
        }
        values
    }

    pub fn number(&self, index: u32) -> Option<i64> {
        if self.kind(index) != Some(Kind::Number) {
            return None;
        }
        let text = std::str::from_utf8(self.text(index)).ok()?.replace('_', "");
        let text = text.to_ascii_lowercase();
        match text.strip_prefix("0x") {
            Some(digits) => u64::from_str_radix(digits, 16).ok().map(|n| n as i64),
            None => text.parse().ok(),
        }
    }

    /// Every use that begins with this token: `a`, `a.b` and `a.b(c)` of
    /// `a.b(c).d`.
    pub fn visit(&self, start: u32, visitor: &mut dyn FnMut(Use)) {
        let begins = match self.kind(start) {
            // `(new A)->b()`
            Some(Kind::Open) if self.is_open(start, b"(") => {
                let after = self.next(start);
                // `("md5")($a)`
                let is_called = self.language == Language::Php && self.is_open(after, b"(");
                !self.ends_value(start.wrapping_sub(1)) && (self.is_member_sign(after) || is_called)
            }
            // `"Digest::MD5".constantize`
            Some(Kind::Text | Kind::Open) if self.language == Language::Ruby => {
                (self.kind(start) == Some(Kind::Text) || self.is_parts(start))
                    && self.is_member_sign(self.next(start))
            }
            Some(Kind::Name) => {
                !self.is_word(start)
                    && !self.is_member(start)
                    && (start > 0 && self.is_member(start - 1)
                        || !match self.before(start) {
                            b"function" | b"def" | b"sub" | b"class" => true,
                            b"new" => matches!(self.language, Language::Php | Language::Perl),
                            b"module" => self.language == Language::Ruby,
                            _ => false,
                        })
                    && (self.language != Language::Perl
                        || !matches!(self.before(start), b"use" | b"require" | b"no" | b"package"))
            }
            Some(Kind::Variable) => !self.is_member(start),
            _ => false,
        };
        if !begins {
            return;
        }
        let mut is_used = false;
        let (values, _) = self.follow(start, self.count(), MAX_DEPTH, &mut |found| {
            is_used = true;
            visitor(found);
        });
        // `x = Digest::MD5` names a class, for which there is some reason.
        let is_class = self.language == Language::Ruby
            && self.text(start).first().is_some_and(u8::is_ascii_uppercase)
            && self.before(start) != b"module";
        if let (false, true, Some(Value::Name(class))) = (is_used, is_class, values.known.first()) {
            if (self.is_library)(self.language, class) {
                visitor(Use {
                    class: Some(class.clone()),
                    name: String::new(),
                    token: start,
                    last: start,
                    arguments: Vec::new(),
                    is_made: false,
                });
            }
        }
    }

    fn php_namespace(&self, token: u32) -> Option<&shape::PhpNamespace> {
        self.budget.spend(32)?;
        self.shape.php_namespace(token)
    }

    pub fn php_owns_call(&self, name: &str, token: u32) -> bool {
        let written = self.text(token);
        if let Some(block) = self.php_namespace(token) {
            if !block.name.is_empty()
                && !written.contains(&b'\\')
                && written.eq_ignore_ascii_case(name.as_bytes())
                && !block
                    .functions
                    .contains_key(written.to_ascii_lowercase().as_slice())
                && self.shape.php_function(&block.qualify(name))
            {
                return true;
            }
        }
        self.shape.php_function(name)
    }

    fn keep_php_constant(&mut self, name: String) -> Option<()> {
        self.budget.spend(64 + name.len())?;
        self.php_constants.insert(name);
        Some(())
    }

    /// The first two arguments of PHP's define, including reordered named arguments.
    fn php_definition(&self, call: u32) -> Option<(&'a str, (u32, u32))> {
        let mut arguments = [None, None];
        for (position, (from, to)) in self
            .parts(call + 2, self.pair(call + 1))
            .into_iter()
            .enumerate()
        {
            let (argument, from) = if self.is_sign(from + 1, b":") {
                let which = match self.text(from) {
                    b"constant_name" => 0,
                    b"value" => 1,
                    _ => continue,
                };
                (which, from + 2)
            } else if position < arguments.len() {
                (position, from)
            } else {
                continue;
            };
            if from >= to || arguments[argument].replace((from, to)).is_some() {
                return None;
            }
        }
        let [(from, to), value] = [arguments[0]?, arguments[1]?];
        if self.next(from) != to || self.budget.is_spent() {
            return None;
        }
        Some((self.fixed(from)?, value))
    }

    fn php_constant_name(&self, token: u32) -> Option<String> {
        let written = std::str::from_utf8(self.text(token)).ok()?;
        self.budget.spend(written.len())?;
        if let Some(global) = written.strip_prefix('\\') {
            return Some(global.to_owned());
        }
        let Some(block) = self.php_namespace(token) else {
            return Some(written.to_owned());
        };
        if let Some((first, rest)) = written.split_once('\\') {
            return Some(if first.eq_ignore_ascii_case("namespace") {
                block.qualify(rest)
            } else if let Some(base) = block.classes.get(first.to_ascii_lowercase().as_bytes()) {
                format!("{base}\\{rest}")
            } else {
                block.qualify(written)
            });
        }
        if let Some(import) = block.constants.get(written.as_bytes()) {
            self.budget.spend(import.len())?;
            return Some(import.clone());
        }
        let scoped = block.qualify(written);
        Some(if self.php_constants.contains(&scoped) {
            scoped
        } else {
            written.to_owned()
        })
    }

    /// A simple assignment in the statement immediately before this call.
    pub fn php_adjacent_assignment(&self, variable: u32, call: u32) -> Option<(u32, u32)> {
        let start = if self.is_sign(call.checked_sub(1)?, b"=")
            && self.kind(call.checked_sub(2)?) == Some(Kind::Variable)
        {
            call - 2
        } else if self
            .text(call.checked_sub(1)?)
            .eq_ignore_ascii_case(b"return")
        {
            call - 1
        } else {
            call
        };
        let end = start.checked_sub(1)?;
        if self.text(end) != b";" {
            return None;
        }
        let last = end.checked_sub(1)?;
        let mut value = last;
        if self.kind(last) == Some(Kind::Close) {
            value = self.pair(last);
            if self.is_open(value, b"(")
                && self
                    .text(value.wrapping_sub(1))
                    .eq_ignore_ascii_case(b"array")
            {
                value -= 1;
            }
        }
        let assignment = value.checked_sub(2)?;
        if self.text(assignment) != self.text(variable)
            || !self.is_sign(assignment + 1, b"=")
            || (assignment > 0 && !matches!(self.text(assignment - 1), b";" | b"{" | b"}"))
        {
            return None;
        }
        Some((value, end))
    }

    /// The built-in constant itself, or a variable set to it in the adjacent
    /// statement. Earlier, conditional and computed assignments stay open.
    pub fn php_key_type(&self, (from, to): (u32, u32), call: u32) -> Option<&'static str> {
        if from + 1 != to {
            return None;
        }
        let mut constant = from;
        if self.kind(from) == Some(Kind::Variable) {
            let (value, end) = self.php_adjacent_assignment(from, call)?;
            if value + 1 != end {
                return None;
            }
            constant = value;
        }
        if self.kind(constant) != Some(Kind::Name) {
            return None;
        }
        let name = self.php_constant_name(constant)?;
        if self.php_constants.contains(&name) || self.budget.is_spent() {
            return None;
        }
        match name.as_str() {
            "OPENSSL_KEYTYPE_RSA" => Some("RSA"),
            "OPENSSL_KEYTYPE_DSA" => Some("DSA"),
            "OPENSSL_KEYTYPE_DH" => Some("DH"),
            "OPENSSL_KEYTYPE_EC" => Some("EC"),
            "OPENSSL_KEYTYPE_X25519" => Some("X25519"),
            _ => None,
        }
    }

    /// The whole name of a class or function as PHP or Ruby takes it.
    fn whole(&self, index: u32, is_function: bool) -> String {
        let name = String::from_utf8_lossy(self.text(index)).into_owned();
        if self.language != Language::Php {
            return name;
        }
        if let Some(whole) = name.strip_prefix('\\') {
            return whole.to_owned();
        }
        let (first, rest) = match name.split_once('\\') {
            Some((first, rest)) => (first, Some(rest)),
            None => (&*name, None),
        };
        let small = first.to_ascii_lowercase();
        let block = self.php_namespace(index);
        let space = block.map_or("", |block| block.name.as_str());
        let imported = block.and_then(|block| match is_function && rest.is_none() {
            true => block.functions.get(small.as_bytes()),
            false => block.classes.get(small.as_bytes()),
        });
        let base = match (imported, rest) {
            (Some(whole), _) => whole.clone(),
            _ if first.eq_ignore_ascii_case("namespace") => {
                return format!("{space}\\{}", rest.unwrap_or_default());
            }
            // A function that isn't in the namespace is one of PHP.
            _ if space.is_empty() || is_function && rest.is_none() => first.to_owned(),
            _ => format!("{space}\\{first}"),
        };
        match rest {
            Some(rest) => format!("{base}\\{rest}"),
            None => base,
        }
    }

    /// The arguments that are given without brackets, and where they end.
    fn bare(&self, after: u32, end: u32) -> Option<(Vec<(u32, u32)>, u32)> {
        if after >= end || !self.is_spaced(after) {
            // `f"text"` and `f{…}` of Lua
            let is_one = self.language == Language::Lua
                && (self.kind(after) == Some(Kind::Text) || self.is_open(after, b"{"));
            return is_one.then(|| (vec![(after, self.next(after))], self.next(after)));
        }
        match self.language {
            Language::Php => return None,
            Language::Lua => {
                let is_one = self.kind(after) == Some(Kind::Text) || self.is_open(after, b"{");
                return is_one.then(|| (vec![(after, self.next(after))], self.next(after)));
            }
            Language::Ruby | Language::Perl => {}
        }
        let begins = match self.kind(after)? {
            Kind::Name => !self.is_word(after) || self.text(after) == b"not",
            Kind::Variable | Kind::Text | Kind::Number => true,
            Kind::Open => {
                self.is_parts(after)
                    || self.is_open(after, b"[")
                    || self.language == Language::Perl && self.is_open(after, b"{")
            }
            Kind::Sign => {
                matches!(
                    self.text(after),
                    b"::" | b"*" | b"&" | b"-" | b"->" | b"\\" | b"$" | b"@"
                ) && !self.is_spaced(after + 1)
            }
            _ => false,
        };
        if !begins {
            return None;
        }
        let (mut all, mut at) = (Vec::new(), after);
        loop {
            let stop = self.value_end(at).min(end);
            all.push((at, stop));
            if stop >= end || !self.is_sign(stop, b",") || self.budget.spend(1).is_none() {
                return Some((all, stop));
            }
            at = stop + 1;
        }
    }

    /// The value that begins here with all that is asked of it, and where that
    /// ends.
    fn follow(
        &self,
        start: u32,
        end: u32,
        depth: usize,
        visitor: &mut dyn FnMut(Use),
    ) -> (Values, u32) {
        let Some(depth) = depth.checked_sub(1) else {
            return (Values::open(), start + 1);
        };
        let mut at = start + 1;
        let text = self.text(start);
        // A function by itself, until it is called.
        let mut called: Option<(Option<String>, String, u32)> = None;
        let mut values = match self.kind(start) {
            Some(Kind::Text) => match self.fixed(start) {
                Some(text) => Values::one(Value::Text(text.to_owned())),
                // The lines of `<<WORD` are a text of their own.
                None => match self.pair(start) {
                    0 => Values::open(),
                    lines => self.template(lines, depth),
                },
            },
            Some(Kind::Number) => match self.number(start) {
                Some(number) => Values::one(Value::Number(number)),
                None => Values::open(),
            },
            Some(Kind::Open) => {
                at = self.next(start);
                if self.is_parts(start) {
                    self.template(start, depth)
                } else if text == b"(" {
                    let is_cast = self.language == Language::Php
                        && at == start + 3
                        && self.kind(start + 1) == Some(Kind::Name)
                        && at < end
                        && !matches!(self.kind(at), Some(Kind::Sign | Kind::Close));
                    if is_cast {
                        return self.follow(at, end, depth, visitor);
                    }
                    if at == start + 2 {
                        Values::one(Value::List(start + 1, start + 1))
                    } else {
                        self.value(start + 1, at - 1, depth)
                    }
                } else {
                    Values::one(Value::List(start + 1, at - 1))
                }
            }
            Some(Kind::Variable) => self.variable(start, depth),
            Some(Kind::Name) => {
                let small = text.to_ascii_lowercase();
                match &*small {
                    b"new" if self.language == Language::Php => {
                        return self.made(start, end, depth, visitor);
                    }
                    b"null" | b"nil" | b"undef" => Values::one(Value::Null),
                    b"function" | b"fn" | b"sub" | b"lambda" | b"proc" => {
                        return match self.function_at(start) {
                            Some(number) => {
                                let end = self.shape.functions[number as usize].body.1;
                                let word = u32::from(self.language == Language::Lua);
                                (Values::one(Value::Code), end.saturating_add(word))
                            }
                            None => (Values::open(), at),
                        };
                    }
                    b"match" if self.language == Language::Php && self.is_open(at, b"(") => {
                        let body = self.next(at);
                        if !self.is_open(body, b"{") {
                            return (Values::open(), at);
                        }
                        return (self.each(body + 1, self.pair(body), depth), self.next(body));
                    }
                    b"array" if self.language == Language::Php && self.is_open(at, b"(") => {
                        let close = self.pair(at);
                        let list = Value::List(at + 1, close);
                        at = close + 1;
                        Values::one(list)
                    }
                    b"self" | b"static" | b"parent" if self.language != Language::Perl => {
                        match self.class(start) {
                            Some(class) if self.language == Language::Php => {
                                Values::one(Value::Name(class.to_owned()))
                            }
                            _ => Values::open(),
                        }
                    }
                    _ => {
                        let is_class = at < end && self.is_member_sign(at);
                        let is_call = self.is_open(at, b"(")
                            && (self.language != Language::Ruby || !self.is_spaced(at));
                        let mut is_called = is_call;
                        let found = self.free(start, is_class, is_call, depth);
                        if found.is_none() && !is_class && !is_call {
                            is_called = self.bare(at, end).is_some();
                        }
                        match found {
                            Some(values) if !is_called => values,
                            _ if is_class => Values::one(Value::Name(self.whole(start, false))),
                            found => {
                                let mut name = self.whole(start, true);
                                let mut class = String::new();
                                // `Digest::SHA::sha256_hex`
                                if self.language == Language::Perl {
                                    if let Some((of, last)) = name.rsplit_once("::") {
                                        class = of.to_owned();
                                        name = last.to_owned();
                                    }
                                }
                                let value_name = if self.language == Language::Php && !is_call {
                                    self.php_constant_name(start).unwrap_or_default()
                                } else {
                                    self.whole(start, is_call)
                                };
                                let whole = Value::Name(value_name);
                                called = Some((Some(class), name, start));
                                found.unwrap_or_else(|| Values::one(whole))
                            }
                        }
                    }
                }
            }
            Some(Kind::Sign) if text == b"::" && self.language == Language::Ruby => {
                return self.follow(start + 1, end, depth, visitor);
            }
            _ => Values::open(),
        };
        loop {
            if self.budget.spend(1).is_none() {
                return (Values::open(), at);
            }
            if at >= end {
                break;
            }
            let is_call = self.is_open(at, b"(")
                && (called.is_some() || self.language != Language::Ruby || !self.is_spaced(at));
            let mut given = None;
            if is_call {
                let close = self.pair(at);
                given = Some((self.parts(at + 1, close), close + 1));
            } else if called.is_some() {
                given = self.bare(at, end);
                // A name of Ruby is a call by itself.
                if given.is_none() && self.language == Language::Ruby {
                    if let Some((class, name, _)) = &called {
                        let has_class = class.as_ref().is_some_and(|class| !class.is_empty());
                        let is_call = has_class
                            || name.ends_with("constantize")
                            || name.as_bytes() == mark(&RAND);
                        given = is_call.then(|| (Vec::new(), at));
                    }
                }
            }
            if let Some((arguments, after)) = given {
                let is_made = is_made(&values);
                let mut results = Values::default();
                for (class, name, last) in self.called(called.take(), &values, start) {
                    let class_of = class.as_deref();
                    results.add(self.returned(&values, class_of, &name, &arguments, depth, last));
                    visitor(Use {
                        class,
                        name,
                        token: start,
                        last,
                        arguments: arguments.clone(),
                        is_made,
                    });
                }
                values = results;
                at = after;
                // The block that a method of Ruby is given.
                if self.language == Language::Ruby && self.is_open(at, b"{") && at < end {
                    at = self.next(at);
                }
                continue;
            }
            if self.is_member_sign(at) && at + 1 < end {
                let key = at + 1;
                at += 2;
                match self.kind(key) {
                    Some(Kind::Name) => {
                        let member = self.member(&values, key, end, depth);
                        called = member.1.map(|(class, name)| (class, name, key));
                        values = member.0;
                    }
                    Some(Kind::Variable) if self.language == Language::Php => {
                        called = None;
                        let name = &self.text(key)[1..];
                        values = match self.text(key - 1) {
                            b"::" => self.name((Of::Object, name), depth),
                            _ => Values::open(),
                        };
                    }
                    Some(Kind::Open) => {
                        called = None;
                        at = self.next(key);
                        values = match self.text(key) {
                            b"{" | b"[" => self.element(&values, key, depth),
                            _ => Values::open(),
                        };
                    }
                    _ => return (Values::open(), at),
                }
                continue;
            }
            let is_part =
                self.is_open(at, b"[") || self.is_open(at, b"{") && self.language == Language::Perl;
            if is_part && !self.is_spaced(at) {
                // `ngx["md5"]` is `ngx.md5`.
                if let Some((class, name)) = self.keyed(&values, at) {
                    values = Values::one(Value::Name(match &*class {
                        "" => name.clone(),
                        class => format!("{class}.{name}"),
                    }));
                    called = Some((Some(class), name, at + 1));
                    at += 3;
                    continue;
                }
                called = None;
                values = self.element(&values, at, depth);
                at = self.next(at);
                continue;
            }
            break;
        }
        // What is named without calling it, which Ruby and Perl take for a call.
        if let Some((class, name, last)) = called {
            // A name like `Digest::SHA` is one of a class.
            let is_class = self.language == Language::Perl
                && class.as_ref().is_some_and(|class| !class.is_empty())
                && name.starts_with(|c: char| c.is_ascii_uppercase())
                && values
                    .known
                    .iter()
                    .any(|value| matches!(value, Value::Name(_)));
            let calls = matches!(self.language, Language::Ruby | Language::Perl) && !is_class;
            if calls && self.kind(last) == Some(Kind::Name) {
                let is_made = is_made(&values);
                values = self.returned(&values, class.as_deref(), &name, &[], depth, last);
                visitor(Use {
                    class,
                    name,
                    token: start,
                    last,
                    arguments: Vec::new(),
                    is_made,
                });
            }
        }
        (values, at)
    }

    /// What has the name in `a["b"]`, where that is a module of Lua, and the name.
    fn keyed(&self, of: &Values, open: u32) -> Option<(String, String)> {
        if self.language != Language::Lua || of.known.len() != 1 || self.pair(open) != open + 2 {
            return None;
        }
        let Some(Value::Name(class)) = of.known.first() else {
            return None;
        };
        let name = self.fixed(open + 1)?;
        let is_short = class.len() < MAX_LONG && name.len() < MAX_LONG;
        is_short.then(|| (inside_all(class).to_owned(), name.to_owned()))
    }

    /// Whether a name of Lua is one that every file has.
    pub fn is_shared(&self, index: u32) -> bool {
        self.owner(self.scope(index), self.text(index)).is_none()
    }

    /// What a command is made of that stands between its own quotes, as in
    /// `` `ls` ``, `%x(ls)` and `qx{ls}`.
    pub fn command(&self, index: u32) -> Option<Values> {
        let text = self.text(index);
        if self.is_parts(index) {
            let is_command = [&b"`"[..], b"%x", b"qx"]
                .iter()
                .any(|start| text.starts_with(start));
            return is_command.then(|| self.value_of(index, self.next(index)));
        }
        // The lines of one are somewhere else: <<`WORD`
        let is_lines = self.kind(index) == Some(Kind::Text)
            && matches!(self.language, Language::Ruby | Language::Perl)
            && text.starts_with(b"<<")
            && text.ends_with(b"`");
        is_lines.then(|| self.value_of(index, index + 1))
    }

    /// What a call can be of: the function that is named, or the ones that a name
    /// stands for, as in `$f(…)` and `local f = ngx.md5; f(…)`.
    fn called(&self, named: Option<Called>, values: &Values, start: u32) -> Vec<Called> {
        let is_own = |(class, ..): &Called| class.as_ref().is_some_and(String::is_empty);
        let stands = match &named {
            Some(named) => self.language == Language::Lua && is_own(named),
            None => true,
        };
        let functions = values.known.iter().filter_map(|value| match value {
            Value::Name(name) => Some(name),
            Value::Text(name) if self.language == Language::Php => Some(name),
            _ => None,
        });
        let functions = functions.filter(|_| stands).map(|name| {
            let sign = match self.language {
                Language::Lua => ".",
                _ => "::",
            };
            let (class, name) = name.rsplit_once(sign).unwrap_or(("", name));
            (Some(class.to_owned()), name.to_owned(), start)
        });
        let functions: Vec<_> = functions.collect();
        if functions.is_empty() {
            return vec![named.unwrap_or((None, String::new(), start))];
        }
        functions
    }

    /// `new A(…)`
    fn made(
        &self,
        start: u32,
        end: u32,
        depth: usize,
        visitor: &mut dyn FnMut(Use),
    ) -> (Values, u32) {
        let name = start + 1;
        let mut at = name + 1;
        let classes: Vec<String> = match self.kind(name) {
            Some(Kind::Name) => match &*self.text(name).to_ascii_lowercase() {
                b"class" => return (Values::open(), at),
                b"self" | b"static" => self.class(start).map(str::to_owned).into_iter().collect(),
                _ => vec![self.whole(name, false)],
            },
            Some(Kind::Variable) => {
                let given = self.variable(name, depth).known.into_iter();
                let names = given.filter_map(|value| match value {
                    Value::Text(name) | Value::Name(name) => Some(name),
                    _ => None,
                });
                names
                    .map(|name| name.trim_start_matches('\\').to_owned())
                    .collect()
            }
            _ => return (Values::open(), at),
        };
        let mut arguments = Vec::new();
        if at < end && self.is_open(at, b"(") {
            arguments = self.parts(at + 1, self.pair(at));
            at = self.next(at);
        }
        let mut values = Values::default();
        for class in classes {
            values.known.insert(self.object(&class, &arguments, depth));
            visitor(Use {
                class: Some(class),
                name: "new".to_owned(),
                token: start,
                last: name,
                arguments: arguments.clone(),
                is_made: false,
            });
        }
        values.open = values.known.is_empty();
        // What is asked of it is followed from here on.
        while at + 1 < end && self.is_member_sign(at) && self.kind(at + 1) == Some(Kind::Name) {
            let key = at + 1;
            let (member, called) = self.member(&values, key, end, depth);
            if !self.is_open(key + 1, b"(") {
                return (member, key + 1);
            }
            let Some((class, name)) = called else {
                return (member, key + 1);
            };
            if self.budget.spend(1).is_none() {
                return (Values::open(), at);
            }
            let arguments = self.parts(key + 2, self.pair(key + 1));
            values = self.returned(&member, class.as_deref(), &name, &arguments, depth, key);
            visitor(Use {
                class,
                name,
                token: start,
                last: key,
                arguments,
                is_made: true,
            });
            at = self.next(key + 1);
        }
        (values, at)
    }

    /// A name that stands by itself, if the file says what it is.
    fn free(&self, index: u32, is_class: bool, is_call: bool, depth: usize) -> Option<Values> {
        let name = self.text(index);
        if is_call && self.by_name.contains_key(name) {
            // One of the file's own, and not one of the language.
            return Some(Values::one(Value::Code));
        }
        if matches!(self.language, Language::Ruby | Language::Lua) {
            if let Some(owner) = self.owner(self.scope(index), name) {
                return Some(self.name(owner, depth));
            }
        }
        if self.language == Language::Ruby && self.by_name.contains_key(name) {
            return Some(self.result(name, depth));
        }
        if is_class && self.language != Language::Ruby {
            return None;
        }
        let constant = (Of::Constant, name);
        self.names
            .contains_key(&constant)
            .then(|| self.name(constant, depth))
    }

    fn variable(&self, index: u32, depth: usize) -> Values {
        let name = self.text(index);
        match self.language {
            Language::Ruby => self.name((Of::Object, name), depth),
            Language::Php if name == b"$this" => match self.class(index) {
                Some(class) => Values::one(Value::Object(class.to_owned())),
                None => Values::open(),
            },
            _ => match self.owner(self.scope(index), name) {
                Some(owner) => self.name(owner, depth),
                None => Values::open(),
            },
        }
    }

    /// Something that is asked of a value: what it is, and how it is called if it
    /// can be.
    fn member(
        &self,
        of: &Values,
        key: u32,
        end: u32,
        depth: usize,
    ) -> (Values, Option<(Option<String>, String)>) {
        let written = self.text(key);
        let name = String::from_utf8_lossy(written).into_owned();
        let is_call = key + 1 < end && self.is_open(key + 1, b"(");
        let only = match of.known.len() {
            1 => of.known.first(),
            // All that could be is the same class in most cases.
            _ => {
                let mut all = of.known.iter();
                all.find(|value| matches!(value, Value::Object(_) | Value::Made(..)))
            }
        };
        let class = match only {
            Some(Value::Name(class) | Value::Object(class) | Value::Made(class, _)) => {
                Some(class.clone())
            }
            _ => None,
        };
        let class = class.map(|class| match self.language {
            Language::Lua => inside_all(&class).to_owned(),
            _ => class,
        });
        let long = class.as_ref().filter(|class| class.len() < MAX_LONG);
        match self.language {
            Language::Php => {
                if is_call {
                    return (of.clone(), Some((class, name)));
                }
                if self.text(key - 1) == b"::" {
                    if written.eq_ignore_ascii_case(b"class") {
                        return (of.clone(), None);
                    }
                    // Of the file's own classes, or of another.
                    let is_here =
                        long.is_some_and(|class| self.shape.has_class(self.language, class));
                    let constant = (Of::Constant, written);
                    if is_here && self.names.contains_key(&constant) {
                        return (self.name(constant, depth), None);
                    }
                    return match long {
                        Some(class) => (Values::one(Value::Name(format!("{class}::{name}"))), None),
                        None => (Values::open(), None),
                    };
                }
                if self.is_own(key) {
                    return (self.name((Of::Object, written), depth), None);
                }
                // `Algorithm::Sha256->value`
                if matches!(written, b"value" | b"name") {
                    return (of.clone(), None);
                }
                (Values::open(), None)
            }
            Language::Ruby => {
                let is_constant = self.text(key - 1) == b"::" && written[0].is_ascii_uppercase();
                if is_constant && !is_call {
                    let constant = (Of::Constant, written);
                    let whole = long.map(|class| format!("{class}::{name}"));
                    let is_known = whole
                        .as_ref()
                        .is_some_and(|whole| (self.is_library)(self.language, whole));
                    if self.names.contains_key(&constant) && !is_known {
                        return (self.name(constant, depth), None);
                    }
                    return match whole {
                        Some(whole) => (Values::one(Value::Name(whole)), None),
                        None => (Values::open(), None),
                    };
                }
                (of.clone(), Some((class, name)))
            }
            Language::Perl => (of.clone(), Some((class, name))),
            Language::Lua => {
                let object = (Of::Object, written);
                if class.is_none() && self.names.contains_key(&object) && !is_call {
                    return (self.name(object, depth), None);
                }
                let by_key = of.known.iter().find_map(|value| match value {
                    Value::List(from, to) => self.option(*from, *to, &name).0,
                    _ => None,
                });
                if let Some((from, to)) = by_key {
                    return (self.value(from, to, depth), None);
                }
                let whole = match long {
                    _ if is_made(of) => of.clone(),
                    Some(class) if class.is_empty() => Values::one(Value::Name(name.clone())),
                    Some(class) => Values::one(Value::Name(format!("{class}.{name}"))),
                    None => Values::open(),
                };
                (whole, Some((class, name)))
            }
        }
    }

    /// `a[b]` and `a{b}`
    fn element(&self, of: &Values, open: u32, depth: usize) -> Values {
        let close = self.pair(open);
        if self.language == Language::Php
            && !of.open
            && of.known.len() == 1
            && matches!(of.known.first(), Some(Value::Text(text)) if text.len() > 1 && !text.contains(HOLE))
        {
            let index = self.value(open + 1, close, depth);
            if index.generator_part().source().is_some() {
                return index;
            }
        }
        let key = self.key(open + 1);
        let is_simple = close == open + 2
            && (self.kind(open + 1) != Some(Kind::Name) || self.text(open) == b"{")
            && self.kind(open + 1) != Some(Kind::Variable)
            || self.is_parts(open + 1);
        if self.language == Language::Perl && self.text(open) == b"{" && of.known.is_empty() {
            let object = (Of::Object, self.text(open + 1));
            if is_simple && self.names.contains_key(&object) {
                return self.name(object, depth);
            }
        }
        let mut all = Values {
            known: BTreeSet::new(),
            open: of.open || of.known.is_empty(),
            usual: false,
        };
        for value in &of.known {
            let Value::List(from, to) = value else {
                all.open = true;
                continue;
            };
            if !is_simple {
                all.add(self.each(*from, *to, depth));
                continue;
            }
            let found = match self.number(open + 1) {
                Some(number) => {
                    let first = i64::from(self.language == Language::Lua);
                    let number = number.checked_sub(first);
                    let number = number.and_then(|number| usize::try_from(number).ok());
                    let parts = self.parts(*from, *to);
                    let part = number.and_then(|number| parts.get(number)).copied();
                    part.filter(|(from, to)| self.pair_sign(*from, *to).is_none())
                }
                None => std::str::from_utf8(key)
                    .ok()
                    .and_then(|key| self.option(*from, *to, key).0),
            };
            match found {
                Some((from, to)) => all.add(self.value(from, to, depth)),
                None => all.open = true,
            }
        }
        all
    }

    /// What a call gives back.
    fn returned(
        &self,
        callee: &Values,
        class: Option<&str>,
        name: &str,
        arguments: &[(u32, u32)],
        depth: usize,
        token: u32,
    ) -> Values {
        // Those that change how a text is written, which makes no difference.
        const SAME: &[&str] = &[
            "strtolower",
            "strtoupper",
            "trim",
            "ucfirst",
            "strval",
            "mb_strtolower",
            "mb_strtoupper",
            "lc",
            "uc",
            "tostring",
            "string",
            "array_keys",
            // `URI("https://…")`
            "uri",
        ];
        const SAME_METHODS: &[&str] = &[
            "downcase", "upcase", "to_s", "to_sym", "to_str", "freeze", "dup", "strip", "lower",
            "upper", "value",
        ];
        let small = name.to_ascii_lowercase();
        if let Some(api) = self.generator(callee, class, &small, token) {
            return Values::one(Value::Random(api, token, false));
        }
        if self.language == Language::Ruby {
            if let Some(class) = self.named(callee, class, name, arguments, depth) {
                return class;
            }
        }
        if class == Some("") {
            if self.by_name.contains_key(name.as_bytes()) {
                return self.result(name.as_bytes(), depth);
            }
            if self.language == Language::Php
                && self.php_global(token)
                && !callee.open
                && callee.known.len() == 1
                && matches!(callee.known.first(), Some(Value::Name(_) | Value::Text(_)))
            {
                if let Some(at) = php_generator_argument(&small) {
                    if let Some(&(from, to)) = arguments.get(at) {
                        let values = self.value(from, to, depth);
                        if values.generator_part().source().is_some()
                            && arguments.iter().enumerate().all(|(index, &(from, to))| {
                                index == at
                                    || self.value(from, to, depth).generator_part()
                                        == GeneratorPart::Fixed
                            })
                        {
                            return values;
                        }
                    }
                }
            }
            if let ([(from, to)], true) = (arguments, SAME.contains(&&*small)) {
                return self.value(*from, *to, depth);
            }
            let is_module = self.language == Language::Lua && name == "require";
            if let ([(from, to)], true) = (arguments, is_module) {
                let mut values = self.value(*from, *to, depth);
                values.known = values
                    .known
                    .into_iter()
                    .map(|value| match value {
                        Value::Text(name) => Value::Name(name),
                        value => value,
                    })
                    .collect();
                return values;
            }
            return Values::open();
        }
        let Some(class) = class else {
            const TO_S: [u8; 4] = turned(b"to_s");
            const RJUST: [u8; 5] = turned(b"rjust");
            if self.language == Language::Ruby
                && (name.as_bytes() == mark(&TO_S) || name.as_bytes() == mark(&RJUST))
                && callee.generator_part().source().is_some()
                && arguments.iter().all(|&(from, to)| {
                    self.value(from, to, depth).generator_part() == GeneratorPart::Fixed
                })
            {
                return callee.clone();
            }
            if arguments.is_empty() && SAME_METHODS.contains(&&*small) {
                return callee.clone();
            }
            return Values::open();
        };
        // `string.lower(a)`
        if let ("string", [(from, to)], true) = (class, arguments, SAME_METHODS.contains(&&*small))
        {
            return self.value(*from, *to, depth);
        }
        // `URI.parse("https://…")`
        if let ("URI" | "Addressable::URI", [(from, to), ..], "parse" | "join") =
            (class, arguments, &*small)
        {
            return self.value(*from, *to, depth);
        }
        let is_here = self.shape.has_class(self.language, class);
        if is_here && self.by_name.contains_key(name.as_bytes()) {
            return self.result(name.as_bytes(), depth);
        }
        if small == "new" && self.language != Language::Php {
            return Values::one(self.object(class, arguments, depth));
        }
        if (self.is_library)(self.language, class) {
            // `digest.update(a)` is still the same.
            let same = callee
                .known
                .iter()
                .find(|value| matches!(value, Value::Made(..)));
            let same = same.filter(|_| callee.known.len() == 1).cloned();
            return Values::one(same.unwrap_or_else(|| Value::Object(class.to_owned())));
        }
        Values::open()
    }

    fn php_global(&self, token: u32) -> bool {
        let written = self.text(token);
        self.php_namespace(token).is_none_or(|block| {
            block.name.is_empty()
                || matches!(written.first(), Some(b'\\' | b'$'))
                || block
                    .functions
                    .contains_key(written.to_ascii_lowercase().as_slice())
        })
    }

    fn generator(
        &self,
        callee: &Values,
        class: Option<&str>,
        name: &str,
        token: u32,
    ) -> Option<&'static str> {
        if callee.open || callee.known.len() != 1 {
            return None;
        }
        let is_rand = name.as_bytes() == mark(&RAND);
        if !is_rand && self.language != Language::Php {
            return None;
        }
        match (self.language, class?, callee.known.first()?) {
            (Language::Php, "", Value::Name(_) | Value::Text(_)) => {
                let api = php_random(name)?;
                self.php_global(token).then_some(api)
            }
            (Language::Ruby, "", Value::Name(_)) if is_rand && self.class(token).is_none() => {
                Some("Kernel.rand")
            }
            (Language::Ruby, class, Value::Name(_) | Value::Object(_)) if is_rand => {
                let mut around = self.class(token);
                while let Some(outer) = around {
                    if self.budget.spend(1).is_none()
                        || self
                            .shape
                            .has_class(Language::Ruby, &format!("{outer}::{class}"))
                    {
                        return None;
                    }
                    around = outer.rsplit_once("::").map(|(outer, _)| outer);
                }
                if self.shape.has_class(Language::Ruby, class) {
                    return None;
                }
                if class.as_bytes() == mark(&RANDOM) {
                    Some("Random.rand")
                } else if class.as_bytes() == mark(&KERNEL) {
                    Some("Kernel.rand")
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    /// The class of Ruby that a text names: `Object.const_get("Digest::MD5")` and
    /// `"Digest::MD5".constantize`.
    fn named(
        &self,
        callee: &Values,
        class: Option<&str>,
        name: &str,
        arguments: &[(u32, u32)],
        depth: usize,
    ) -> Option<Values> {
        let (texts, class) = match (name, arguments) {
            ("constantize" | "safe_constantize", []) => (callee.clone(), ""),
            ("const_get", [(from, to), ..]) => {
                let class = class.filter(|class| !matches!(*class, "Object" | "Kernel" | "Module"));
                (self.value(*from, *to, depth), class.unwrap_or_default())
            }
            _ => return None,
        };
        let names = texts.known.into_iter().filter_map(|value| match value {
            Value::Text(name) if name.contains(HOLE) => None,
            Value::Text(name) if class.is_empty() => {
                Some(Value::Name(name.trim_start_matches("::").to_owned()))
            }
            Value::Text(name) if class.len() < MAX_LONG => {
                Some(Value::Name(format!("{class}::{name}")))
            }
            _ => None,
        });
        let known: BTreeSet<_> = names.collect();
        Some(Values {
            open: texts.open || known.is_empty(),
            known,
            usual: false,
        })
    }

    /// What a class makes from these.
    fn object(&self, class: &str, arguments: &[(u32, u32)], depth: usize) -> Value {
        if (self.is_library)(self.language, class) {
            if let Some((from, to)) = arguments.first() {
                let given = self.value(*from, *to, depth);
                let only = given
                    .known
                    .first()
                    .filter(|_| given.known.len() == 1 && !given.open);
                match only {
                    Some(Value::Text(text)) => {
                        return Value::Made(class.to_owned(), text.clone());
                    }
                    Some(Value::Number(number)) => {
                        return Value::Made(class.to_owned(), number.to_string());
                    }
                    _ => {}
                }
            }
        }
        Value::Object(class.to_owned())
    }

    /// The texts and numbers that the file gives to constants, by whole names, so
    /// that other files can ask for them.
    pub fn constants(&self) -> Vec<(String, Values)> {
        let mut all = Vec::new();
        for ((of, name), sources) in &self.names {
            if *of != Of::Constant {
                continue;
            }
            for source in sources {
                let Source::Value(from, to) = *source else {
                    continue;
                };
                if from >= to || self.budget.spend(8).is_none() {
                    continue;
                }
                let name = String::from_utf8_lossy(name);
                let sign = match self.language {
                    Language::Lua => ".",
                    _ => "::",
                };
                let whole = match self.class(from) {
                    Some(class) => format!("{class}{sign}{name}"),
                    None => name.into_owned(),
                };
                all.push((whole, self.value_of(from, to)));
            }
        }
        all
    }

    /// A text with values in it.
    fn template(&self, open: u32, depth: usize) -> Values {
        let mut parts = Vec::new();
        let mut at = open + 1;
        while at < self.pair(open) {
            parts.push(match self.kind(at) {
                Some(Kind::Open) => self.value(at + 1, self.pair(at), depth),
                _ => self.value(at, at + 1, depth),
            });
            at = self.next(at);
        }
        if parts.is_empty() {
            return Values::one(Value::Text(String::new()));
        }
        joined(parts)
    }
}

/// Everything of Lua that has no `local` is also in `_G`.
fn inside_all(class: &str) -> &str {
    match class {
        "_G" => "",
        class => class.strip_prefix("_G.").unwrap_or(class),
    }
}

fn is_made(values: &Values) -> bool {
    let mut known = values.known.iter();
    known.any(|value| matches!(value, Value::Object(_) | Value::Made(..)))
}

/// All texts that these parts can make together.
fn joined(parts: Vec<Values>) -> Values {
    let mut all = BTreeSet::from([String::new()]);
    let mut generation = GeneratorPart::Fixed;
    for part in parts {
        generation = generation.with(part.generator_part());
        let mut texts: BTreeSet<String> = part
            .known
            .into_iter()
            .map(|value| match value {
                Value::Text(text) => text,
                Value::Number(number) => number.to_string(),
                _ => HOLE.to_string(),
            })
            .collect();
        if part.open || texts.is_empty() {
            texts.insert(HOLE.to_string());
        }
        // What can't be told apart any more is one that isn't known.
        if all.len() * texts.len() > MAX_VALUES {
            texts = [HOLE.to_string()].into();
        }
        all = all
            .iter()
            .flat_map(|start| texts.iter().map(move |text| format!("{start}{text}")))
            .filter(|text| text.len() <= MAX_LONG)
            .collect();
    }
    if let Some((api, call, returned)) = generation.source() {
        return Values::one(Value::Random(api, call, returned));
    }
    Values {
        open: all.is_empty(),
        known: all.into_iter().map(Value::Text).collect(),
        usual: false,
    }
}
