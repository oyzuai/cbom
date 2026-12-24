//! What the names in a JavaScript file stand for. Nothing is run: a name has
//! every value that the file gives it somewhere, and is *open* when it can have
//! another that isn't in the file.

use super::tokens::{is_before_value, unescaped, Dialect, Kind, Token};
use crate::Budget;
use std::{
    cell::{Cell, RefCell},
    collections::{BTreeSet, HashMap, HashSet},
    rc::Rc,
};

/// What an expression can be, as far as it matters here.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub(super) enum Value {
    /// With [`HOLE`] for each part that isn't known.
    Text(String),
    Number(i64),
    Null,
    /// Something of a module: its name, and the names that lead to the thing.
    Module(Rc<str>, Vec<Rc<str>>),
    /// These begin at that token.
    Object(u32),
    Array(u32),
    Function(u32),
    /// The object that the code belongs to, or a class of the file.
    Own,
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

    pub fn modules(&self) -> impl Iterator<Item = (&Rc<str>, &Vec<Rc<str>>)> {
        self.known.iter().filter_map(|value| match value {
            Value::Module(name, path) => Some((name, path)),
            _ => None,
        })
    }
}

/// How many values of one name are told apart.
const MAX_VALUES: usize = 64;
/// How deep expressions, and names that stand for others, are followed.
const MAX_DEPTH: usize = 40;
const MAX_NAMES: usize = 1_000_000;
/// The longest text that could be the name of anything.
const MAX_TEXT: u32 = 300;
const NONE: u32 = u32::MAX;
/// The longest value, in tokens, that only gives a module another name.
const MAX_ALIAS: u32 = 40;

enum Known {
    /// It is being told, as the so many-th at once.
    Asked(u32),
    Told(Rc<Values>),
}

/// The names that show that something could be cryptography.
#[derive(Clone, Copy)]
pub(super) struct Marks {
    pub is_module: fn(&str) -> bool,
    pub is_member: fn(&[u8]) -> bool,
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
    Parameter(u32, u32),
    /// The text that names it. The path says which part.
    Import(u32),
    Function,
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
    /// By the scope too, which is [`NONE`] for `x` in `this.x = value`.
    by_name: HashMap<(u32, &'a [u8]), u32>,
    /// The parts of a bundle that only stand for a module.
    modules: HashMap<Vec<u8>, Rc<str>>,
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
            modules: HashMap::new(),
            uses: HashMap::new(),
            reference_at: HashMap::new(),
            known: RefCell::default(),
            asked: Cell::new(0),
            circle: Cell::new(NONE),
            hot: HashSet::new(),
            helper: None,
        };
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
        program.helper = program.find_helper();
        program.find_hot();
        (!budget.is_spent()).then_some(program)
    }

    pub fn count(&self) -> u32 {
        self.tokens.len() as u32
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
        self.tokens[index as usize].start as usize
    }

    fn pair(&self, index: u32) -> u32 {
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

    fn declare(&mut self, scope: u32, name: &'a [u8], source: Option<Source<'a>>) -> Option<()> {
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

    fn field(&mut self, name: u32, (start, end): (u32, u32)) -> Option<()> {
        let source = Source {
            base: Base::Value(start, end),
            path: Vec::new(),
            default: None,
        };
        self.declare(NONE, self.text(name), Some(source))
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
            return self.declare(scope, self.text(start), Some(source));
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
            if self.kind(index) != Some(Kind::Name) {
                continue;
            }
            if self.is_member(index) {
                let is_own = index >= 2 && {
                    let of = self.text(index - 2);
                    matches!(of, b"this" | b"_this" | b"self" | b"that" | b"exports")
                };
                if is_own && self.text(index + 1) == b"=" {
                    let value = (index + 2, self.value_end(index + 2));
                    self.field(index, value)?;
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
                    self.declare(scope, self.text(index + 1), Some(source))?;
                }
                b"import" => self.imports(index, scope)?,
                _ => self.assignment(index, scope)?,
            }
        }
        Some(())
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
                base: Base::Function,
                path: Vec::new(),
                default: None,
            };
            self.declared.insert(name);
            self.declare(scope, self.text(name), Some(source))?;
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
                self.declare(scope, self.text(pattern.0), None)?;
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
            self.declare(scope, self.text(name), Some(source))?;
            at = name + 1;
        }
        Some(())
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
                let value = (at + 1, self.value_end(at + 1));
                self.field(index, value)?;
            }
            return Some(());
        }
        // Its declaration has told that already.
        if self.declared.contains(&index) {
            return Some(());
        }
        let base = match sign {
            b"=" => Base::Value(index + 2, self.value_end(index + 2)),
            b"+=" | b"||=" | b"??=" | b"&&=" => Base::Open,
            _ => return Some(()),
        };
        // Names can be used before the line that declares them, but whoever does
        // that gives them no value there.
        if let Some(name) = self.resolve(index) {
            self.names[name as usize].push(Source {
                base,
                path: Vec::new(),
                default: None,
            });
        }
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
        if (self.marks.is_member)(text) {
            return true;
        }
        let mut at = first;
        while self.budget.spend(1).is_some() {
            let is_named = match self.text(at) {
                b"." | b"?." => {
                    at += 1;
                    (self.marks.is_member)(self.text(at))
                }
                b"[" => (self.marks.is_member)(self.member_name(at + 1)),
                b"(" | b"!" => false,
                _ => return false,
            };
            if is_named {
                return true;
            }
            at = self.next(at);
        }
        false
    }

    /// The name a token stands for, if the file declares it.
    fn resolve(&self, index: u32) -> Option<u32> {
        let text = self.text(index);
        let mut scope = self.scope_of[index as usize];
        while scope != NONE {
            self.budget.spend(1)?;
            if let Some(name) = self.by_name.get(&(scope, text)) {
                return Some(*name);
            }
            scope = self.scopes[scope as usize].parent;
        }
        None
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

    /// The function around a token, by a name that says something.
    pub fn caller(&self, index: u32) -> Option<String> {
        let mut scope = self.scope_of[index as usize];
        while scope != NONE && scope != 0 {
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
                if is_name && name.len() > 2 && !is_control(name) {
                    return Some(String::from_utf8_lossy(name).into_owned());
                }
            }
            scope = of.parent;
        }
        None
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
        for source in sources {
            if self.budget.spend(8).is_none() {
                values.open = true;
                break;
            }
            values.add(self.source(source, name, depth));
        }
        self.asked.set(place);
        // What was told inside of a circle can lack what the rest of it adds.
        if self.circle.get() < place {
            values.open = true;
        } else {
            self.circle.set(NONE);
        }
        values.open |= values.known.is_empty();
        let told = Known::Told(Rc::new(values.clone()));
        self.known.borrow_mut().insert(name, told);
        values
    }

    fn source(&self, source: &Source, name: u32, depth: usize) -> Values {
        let mut values = match source.base {
            Base::Value(start, end) => self.value(start, end, depth),
            Base::Import(text) => match self.decoded(self.quoted(text)) {
                Some(name) => Values::one(Value::Module(module(&name), Vec::new())),
                None => Values::open(),
            },
            Base::Function => Values::one(Value::Function(name)),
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

    /// What a function is given for a parameter, where the file has all calls.
    fn given(&self, function: u32, index: u32, depth: usize) -> Values {
        let of = &self.functions[function as usize];
        // It belongs to the name it is declared with, or that it is assigned to.
        let start = of.parameters.0;
        let name = match of.name {
            Some(name) => Some(name),
            None => {
                let mut begins = start.saturating_sub(u32::from(self.before(start) == b"("));
                while matches!(self.before(begins), b"async" | b"function" | b"*") {
                    begins -= 1;
                }
                let before = begins.saturating_sub(1);
                (before > 0 && self.text(before) == b"=" && !self.is_member(before - 1))
                    .then(|| before - 1)
            }
        };
        let Some(name) = name.filter(|name| self.kind(*name) == Some(Kind::Name)) else {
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
        let mut values = Values::default();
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
        let (mut comma, mut choice, mut either, mut both) = (None, None, None, None);
        let (mut assigned, mut plus, mut other) = (None, Vec::new(), false);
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
            return self.value(sign + 1, end, depth);
        }
        if other {
            return Values::open();
        }
        if !plus.is_empty() {
            let mut parts = Vec::new();
            let mut from = start;
            for sign in plus.into_iter().chain([end]) {
                parts.push(self.value(from, sign, depth));
                from = sign + 1;
            }
            return joined(parts);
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
                Some(text) => Values::one(Value::Text(text)),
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
        let mut parts = Vec::new();
        let mut at = start + 1;
        while at < end {
            parts.push(match self.kind(at) {
                Some(Kind::Chunk) => match self.decoded(self.text(at)) {
                    Some(text) => Values::one(Value::Text(text)),
                    None => Values::open(),
                },
                _ => self.value(at + 1, self.pair(at), depth),
            });
            at = self.next(at);
        }
        if parts.is_empty() {
            return Values::one(Value::Text(String::new()));
        }
        joined(parts)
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
        if start == last && is_asking(name) {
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
                Value::Object(open) => match self.property(*open, name) {
                    (Some((start, end)), others) => {
                        let mut found = self.value(start, end, depth);
                        found.open |= others;
                        found
                    }
                    (None, _) => self.guess(name),
                },
                Value::Own => match self.by_name.get(&(NONE, name)) {
                    Some(name) => self.name(*name, depth),
                    None => self.guess(name),
                },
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
                    match parts.get(index) {
                        Some((start, end)) => self.value(*start, *end, depth),
                        None => Values::open(),
                    }
                }
                _ => Values::open(),
            });
        }
        out
    }

    /// `values[inside]`
    fn chosen(&self, values: &Values, inside: &Values, depth: usize) -> Values {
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

    /// Where the value of a property is, and whether something else that isn't
    /// known can take its place.
    pub fn property(&self, open: u32, name: &[u8]) -> (Option<(u32, u32)>, bool) {
        let (mut found, mut others) = (None, false);
        for (start, end) in self.parts(open + 1, self.pair(open)) {
            if self.text(start) == b"..." || self.is_open(start, b"[") {
                others = true;
            } else if self.member_name(start) == name {
                found = Some(if self.text(start + 1) == b":" {
                    (start + 2, end)
                } else {
                    (start, end)
                });
                others = false;
            }
        }
        (found, others)
    }
}

/// Texts one after another, in each way they can be.
fn joined(parts: Vec<Values>) -> Values {
    let mut all = vec![String::new()];
    let mut open = false;
    for part in parts {
        let mut ends: Vec<String> = Vec::new();
        for value in part.known {
            ends.push(match value {
                Value::Text(text) => text,
                Value::Number(number) => number.to_string(),
                _ => HOLE.to_string(),
            });
        }
        if part.open {
            ends.push(HOLE.to_string());
        }
        let starts = all.iter();
        let next: Vec<_> = starts
            .flat_map(|start| ends.iter().map(move |end| format!("{start}{end}")))
            .filter(|text| text.len() <= MAX_TEXT as usize)
            .take(MAX_VALUES + 1)
            .collect();
        if next.len() > MAX_VALUES || next.is_empty() {
            open = true;
        }
        all = next;
        all.truncate(MAX_VALUES);
    }
    Values {
        open: open || all.is_empty(),
        known: all.into_iter().map(Value::Text).collect(),
    }
}

/// The name of a module without what makes no difference.
fn module(name: &str) -> Rc<str> {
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
