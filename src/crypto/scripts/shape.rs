//! Where the functions and classes of a script are.

use super::{
    code::{Kind, NONE},
    program::Program,
    Language,
};
use crate::shortened;
use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
};

pub(super) struct Function<'a> {
    /// What it is called in a list of callers. Empty if it has no name.
    pub full: String,
    pub name: &'a [u8],
    /// Between the brackets.
    pub parameters: (u32, u32),
    pub start: u32,
    pub body: (u32, u32),
    /// The function around it, if any.
    pub parent: u32,
    /// Only this file can call it.
    pub is_private: bool,
    /// Nobody can put another in its place.
    pub is_final: bool,
}

impl Function<'_> {
    /// Its end can be among what was taken for its parameters.
    fn ends(&mut self, index: u32) {
        self.body.1 = index.max(self.body.0);
    }
}

/// A class, module or package, and the tokens it is made of.
pub(super) struct Class {
    pub full: String,
    pub start: u32,
    pub end: u32,
}

#[derive(Default)]
pub(super) struct Shape<'a> {
    pub functions: Vec<Function<'a>>,
    pub classes: Vec<Class>,
    /// Names of PHP that stand for others, in small letters.
    pub imports: HashMap<Vec<u8>, String>,
    /// The same for functions, which can have the names of classes.
    pub functions_imported: HashMap<Vec<u8>, String>,
    /// Imported names that can hide an OpenSSL built-in, by namespace block.
    pub openssl_imports: HashMap<Option<u32>, HashSet<Vec<u8>>>,
    /// Where each namespace of PHP begins.
    pub namespaces: Vec<(u32, String)>,
    /// The names of all classes, as they are compared.
    names: HashSet<String>,
    /// Modules that the file asks for, and where.
    pub modules: Vec<(u32, String)>,
}

impl Shape<'_> {
    /// Whether the file has a class by this whole name.
    pub fn has_class(&self, language: Language, name: &str) -> bool {
        self.names.contains(&*compared(language, name))
    }
}

/// PHP makes no difference between capital and small letters.
fn compared(language: Language, name: &str) -> Cow<'_, str> {
    match language {
        Language::Php => Cow::Owned(name.to_ascii_lowercase()),
        _ => Cow::Borrowed(name),
    }
}

/// Longer than any real name. What is in a class has the name of it too.
const MAX_LONG: usize = 1_000;

fn text(bytes: &[u8]) -> String {
    short(&String::from_utf8_lossy(bytes))
}

fn short(name: &str) -> String {
    shortened(name, MAX_LONG).into_owned()
}

/// `None` when it takes too much work.
pub(super) fn find<'a>(program: &Program<'a>) -> Option<Shape<'a>> {
    let mut shape = Shape::default();
    match program.language {
        Language::Php => php(program, &mut shape)?,
        Language::Perl => perl(program, &mut shape)?,
        // Without words that fit together all is one piece, and only the names
        // of callers are lost.
        Language::Ruby => {
            if ruby(program, &mut shape)?.is_none() {
                shape = Shape {
                    modules: shape.modules,
                    ..Shape::default()
                };
            }
        }
        Language::Lua => {
            if lua(program, &mut shape)?.is_none() {
                shape = Shape::default();
            }
        }
    }
    let mut order = std::mem::take(&mut shape.functions);
    order.sort_by_key(|function| (function.start, std::cmp::Reverse(function.body.1)));
    let mut inside: Vec<(u32, u32)> = Vec::new();
    for (index, function) in order.iter_mut().enumerate() {
        while inside.last().is_some_and(|(_, end)| *end <= function.start) {
            inside.pop();
        }
        function.parent = inside.last().map_or(NONE, |(of, _)| *of);
        inside.push((index as u32, function.body.1));
    }
    shape.functions = order;
    let names = shape.classes.iter();
    let names = names.map(|class| compared(program.language, &class.full).into_owned());
    shape.names = names.collect();
    Some(shape)
}

/// The classes around the token that is looked at, from the outside in.
struct Around(Vec<(String, u32)>);

impl Around {
    fn at(&mut self, index: u32) -> Option<&str> {
        while self.0.last().is_some_and(|(_, end)| *end <= index) {
            self.0.pop();
        }
        self.0.last().map(|(name, _)| &**name)
    }
}

fn php<'a>(program: &Program<'a>, shape: &mut Shape<'a>) -> Option<()> {
    let mut around = Around(Vec::new());
    let mut space = String::new();
    for index in 0..program.count() {
        program.budget.spend(1)?;
        if program.kind(index) != Some(Kind::Name) || program.is_member(index) {
            continue;
        }
        let class = around.at(index).map(str::to_owned);
        let inside = |name: &str| match &*space {
            "" => name.to_owned(),
            space => format!("{space}\\{name}"),
        };
        match &*program.text(index).to_ascii_lowercase() {
            b"namespace" => {
                space = match program.kind(index + 1) {
                    Some(Kind::Name) => text(program.text(index + 1)),
                    _ => String::new(),
                };
                shape.namespaces.push((index, space.clone()));
            }
            b"use" if class.is_none() && program.text(index.wrapping_sub(1)) != b")" => {
                openssl_imports(program, index + 1, shape);
                imports(program, index + 1, shape)?;
            }
            b"class" | b"interface" | b"trait" | b"enum" => {
                let has_name = program.kind(index + 1) == Some(Kind::Name)
                    && !matches!(program.text(index + 1), b"extends" | b"implements");
                let Some(open) = program.find_open(index + 1, b"{", 400) else {
                    continue;
                };
                let name = if has_name {
                    inside(&text(program.text(index + 1)))
                } else {
                    class.unwrap_or_default()
                };
                let end = program.pair(open);
                around.0.push((name.clone(), end));
                shape.classes.push(Class {
                    full: name,
                    start: open,
                    end,
                });
            }
            b"fn" if program.is_open(index + 1, b"(") => {
                let close = program.pair(index + 1);
                let Some(arrow) = program.find_sign(close, close + 40, b"=>") else {
                    continue;
                };
                shape.functions.push(Function {
                    full: String::new(),
                    name: b"",
                    parameters: (index + 2, close),
                    start: index,
                    body: (arrow + 1, program.value_end(arrow + 1)),
                    parent: NONE,
                    is_private: false,
                    is_final: true,
                });
            }
            b"function" => {
                let at = index + 1 + u32::from(program.text(index + 1) == b"&");
                let name = match program.kind(at) {
                    Some(Kind::Name) => program.text(at),
                    _ => b"",
                };
                let open = at + u32::from(!name.is_empty());
                if !program.is_open(open, b"(") {
                    continue;
                }
                let close = program.pair(open);
                let Some(body) = program.find_open(close + 1, b"{", 80) else {
                    continue;
                };
                let (mut is_private, mut is_final) = (false, class.is_none());
                let mut before = index;
                while let Some(at) = before.checked_sub(1).filter(|_| index - before < 5) {
                    before = at;
                    match &*program.text(at).to_ascii_lowercase() {
                        b"private" => {
                            is_private = true;
                            is_final = true;
                        }
                        b"final" => is_final = true,
                        b"static" | b"public" | b"protected" | b"abstract" => {}
                        _ => break,
                    }
                }
                let full = match (&class, name) {
                    (_, b"") => String::new(),
                    (Some(class), name) => format!("{class}::{}", text(name)),
                    (None, name) => inside(&text(name)),
                };
                shape.functions.push(Function {
                    full,
                    name,
                    parameters: (open + 1, close),
                    start: index,
                    body: (body, program.pair(body) + 1),
                    parent: NONE,
                    is_private,
                    is_final,
                });
            }
            _ => {}
        }
    }
    Some(())
}

/// `use A\B;`, `use A\B as C;`, `use A\{B, C as D};`, `use function a\b;`
fn imports(program: &Program, start: u32, shape: &mut Shape) -> Option<()> {
    let mut at = start;
    let mut is_function = program.text(at) == b"function";
    if matches!(program.text(at), b"function" | b"const") {
        at += 1;
    }
    let all_functions = is_function;
    let mut before = String::new();
    while program.kind(at) == Some(Kind::Name) {
        program.budget.spend(1)?;
        let name = short(&format!("{before}{}", text(program.text(at))));
        // `A\` before a bracket ends with a sign of its own.
        if program.text(at + 1) == b"\\" && program.is_open(at + 2, b"{") {
            before = format!("{name}\\");
            at += 3;
            is_function = all_functions || program.text(at) == b"function";
            at += u32::from(matches!(program.text(at), b"function" | b"const"));
            continue;
        }
        let name = name.trim_start_matches('\\').to_owned();
        let mut short = name.rsplit('\\').next().unwrap_or(&name).to_owned();
        at += 1;
        if program.text(at).eq_ignore_ascii_case(b"as") {
            short = text(program.text(at + 1));
            at += 2;
        }
        let short = short.to_ascii_lowercase().into_bytes();
        let all = match is_function {
            true => &mut shape.functions_imported,
            false => &mut shape.imports,
        };
        all.entry(short).or_insert(name);
        if program.text(at) != b"," {
            break;
        }
        at += 1;
        is_function = all_functions || program.text(at) == b"function";
        at += u32::from(is_function && !all_functions);
    }
    Some(())
}

/// Only same-block function and constant imports can hide these OpenSSL names.
fn openssl_imports(program: &Program, start: u32, shape: &mut Shape) {
    let kind_at = |at| {
        let word = program.text(at);
        (word.eq_ignore_ascii_case(b"const") || word.eq_ignore_ascii_case(b"function"))
            .then_some(word)
    };
    let outer = kind_at(start);
    let first = start + u32::from(outer.is_some());
    if program.kind(first) != Some(Kind::Name) {
        return;
    }
    let open = first + 2;
    let grouped = program.text(first + 1) == b"\\" && program.is_open(open, b"{");
    let namespace = shape.namespaces.last().map(|(token, _)| *token);
    let mut record = |from: u32, to: u32| {
        let inner = kind_at(from);
        let Some(kind) = inner.or(outer) else {
            return;
        };
        let name = from + u32::from(inner.is_some());
        let target = program.text(name);
        let unqualified = target.strip_prefix(b"\\").unwrap_or(target);
        let alias = match to.checked_sub(name) {
            Some(1) => unqualified.rsplit(|&byte| byte == b'\\').next(),
            Some(3) if program.text(name + 1).eq_ignore_ascii_case(b"as") => {
                Some(program.text(name + 2))
            }
            _ => None,
        };
        let Some(alias) = alias else { return };
        if kind.eq_ignore_ascii_case(b"const")
            && alias.starts_with(b"OPENSSL_KEYTYPE_")
            && alias.len() <= b"OPENSSL_KEYTYPE_X25519".len()
            && (grouped || alias != unqualified)
        {
            shape
                .openssl_imports
                .entry(namespace)
                .or_default()
                .insert(alias.to_vec());
        } else if kind.eq_ignore_ascii_case(b"function")
            && alias.eq_ignore_ascii_case(b"openssl_pkey_new")
            && (grouped || !alias.eq_ignore_ascii_case(unqualified))
        {
            shape
                .openssl_imports
                .entry(namespace)
                .or_default()
                .insert(alias.to_ascii_lowercase());
        }
    };
    if grouped {
        for (from, to) in program.parts(open + 1, program.pair(open)) {
            record(from, to);
        }
    } else if outer.is_some() {
        let mut from = first;
        while program.kind(from) == Some(Kind::Name) {
            let to = program.value_end(from);
            record(from, to);
            if program.text(to) != b"," || program.budget.is_spent() {
                break;
            }
            from = to + 1;
        }
    }
}

fn perl<'a>(program: &Program<'a>, shape: &mut Shape<'a>) -> Option<()> {
    let mut package = "main".to_owned();
    for index in 0..program.count() {
        program.budget.spend(1)?;
        if program.kind(index) != Some(Kind::Name) || program.is_member(index) {
            continue;
        }
        let next = program.text(index + 1);
        let is_name = program.kind(index + 1) == Some(Kind::Name);
        match program.text(index) {
            b"package" if is_name => {
                package = text(next);
                let last = shape.classes.last_mut();
                if let Some(last) = last.filter(|last| last.end == NONE) {
                    last.end = index;
                }
                shape.classes.push(Class {
                    full: package.clone(),
                    start: index,
                    end: NONE,
                });
            }
            b"use" | b"require" if is_name => shape.modules.push((index, text(next))),
            b"sub" => {
                let name: &[u8] = if is_name { next } else { b"" };
                let mut open = index + 1 + u32::from(is_name);
                let mut parameters = (open, open);
                if program.is_open(open, b"(") {
                    parameters = (open + 1, program.pair(open));
                    open = program.pair(open) + 1;
                }
                let Some(body) = program.find_open(open, b"{", 40) else {
                    continue;
                };
                let full = match name {
                    b"" => String::new(),
                    name => format!("{package}::{}", text(name)),
                };
                shape.functions.push(Function {
                    full,
                    name,
                    parameters,
                    start: index,
                    body: (body, program.pair(body) + 1),
                    parent: NONE,
                    is_private: false,
                    is_final: true,
                });
            }
            _ => {}
        }
    }
    Some(())
}

/// What a word of Ruby or Lua began, until its `end`.
enum Block {
    Other,
    /// `while a do`, and whether its `do` can still come.
    Loop(bool),
    Class(usize),
    Function(usize),
    /// Lua's `repeat`, which ends with `until`.
    Repeat,
}

fn ruby<'a>(program: &Program<'a>, shape: &mut Shape<'a>) -> Option<Option<()>> {
    let mut blocks: Vec<Block> = Vec::new();
    // Behind the word `private`, by the class it is in.
    let mut private_from = NONE;
    for index in 0..program.count() {
        program.budget.spend(1)?;
        if program.kind(index) == Some(Kind::End) || program.text(index) == b";" {
            if let Some(Block::Loop(waits)) = blocks.last_mut() {
                *waits = false;
            }
            continue;
        }
        let word = program.text(index);
        let is_word = program.kind(index) == Some(Kind::Name)
            && !program.is_member(index)
            && program.before(index) != b"def"
            && !(program.text(index + 1) == b":" && !program.is_spaced(index + 1));
        if !is_word {
            continue;
        }
        let begins = !program.ends_value(index.wrapping_sub(1));
        match word {
            b"class" | b"module" => {
                let mut at = index + 1;
                at += u32::from(program.text(at) == b"::");
                let own = open_class(&blocks, shape);
                let mut full = own.map(|class| class.full.clone()).unwrap_or_default();
                while program.kind(at) == Some(Kind::Name) {
                    if !full.is_empty() {
                        full.push_str("::");
                    }
                    full.push_str(&text(program.text(at)));
                    full = short(&full);
                    if program.text(at + 1) != b"::" {
                        break;
                    }
                    at += 2;
                    program.budget.spend(1)?;
                }
                blocks.push(Block::Class(shape.classes.len()));
                shape.classes.push(Class {
                    full,
                    start: index,
                    end: NONE,
                });
                private_from = NONE;
            }
            b"private" => match program.kind(index + 1) {
                None | Some(Kind::End) => private_from = index,
                _ => {}
            },
            b"public" | b"protected" => private_from = NONE,
            b"require" | b"include" | b"extend" => {
                let at = index + 1 + u32::from(program.is_open(index + 1, b"("));
                if let Some(name) = program.fixed(at) {
                    shape.modules.push((index, name.to_owned()));
                } else if program.kind(at) == Some(Kind::Name) {
                    let mut name = text(program.text(at));
                    let mut at = at;
                    while program.text(at + 1) == b"::" && program.kind(at + 2) == Some(Kind::Name)
                    {
                        program.budget.spend(1)?;
                        at += 2;
                        name = short(&format!("{name}::{}", text(program.text(at))));
                    }
                    shape.modules.push((index, name));
                }
            }
            b"def" => {
                let mut at = index + 1;
                if program.text(at + 1) == b"." {
                    at += 2;
                }
                let name = program.text(at);
                let mut after = at + 1;
                let mut parameters = (after, after);
                if program.is_open(after, b"(") {
                    parameters = (after + 1, program.pair(after));
                    after = program.pair(after) + 1;
                } else if program.text(after) != b"=" {
                    while !matches!(program.kind(after), None | Some(Kind::End))
                        && program.text(after) != b";"
                    {
                        program.budget.spend(1)?;
                        after = program.next(after);
                    }
                    parameters.1 = after;
                }
                let class = open_class(&blocks, shape);
                let class = class.map(|class| &*class.full).unwrap_or_default();
                let full = match class {
                    "" => text(name),
                    class => format!("{class}#{}", text(name)),
                };
                let is_private = private_from != NONE || program.before(index) == b"private";
                let is_short = program.text(after) == b"=";
                let end = if is_short {
                    program.value_end(after + 1)
                } else {
                    NONE
                };
                let body = after + u32::from(is_short);
                if !is_short {
                    blocks.push(Block::Function(shape.functions.len()));
                }
                shape.functions.push(Function {
                    full,
                    name,
                    parameters,
                    start: index,
                    body: (body, end),
                    parent: NONE,
                    is_private,
                    is_final: is_private,
                });
            }
            b"begin" | b"case" => blocks.push(Block::Other),
            b"if" | b"unless" if begins => blocks.push(Block::Other),
            b"while" | b"until" | b"for" if begins => blocks.push(Block::Loop(true)),
            b"do" => match blocks.last_mut() {
                Some(Block::Loop(waits @ true)) => *waits = false,
                _ => blocks.push(Block::Other),
            },
            b"end" => match blocks.pop() {
                Some(Block::Class(class)) => shape.classes[class].end = index,
                Some(Block::Function(function)) => shape.functions[function].ends(index),
                Some(_) => {}
                None => return Some(None),
            },
            _ => {}
        }
        if blocks.len() > 10_000 {
            return Some(None);
        }
    }
    Some(blocks.is_empty().then_some(()))
}

/// The class around what is read. Few blocks are inside each other.
fn open_class<'a>(blocks: &[Block], shape: &'a Shape) -> Option<&'a Class> {
    let mut blocks = blocks.iter().rev().take(1_000);
    blocks.find_map(|block| match block {
        Block::Class(class) => shape.classes.get(*class),
        _ => None,
    })
}

fn lua<'a>(program: &Program<'a>, shape: &mut Shape<'a>) -> Option<Option<()>> {
    let mut blocks: Vec<Block> = Vec::new();
    for index in 0..program.count() {
        program.budget.spend(1)?;
        if program.kind(index) != Some(Kind::Name) || program.is_member(index) {
            continue;
        }
        match program.text(index) {
            b"function" => {
                let mut at = index + 1;
                let mut full = String::new();
                let mut name: &[u8] = b"";
                while program.kind(at) == Some(Kind::Name) {
                    program.budget.spend(1)?;
                    name = program.text(at);
                    full.push_str(&text(name));
                    full = short(&full);
                    at += 1;
                    if matches!(program.text(at), b"." | b":") {
                        full.push('.');
                        at += 1;
                    }
                }
                let mut is_private = program.before(index) == b"local";
                // `M.name = function(…)`
                if name.is_empty() && program.before(index) == b"=" && index > 1 {
                    let first = program.chain_start(index - 2);
                    name = program.text(index - 2);
                    full = (first..index - 1)
                        .map(|at| text(program.text(at)))
                        .collect();
                    is_private = program.before(first) == b"local";
                }
                if !program.is_open(at, b"(") {
                    return Some(None);
                }
                let close = program.pair(at);
                blocks.push(Block::Function(shape.functions.len()));
                shape.functions.push(Function {
                    full,
                    name,
                    parameters: (at + 1, close),
                    start: index,
                    body: (close + 1, NONE),
                    parent: NONE,
                    is_private,
                    is_final: true,
                });
            }
            b"if" => blocks.push(Block::Other),
            b"while" | b"for" => blocks.push(Block::Loop(true)),
            b"do" => match blocks.last_mut() {
                Some(Block::Loop(waits @ true)) => *waits = false,
                _ => blocks.push(Block::Other),
            },
            b"repeat" => blocks.push(Block::Repeat),
            b"until" => match blocks.pop() {
                Some(Block::Repeat) => {}
                _ => return Some(None),
            },
            b"end" => match blocks.pop() {
                Some(Block::Function(function)) => shape.functions[function].ends(index),
                Some(Block::Repeat) | None => return Some(None),
                Some(_) => {}
            },
            _ => {}
        }
    }
    Some(blocks.is_empty().then_some(()))
}
