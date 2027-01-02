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
    /// A conditional Ruby assignment cannot establish a context after
    /// this branch ends or a sibling branch starts.
    pub ruby_assignment_ends: HashMap<u32, u32>,
    php_namespaces: Vec<PhpNamespace>,
    php_functions: HashSet<String>,
    /// The names of all classes, as they are compared.
    names: HashSet<String>,
    /// Modules that the file asks for, and where.
    pub modules: Vec<(u32, String)>,
}

pub(super) struct PhpNamespace {
    start: u32,
    end: u32,
    pub name: String,
    pub classes: HashMap<Vec<u8>, String>,
    pub functions: HashMap<Vec<u8>, String>,
    pub constants: HashMap<Vec<u8>, String>,
}

impl PhpNamespace {
    fn new(start: u32, end: u32, name: String) -> Self {
        Self {
            start,
            end,
            name,
            classes: HashMap::new(),
            functions: HashMap::new(),
            constants: HashMap::new(),
        }
    }

    pub fn qualify(&self, member: &str) -> String {
        if self.name.is_empty() {
            member.to_owned()
        } else {
            format!("{}\\{member}", self.name)
        }
    }
}

impl Shape<'_> {
    pub fn php_namespace(&self, token: u32) -> Option<&PhpNamespace> {
        let count = self
            .php_namespaces
            .partition_point(|block| block.start <= token);
        let block = self.php_namespaces.get(count.checked_sub(1)?)?;
        (token < block.end).then_some(block)
    }

    pub fn php_function(&self, name: &str) -> bool {
        self.php_functions.contains(&name.to_ascii_lowercase())
    }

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
    shape
        .php_namespaces
        .push(PhpNamespace::new(0, NONE, String::new()));
    let mut space = 0;
    for index in 0..program.count() {
        program.budget.spend(1)?;
        if program.kind(index) != Some(Kind::Name) || program.is_member(index) {
            continue;
        }
        if index >= shape.php_namespaces[space].end {
            space = 0;
        }
        let class = around.at(index).map(str::to_owned);
        let inside = |name: &str| shape.php_namespaces[space].qualify(name);
        match &*program.text(index).to_ascii_lowercase() {
            b"namespace" => {
                let has_name = program.kind(index + 1) == Some(Kind::Name);
                let after = index + 1 + u32::from(has_name);
                let end = match program.text(after) {
                    b"{" => program.pair(after),
                    b";" if has_name => NONE,
                    _ => continue,
                };
                let name = if has_name {
                    text(program.text(index + 1))
                } else {
                    String::new()
                };
                program.budget.spend(64 + name.len())?;
                space = shape.php_namespaces.len();
                shape
                    .php_namespaces
                    .push(PhpNamespace::new(index, end, name));
            }
            b"use" if class.is_none() && program.text(index.wrapping_sub(1)) != b")" => {
                imports(program, index + 1, &mut shape.php_namespaces[space])?;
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
                if class.is_none() && !full.is_empty() {
                    program.budget.spend(32 + full.len())?;
                    shape.php_functions.insert(full.to_ascii_lowercase());
                }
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

#[derive(Clone, Copy)]
enum ImportKind {
    Class,
    Function,
    Constant,
}

impl ImportKind {
    fn at(program: &Program, token: u32) -> Option<Self> {
        let word = program.text(token);
        if word.eq_ignore_ascii_case(b"function") {
            Some(Self::Function)
        } else if word.eq_ignore_ascii_case(b"const") {
            Some(Self::Constant)
        } else {
            None
        }
    }
}

/// `use A\B;`, `use function a\b;` and mixed groups.
fn imports(program: &Program, start: u32, block: &mut PhpNamespace) -> Option<()> {
    let (group, mut at) =
        ImportKind::at(program, start).map_or((None, start), |kind| (Some(kind), start + 1));
    let mut prefix = String::new();
    while program.kind(at) == Some(Kind::Name) {
        let given = ImportKind::at(program, at).filter(|_| !prefix.is_empty() && group.is_none());
        let kind = group.or(given).unwrap_or(ImportKind::Class);
        at += u32::from(given.is_some());
        let name = short(&format!("{prefix}{}", text(program.text(at))));
        program.budget.spend(32 + name.len())?;
        if program.text(at + 1) == b"\\" && program.is_open(at + 2, b"{") && prefix.is_empty() {
            prefix = format!("{name}\\");
            at += 3;
            continue;
        }
        let name = name.trim_start_matches('\\').to_owned();
        let mut alias = name.rsplit('\\').next().unwrap_or(&name).to_owned();
        at += 1;
        if program.text(at).eq_ignore_ascii_case(b"as") {
            alias = text(program.text(at + 1));
            at += 2;
        }
        program.budget.spend(32 + alias.len())?;
        let imports = match kind {
            ImportKind::Class => &mut block.classes,
            ImportKind::Function => &mut block.functions,
            ImportKind::Constant => &mut block.constants,
        };
        if !matches!(kind, ImportKind::Constant) {
            alias.make_ascii_lowercase();
        }
        imports.entry(alias.into_bytes()).or_insert(name);
        if program.text(at) != b"," {
            break;
        }
        at += 1;
    }
    Some(())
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
    let mut conditional = Vec::new();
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
        if matches!(
            word,
            b"else" | b"elsif" | b"when" | b"rescue" | b"ensure" | b"end"
        ) {
            while let Some((_, assignment)) =
                conditional.pop_if(|(depth, _)| *depth == blocks.len())
            {
                program.budget.spend(1)?;
                shape.ruby_assignment_ends.insert(assignment, index);
            }
        }
        if matches!(blocks.last(), Some(Block::Other | Block::Loop(_)))
            && program.text(index + 1) == b"="
            && matches!(program.text(index + 2), b"OpenSSL" | b"::")
        {
            program.budget.spend(32)?;
            conditional.push((blocks.len(), index));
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
