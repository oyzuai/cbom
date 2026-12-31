//! Java source (Java Language Specification, chapters 3 to 15), as far as it
//! matters for where texts go: what is declared, what is called with what, and
//! what every variable is set to. Types are only names here, and what they stand
//! for is told once all files are known.

use super::{
    checks::{self, Asked},
    names::choice,
    program::{Name, Program},
    HASHES,
};
use crate::{
    crypto::{
        checks::body::{self, Body, Piece, Pieces},
        marks::Table,
        name as short,
    },
    Budget, SPENT,
};
use std::collections::HashMap;

type Result<T> = std::result::Result<T, &'static str>;

pub(super) fn annotation_types<'a, T>(
    tokens: &[T],
    name: impl Fn(&T) -> Option<&'a str>,
    dot: impl Fn(&T) -> bool,
    marker: impl Fn(&T) -> bool,
    bracket: impl Fn(&T, u8) -> bool,
    budget: &Budget,
    mut found: impl FnMut(&str),
) -> Result<()> {
    budget.spend(tokens.len()).ok_or(SPENT)?;
    for (at, pair) in tokens.windows(2).enumerate() {
        if !marker(&pair[0]) || name(&pair[1]) != Some("class") || at == 0 {
            continue;
        }
        let mut end = at;
        while end >= 2 && bracket(&tokens[end - 2], b'[') && bracket(&tokens[end - 1], b']') {
            budget.spend(2).ok_or(SPENT)?;
            end -= 2;
        }
        let Some(mut start) = end.checked_sub(1) else {
            continue;
        };
        if name(&tokens[start]).is_none() {
            continue;
        }
        while start >= 2 && dot(&tokens[start - 1]) && name(&tokens[start - 2]).is_some() {
            start -= 2;
        }
        let words = tokens[start..end].iter().step_by(2).map(&name);
        let mut path = String::new();
        for word in words.flatten() {
            budget.spend(word.len() + 1).ok_or(SPENT)?;
            if !path.is_empty() {
                path.push('.');
            }
            path.push_str(word);
        }
        if !path.is_empty() {
            found(&path);
        }
    }
    Ok(())
}

const NOT_JAVA: &str = "could not be read as Java";
const TOO_DEEP: &str = "nests deeper than it is read";
/// Real code stays under fifty.
const MAX_DEPTH: usize = 150;
/// The largest files that people generate have a tenth of these.
const MAX_TOKENS: usize = 4 << 20;

#[derive(Clone, Copy, PartialEq, Debug)]
enum What<'a> {
    Name(&'a str),
    /// As it is written, without the quotes.
    Text(&'a str),
    Block(&'a str),
    Number(&'a str),
    /// One character that says something, or one of those below.
    Sign(u8),
    End,
}

/// `->`, `::`, `...`, `++` or `--`, `&&` or `||`, and all that compare.
const ARROW: u8 = b'A';
const HANDLE: u8 = b'H';
const DOTS: u8 = b'D';
const STEP: u8 = b'S';
const LOGIC: u8 = b'L';
const COMPARES: u8 = b'C';
const SHIFT_LEFT: u8 = b'I';
/// `+=`, and the others like it.
const ADDS: u8 = b'P';
const SETS: u8 = b'O';

#[derive(Clone, Copy)]
struct Token<'a> {
    what: What<'a>,
    line: u32,
}

fn tokens(text: &str) -> Result<Vec<Token<'_>>> {
    let bytes = text.as_bytes();
    let (mut at, mut line) = (0, 1_u32);
    let mut out = Vec::new();
    while let Some(byte) = bytes.get(at) {
        let start = at;
        let from = line;
        let rest = &bytes[at..];
        let what = match byte {
            byte if is_line_end(*byte, rest.get(1)) => {
                line += 1;
                at += 1;
                continue;
            }
            b' ' | b'\t' | b'\r' | 0x0c | 0x1a => {
                at += 1;
                continue;
            }
            b'/' if rest.starts_with(b"//") => {
                at += rest
                    .iter()
                    .position(|b| matches!(b, b'\n' | b'\r'))
                    .unwrap_or(rest.len());
                continue;
            }
            b'/' if rest.starts_with(b"/*") => {
                let end = text[at + 2..].find("*/").ok_or(NOT_JAVA)?;
                line += count_lines(&rest[..end + 2]);
                at += end + 4;
                continue;
            }
            b'"' if rest.starts_with(b"\"\"\"") => {
                at += 3;
                loop {
                    match bytes.get(at).ok_or(NOT_JAVA)? {
                        b'\\' => at += 2,
                        b'"' if bytes[at..].starts_with(b"\"\"\"") => break,
                        _ => at += 1,
                    }
                }
                line += count_lines(&bytes[start..at]);
                at += 3;
                What::Block(text.get(start + 3..at - 3).ok_or(NOT_JAVA)?)
            }
            b'"' | b'\'' => {
                at += 1;
                loop {
                    match bytes.get(at).ok_or(NOT_JAVA)? {
                        b'\\' => at += 2,
                        b'\n' | b'\r' => return Err(NOT_JAVA),
                        end if end == byte => break,
                        _ => at += 1,
                    }
                }
                at += 1;
                What::Text(text.get(start + 1..at - 1).ok_or(NOT_JAVA)?)
            }
            b'0'..=b'9' => {
                at += number(rest);
                What::Number(&text[start..at])
            }
            b'.' if rest.get(1).is_some_and(u8::is_ascii_digit) => {
                at += number(rest);
                What::Number(&text[start..at])
            }
            _ if is_name(*byte) => {
                at += rest.iter().position(|b| !is_name(*b)).unwrap_or(rest.len());
                What::Name(&text[start..at])
            }
            // Any character can be written as its number, also outside of texts.
            b'\\' => return Err("writes its code in a way that is not read"),
            _ => {
                let (length, sign) = sign(rest);
                at += length;
                What::Sign(sign)
            }
        };
        if out.len() >= MAX_TOKENS {
            return Err("has more code in it than is read of one file");
        }
        out.push(Token { what, line: from });
    }
    Ok(out)
}

fn is_name(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$') || byte >= 0x80
}

/// A line ends with `\n`, `\r\n` or `\r`, and what is behind that is no comment.
pub(super) fn is_line_end(byte: u8, next: Option<&u8>) -> bool {
    byte == b'\n' || byte == b'\r' && next != Some(&b'\n')
}

pub(super) fn count_lines(bytes: &[u8]) -> u32 {
    let behind = bytes.iter().skip(1).map(Some).chain([None]);
    let ends = bytes.iter().zip(behind);
    let count = ends.filter(|(byte, next)| is_line_end(**byte, *next));
    u32::try_from(count.count()).unwrap_or(u32::MAX)
}

fn number(bytes: &[u8]) -> usize {
    let mut at = 0;
    while let Some(byte) = bytes.get(at) {
        let is_part = byte.is_ascii_alphanumeric()
            || matches!(byte, b'_' | b'.')
            || matches!(byte, b'+' | b'-')
                && matches!(bytes[at - 1], b'e' | b'E' | b'p' | b'P')
                && !(bytes.starts_with(b"0x") && matches!(bytes[at - 1], b'e' | b'E'));
        if !is_part {
            break;
        }
        at += 1;
    }
    at
}

fn sign(rest: &[u8]) -> (usize, u8) {
    const SIGNS: &[(&[u8], u8)] = &[
        (b"...", DOTS),
        (b"<<=", SETS),
        (b"->", ARROW),
        (b"::", HANDLE),
        (b"++", STEP),
        (b"--", STEP),
        (b"&&", LOGIC),
        (b"||", LOGIC),
        (b"==", COMPARES),
        (b"!=", COMPARES),
        (b"<=", COMPARES),
        (b">=", COMPARES),
        (b"+=", ADDS),
        (b"-=", SETS),
        (b"*=", SETS),
        (b"/=", SETS),
        (b"%=", SETS),
        (b"&=", SETS),
        (b"|=", SETS),
        (b"^=", SETS),
        (b"<<", SHIFT_LEFT),
    ];
    let known = SIGNS.iter().find(|(text, _)| rest.starts_with(text));
    known.map_or((1, rest[0]), |(text, sign)| (text.len(), *sign))
}

/// What a text says. `None` for what isn't written as Java has it.
fn unescaped(text: &str) -> Option<String> {
    let mut out = String::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        out.push(match chars.next()? {
            'n' => '\n',
            't' => '\t',
            'r' => '\r',
            'b' => '\u{8}',
            'f' => '\u{c}',
            's' => ' ',
            '\n' => continue,
            first @ '0'..='7' => {
                let mut value = first.to_digit(8)?;
                let most = if first < '4' { 2 } else { 1 };
                for _ in 0..most {
                    let next = chars.clone().next().and_then(|c| c.to_digit(8));
                    let Some(digit) = next else { break };
                    value = value * 8 + digit;
                    chars.next();
                }
                char::from_u32(value)?
            }
            'u' => {
                let rest = chars.as_str().trim_start_matches('u');
                let digits = rest.get(..4)?;
                chars = rest[4..].chars();
                char::from_u32(u32::from_str_radix(digits, 16).ok()?)?
            }
            other => other,
        });
    }
    Some(out)
}

/// The lines of a text block without what all of them begin with.
fn block(text: &str) -> Option<String> {
    let text = text.split_once('\n')?.1;
    let blank = |line: &str| line.len() - line.trim_start().len();
    let last = text.lines().count();
    let mut lines = text.lines().enumerate();
    let ends = text.ends_with('\n');
    let common = lines
        .by_ref()
        .filter(|(at, line)| !line.trim().is_empty() || at + 1 == last && !ends)
        .map(|(_, line)| blank(line))
        .min()
        .unwrap_or(0);
    let lines = text.split('\n');
    let lines: Vec<_> = lines
        .map(|line| line.get(common..).unwrap_or("").trim_end())
        .collect();
    unescaped(&lines.join("\n"))
}

/// A value by its number in the file.
pub(super) type Id = u32;
/// Several values, by where they are in `lists`.
pub(super) type Ids = (u32, u32);

#[derive(Clone, Copy, PartialEq, Debug)]
pub(super) enum Node {
    /// `null`.
    Nothing,
    Unknown,
    /// A function without a name, or `Digests::make`.
    Function,
    Text(Name),
    Number(i32),
    Truth(bool),
    Local(u32),
    /// A field, or the first part of a type's or package's name.
    Name(Name),
    Field(Id, Name),
    /// `Cipher.class`
    Class(Id),
    This,
    Call(u32),
    /// Any of these.
    Any(Ids),
    /// An array of these.
    List(Ids),
    /// All of these, one after the other.
    Join(Ids),
}

/// `java.util.List` of `java.util.List<String>[]`, and how many brackets.
#[derive(Clone, Copy, PartialEq, Debug)]
pub(super) struct Type {
    pub name: Name,
    pub arrays: u8,
}

pub(super) struct Call {
    /// The method it is in.
    pub method: u32,
    pub on: Option<Id>,
    /// Of what is made, where that is what the call does.
    pub made: Option<Type>,
    /// That has a class of its own, `new ArrayList<>() {…}`.
    pub is_nameless: bool,
    pub name: Name,
    pub arguments: Ids,
    pub line: u32,
    /// What it can be on without saying so: `cipher.apply { init(mode, key) }`.
    pub receiver: Option<Id>,
    /// Whether another implicit receiver is in scope.
    pub has_outer_receiver: bool,
}

pub(super) struct Variable {
    pub name: Name,
    pub class: u32,
    pub kind: Type,
    pub values: Vec<Id>,
    /// The method that has it as a parameter, and which one.
    pub parameter: Option<(u32, u16)>,
}

pub(super) struct Method {
    pub class: u32,
    pub name: Name,
    pub parameters: Vec<Type>,
    pub returns: Type,
    /// With their lines.
    pub returned: Vec<(Id, u32)>,
    pub is_static: bool,
    /// A class below can have its own in place of this one.
    pub is_open: bool,
    /// It is only here for what is set outside of all methods.
    pub is_made_up: bool,
    pub has_code: bool,
    pub takes_more: bool,
    /// What the parameters are called, for calls that say it.
    pub names: Vec<Name>,
    /// How many of them have a value if a call gives none.
    pub optional: usize,
    /// The first parameter is what stands before the name in a call.
    pub is_extension: bool,
}

impl Method {
    pub(super) fn new(class: u32, name: Name, returns: Type) -> Self {
        Self {
            class,
            name,
            parameters: Vec::new(),
            returns,
            returned: Vec::new(),
            is_static: false,
            is_open: false,
            is_made_up: false,
            has_code: true,
            takes_more: false,
            names: Vec::new(),
            optional: 0,
            is_extension: false,
        }
    }

    /// Whether a call can give it this many.
    pub(super) fn fits(&self, given: usize) -> bool {
        let count = self.parameters.len();
        given <= count && given + self.optional >= count
            || self.takes_more && given + 1 + self.optional >= count
    }
}

pub(super) struct Field {
    pub class: u32,
    pub name: Name,
    pub kind: Type,
    pub value: Option<Id>,
    /// Neither the value nor who has it ever changes.
    pub is_constant: bool,
    /// Where it is set.
    pub method: u32,
    pub line: u32,
    /// The methods that give and set it for code in Java.
    pub getter: Option<u32>,
    pub setter: Option<u32>,
    /// Only the method knows its value, which a class below can change.
    pub is_asked: bool,
    /// It has no value here: a method gives it, or classes below do.
    pub is_empty: bool,
}

pub(super) struct Class {
    /// `com/example/Outer$Inner`.
    pub path: Name,
    pub simple: Name,
    pub outer: Option<u32>,
    pub above: Vec<Type>,
    /// The object whose parts are used as if the class had them.
    pub companion: Option<Name>,
    /// It has what a file declares outside of all classes.
    pub is_file: bool,
}

pub(super) struct Import {
    /// `java.util`, `java.util.List`.
    pub path: Name,
    pub is_static: bool,
    /// All that is below.
    pub is_all: bool,
    pub is_implicit: bool,
    /// What the file calls it.
    pub alias: Option<Name>,
}

/// A value that is put into a field, or an array that is not a variable.
pub(super) struct Set {
    pub method: u32,
    pub to: Id,
    pub value: Id,
    pub line: u32,
}

/// Whether a type is written as this class, `Mac` or `javax.crypto.Mac`.
pub(super) fn is_named(written: &str, class: &str) -> bool {
    let simple = class.rsplit('/').next().unwrap_or(class);
    written == simple
        || written.len() == class.len()
            && written.ends_with(simple)
            && written.replace('.', "/") == class
}

/// `Digests::make`.
pub(super) struct Handle {
    pub on: Id,
    pub name: Name,
    /// The function that this is.
    pub at: Id,
    /// `::make` in Kotlin, which can be of what the file imports.
    pub is_alone: bool,
    pub method: u32,
    pub line: u32,
}

#[derive(Default)]
pub(super) struct Unit {
    /// With slashes, and one at the end.
    pub package: String,
    pub imports: Vec<Import>,
    pub classes: Vec<Class>,
    pub methods: Vec<Method>,
    pub fields: Vec<Field>,
    pub variables: Vec<Variable>,
    pub calls: Vec<Call>,
    pub sets: Vec<Set>,
    pub handles: Vec<Handle>,
    /// Where the check of certificates is turned off, or may be: the method, the
    /// line, what says so, and whether it is certain.
    pub unchecked: Vec<(u32, u32, Asked, bool)>,
    /// The same for `Name { a, b -> true }` and `verify(a: String, b: Name)` in
    /// Kotlin, where another file says what type the name is.
    pub unnamed: Vec<(u32, u32, Name, bool)>,
    pub references: Vec<Reference>,
    /// The same for what follows `case`.
    pub cases: Vec<(Name, u32, u32)>,
    /// Names of algorithms, and the class and line they are in.
    pub names: Vec<(Name, u32, u32)>,
    pub is_kotlin: bool,
    /// Other names for types.
    pub aliases: HashMap<Name, Type>,
    /// What parameters have if a call gives nothing, with their variables.
    pub defaults: Vec<(u32, Id, u32)>,
    /// Arguments that say which parameter they are for.
    pub named: HashMap<Id, Name>,
    /// Bare names with a receiver in scope.
    pub receivers: HashMap<Id, Ids>,
    /// The type qualifier of a Java `this` expression.
    pub qualified_this: HashMap<Id, Id>,
    /// The declared type of an array creation expression.
    pub arrays: HashMap<Id, Type>,
    /// Algorithms by the numbers that they need, and the class and line they are in.
    pub marks: Vec<(&'static str, u32, u32)>,
    /// Classes that have something made of a type, as in `Supplier<Mac>`, and that type.
    pub made_of: Vec<(Name, u32)>,
    pub type_uses: Vec<(u32, Name)>,
    /// The class that the values from each number on are in.
    pub(super) spans: Vec<(Id, u32)>,
    pub(super) nodes: Vec<Node>,
    pub(super) lists: Vec<Id>,
}

/// A name in an expression, before its declaring type is known.
pub(super) struct Reference {
    pub id: Id,
    pub method: u32,
    pub line: u32,
    pub is_qualifier: bool,
}

impl Unit {
    pub(super) fn nodes(&self) -> &[Node] {
        &self.nodes
    }

    pub(super) fn spans(&self) -> &[(Id, u32)] {
        &self.spans
    }

    /// The class that a value is in.
    pub(super) fn class_of(&self, id: Id) -> u32 {
        let after = self.spans.partition_point(|(from, _)| *from <= id);
        after.checked_sub(1).map_or(0, |at| self.spans[at].1)
    }

    pub(super) fn node(&self, id: Id) -> Node {
        self.nodes[id as usize]
    }

    pub(super) fn list(&self, (from, to): Ids) -> &[Id] {
        &self.lists[from as usize..to as usize]
    }

    /// What it takes in memory.
    pub(super) fn size(&self) -> usize {
        size_of_val(self.nodes.as_slice())
            + size_of_val(self.lists.as_slice())
            + size_of_val(self.calls.as_slice())
            + size_of_val(self.sets.as_slice())
            + size_of_val(self.handles.as_slice())
            + size_of_val(self.cases.as_slice())
            + size_of_val(self.imports.as_slice())
            + size_of_val(self.names.as_slice())
            + size_of_val(self.marks.as_slice())
            + size_of_val(self.references.as_slice())
            + size_of_val(self.unchecked.as_slice())
            + size_of_val(self.unnamed.as_slice())
            + size_of_val(self.spans.as_slice())
            + size_of_val(self.type_uses.as_slice())
            + (size_of::<Variable>() + 8) * self.variables.len()
            + (size_of::<Method>() + 32) * self.methods.len()
            + size_of_val(self.defaults.as_slice())
            + 32 * (self.aliases.len() + self.named.len())
            + size_of_val(self.fields.as_slice())
            + (size_of::<Class>() + 32) * self.classes.len()
    }
}

/// The words of a file as they are, for whoever looks at them again.
struct Written<'a, 'b> {
    tokens: &'b [Token<'a>],
    closes: &'b [u32],
}

impl Pieces for Written<'_, '_> {
    fn piece(&self, at: usize) -> Piece<'_> {
        match self.tokens.get(at).map(|token| token.what) {
            Some(What::Name(name)) => Piece::Word(name),
            Some(What::Sign(ARROW)) => Piece::Arrow,
            Some(What::Sign(LOGIC)) => Piece::Or,
            Some(What::Sign(sign)) => Piece::Sign(sign),
            _ => Piece::Other,
        }
    }

    fn close(&self, at: usize) -> usize {
        self.closes.get(at).map_or(at, |close| *close as usize)
    }
}

struct Parser<'a, 'b> {
    tokens: Vec<Token<'a>>,
    at: usize,
    /// Where each bracket is closed.
    closes: Vec<u32>,
    budget: &'b Budget,
    program: &'b mut Program,
    unit: Unit,
    imports_members: bool,
    /// The variables that can be seen, by the block they are in.
    scopes: Vec<HashMap<&'a str, u32>>,
    /// The method and class that is being read.
    method: u32,
    class: Option<u32>,
    /// How many scopes there are where the class has its members. Whatever is
    /// deeper belongs to a method.
    members: usize,
    /// What each `switch` around gives.
    yields: Vec<Vec<Id>>,
    /// Inside of a function without a name, `return` is not the method's.
    lambdas: usize,
    depth: usize,
    /// How many classes without a name each class has.
    nameless: HashMap<u32, usize>,
    /// Algorithms by their numbers, and the tokens with those.
    marks: Vec<(&'static str, u32)>,
}

const MODIFIERS: &[&str] = &[
    "public",
    "protected",
    "private",
    "static",
    "abstract",
    "final",
    "native",
    "synchronized",
    "transient",
    "volatile",
    "strictfp",
    "default",
    "sealed",
];
pub(super) const PRIMITIVES: &[&str] = &[
    "boolean", "byte", "char", "short", "int", "long", "float", "double", "void",
];
/// Words that no type or variable is called by.
const RESERVED: &[&str] = &[
    "assert",
    "break",
    "case",
    "catch",
    "class",
    "continue",
    "default",
    "do",
    "else",
    "enum",
    "extends",
    "finally",
    "for",
    "if",
    "implements",
    "import",
    "instanceof",
    "interface",
    "new",
    "package",
    "return",
    "super",
    "switch",
    "synchronized",
    "this",
    "throw",
    "throws",
    "try",
    "while",
    "null",
    "true",
    "false",
];

#[derive(Default, Clone, Copy)]
struct Modifiers {
    is_static: bool,
    is_final: bool,
    is_private: bool,
}

/// The packages of Java's own modules that [`super::source`] looks for.
const BASE: &[&str] = &[
    "java.io",
    "java.security",
    "java.security.spec",
    "java.util",
    "java.util.concurrent",
    "javax.crypto",
    "javax.net.ssl",
];

/// `name` is that of the file, without its end.
pub(super) fn parse(
    text: &str,
    name: &str,
    budget: &Budget,
    program: &mut Program,
) -> Result<Unit> {
    let tokens = tokens(text.trim_start_matches('\u{feff}'))?;
    let mut table = Table::default();
    for (at, token) in tokens.iter().enumerate() {
        match token.what {
            What::Text(text) | What::Block(text) => table.text(text.as_bytes(), at as u32),
            What::Number(text) => {
                let before = |back: usize| at.checked_sub(back).map(|at| tokens[at].what);
                let starts = |what| !matches!(what, Some(What::Name(_) | What::Number(_)));
                let is_negative = before(1) == Some(What::Sign(b'-')) && starts(before(2));
                if let Some(number) = wide(text) {
                    let number = number.cast_signed();
                    let number = if is_negative {
                        number.wrapping_neg()
                    } else {
                        number
                    };
                    table.number(number, at as u32);
                    // `a - 680876936` adds the number of MD5 that is written so.
                    if before(1) == Some(What::Sign(b'-')) && !is_negative {
                        table.taken(number, at as u32);
                    }
                }
            }
            _ => {}
        }
    }
    budget.spend(table.len()).ok_or(SPENT)?;
    let mut closes = vec![0; tokens.len()];
    let mut open = Vec::new();
    for (at, token) in tokens.iter().enumerate() {
        match token.what {
            What::Sign(sign @ (b'(' | b'[' | b'{')) => open.push((at, sign)),
            What::Sign(sign @ (b')' | b']' | b'}')) => {
                let (from, with) = open.pop().ok_or(NOT_JAVA)?;
                if !matches!((with, sign), (b'(', b')') | (b'[', b']') | (b'{', b'}')) {
                    return Err(NOT_JAVA);
                }
                closes[from] = u32::try_from(at).map_err(|_| NOT_JAVA)?;
            }
            _ => {}
        }
    }
    if !open.is_empty() {
        return Err(NOT_JAVA);
    }
    let mut parser = Parser {
        tokens,
        at: 0,
        closes,
        budget,
        program,
        unit: Unit::default(),
        imports_members: false,
        scopes: Vec::new(),
        method: 0,
        class: None,
        members: 0,
        yields: Vec::new(),
        lambdas: 0,
        depth: 0,
        nameless: HashMap::new(),
        marks: table.marks(),
    };
    parser.file(name)?;
    Ok(parser.unit)
}

impl<'a> Parser<'a, '_> {
    fn what(&self) -> What<'a> {
        self.ahead(0)
    }

    fn ahead(&self, count: usize) -> What<'a> {
        let token = self.tokens.get(self.at + count);
        token.map_or(What::End, |token| token.what)
    }

    fn line(&self) -> u32 {
        let token = self.tokens.get(self.at).or(self.tokens.last());
        token.map_or(1, |token| token.line)
    }

    fn next(&mut self) -> Result<What<'a>> {
        self.budget.spend(4).ok_or(SPENT)?;
        let what = self.what();
        if what == What::End {
            return Err(NOT_JAVA);
        }
        self.at += 1;
        Ok(what)
    }

    fn is(&self, sign: u8) -> bool {
        self.what() == What::Sign(sign)
    }

    fn is_word(&self, word: &str) -> bool {
        self.what() == What::Name(word)
    }

    fn takes(&mut self, sign: u8) -> Result<bool> {
        let is = self.is(sign);
        if is {
            self.next()?;
        }
        Ok(is)
    }

    fn takes_word(&mut self, word: &str) -> Result<bool> {
        let is = self.is_word(word);
        if is {
            self.next()?;
        }
        Ok(is)
    }

    fn wants(&mut self, sign: u8) -> Result<()> {
        if self.takes(sign)? {
            Ok(())
        } else {
            Err(NOT_JAVA)
        }
    }

    fn word(&mut self) -> Result<&'a str> {
        match self.next()? {
            What::Name(name) => Ok(name),
            _ => Err(NOT_JAVA),
        }
    }

    /// Past the bracket that closes the one here.
    fn skip(&mut self) -> Result<()> {
        self.at = self.close()? + 1;
        Ok(())
    }

    fn close(&self) -> Result<usize> {
        match self.closes.get(self.at) {
            Some(0) | None => Err(NOT_JAVA),
            Some(at) => Ok(*at as usize),
        }
    }

    fn deeper<T>(&mut self, read: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        if self.depth >= MAX_DEPTH {
            return Err(TOO_DEEP);
        }
        self.depth += 1;
        let out = read(self);
        self.depth -= 1;
        out
    }

    fn scoped<T>(&mut self, read: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        self.scopes.push(HashMap::new());
        let out = self.deeper(read);
        self.scopes.pop();
        out
    }

    fn number_of(&mut self, name: &str) -> Name {
        self.program.number(&short(name))
    }

    fn node(&mut self, node: Node) -> Id {
        self.unit.nodes.push(node);
        self.unit.nodes.len() as Id - 1
    }

    fn list(&mut self, ids: &[Id]) -> Ids {
        let from = self.unit.lists.len() as u32;
        self.unit.lists.extend(ids);
        (from, self.unit.lists.len() as u32)
    }

    fn declare(&mut self, name: &'a str, kind: Type, value: Option<Id>) -> u32 {
        let number = self.unit.variables.len() as u32;
        let called = self.number_of(name);
        self.unit.variables.push(Variable {
            name: called,
            class: self.class.unwrap_or_default(),
            kind,
            values: value.into_iter().collect(),
            parameter: None,
        });
        if let Some(scope) = self.scopes.last_mut() {
            scope.insert(name, number);
        }
        number
    }

    fn file(&mut self, name: &'a str) -> Result<()> {
        while self.what() != What::End {
            if self.takes(b';')? {
                continue;
            }
            self.annotations()?;
            match self.what() {
                What::Name("package") => {
                    self.next()?;
                    let name = self.dotted()?;
                    self.unit.package = format!("{}/", short(&name).replace('.', "/"));
                    self.wants(b';')?;
                }
                What::Name("import") => {
                    self.next()?;
                    if self.is_word("module") && matches!(self.ahead(1), What::Name(_)) {
                        self.next()?;
                        let module = self.dotted()?;
                        self.wants(b';')?;
                        if module == "java.base" || module == "java.se" {
                            self.base();
                        }
                        for package in super::source::module_packages(&module) {
                            let path = package.trim_end_matches('/').replace('/', ".");
                            let path = self.number_of(&path);
                            self.unit.imports.push(Import {
                                path,
                                is_static: false,
                                is_all: true,
                                is_implicit: true,
                                alias: None,
                            });
                        }
                        continue;
                    }
                    let is_static = self.takes_word("static")?;
                    self.imports_members |= is_static;
                    let path = self.dotted()?;
                    let is_all = self.takes(b'*')?;
                    self.wants(b';')?;
                    let path = self.number_of(path.trim_end_matches('.'));
                    self.unit.imports.push(Import {
                        path,
                        is_static,
                        is_all,
                        is_implicit: false,
                        alias: None,
                    });
                }
                // `module-info.java` only says which packages there are.
                What::Name("module" | "open") => return Ok(()),
                _ => {
                    let start = self.at;
                    self.modifiers()?;
                    if !self.class()? {
                        // `void main() {…}` in no class is in one that is
                        // named after the file, with all that follows.
                        self.at = start;
                        self.base();
                        let path = format!("{}{name}", self.unit.package);
                        return self.body(&path, name, Vec::new(), "", None);
                    }
                }
            }
        }
        Ok(())
    }

    /// Everything of Java that is of interest can be used by its name.
    fn base(&mut self) {
        for package in BASE {
            let path = self.number_of(package);
            self.unit.imports.push(Import {
                path,
                is_static: false,
                is_all: true,
                is_implicit: true,
                alias: None,
            });
        }
    }

    /// `java.util.List`, or `java.util.` before a star.
    fn dotted(&mut self) -> Result<String> {
        let mut out = self.word()?.to_owned();
        while self.takes(b'.')? {
            out.push('.');
            if !self.is(b'*') {
                out.push_str(self.word()?);
            }
        }
        Ok(out)
    }

    fn annotations(&mut self) -> Result<()> {
        while self.is(b'@') && self.ahead(1) != What::Name("interface") {
            self.next()?;
            self.dotted()?;
            if self.is(b'(') {
                let end = self.close()?;
                let class = self.class.unwrap_or_default();
                annotation_types(
                    &self.tokens[self.at + 1..end],
                    |token| match token.what {
                        What::Name(name) => Some(name),
                        _ => None,
                    },
                    |token| token.what == What::Sign(b'.'),
                    |token| token.what == What::Sign(b'.'),
                    |token, sign| token.what == What::Sign(sign),
                    self.budget,
                    |path| {
                        self.unit
                            .type_uses
                            .push((class, self.program.number(&short(path))))
                    },
                )?;
                self.at = end + 1;
            }
        }
        Ok(())
    }

    fn modifiers(&mut self) -> Result<Modifiers> {
        let mut out = Modifiers::default();
        loop {
            self.annotations()?;
            match self.what() {
                // `sealed` and others can be names too.
                What::Name(word) if MODIFIERS.contains(&word) => {
                    if word == "sealed" && !matches!(self.ahead(1), What::Name(_)) {
                        return Ok(out);
                    }
                    if word == "default" && matches!(self.ahead(1), What::Sign(b':' | ARROW)) {
                        return Ok(out);
                    }
                    if word == "synchronized" && self.ahead(1) == What::Sign(b'(') {
                        return Ok(out);
                    }
                    out.is_static |= word == "static";
                    out.is_final |= word == "final";
                    out.is_private |= word == "private";
                    self.next()?;
                }
                What::Name("non")
                    if self.ahead(1) == What::Sign(b'-')
                        && self.ahead(2) == What::Name("sealed") =>
                {
                    self.at += 3;
                }
                _ => return Ok(out),
            }
        }
    }

    /// A type, if one stands here. It goes back to where it was otherwise.
    fn kind(&mut self) -> Result<Option<Type>> {
        let start = self.at;
        let before = self.unit.type_uses.len();
        let name = self.type_name()?;
        let Some(name) = name else {
            self.at = start;
            self.unit.type_uses.truncate(before);
            return Ok(None);
        };
        let mut arrays = 0_u8;
        loop {
            let here = self.at;
            self.annotations()?;
            if self.is(b'[') && self.ahead(1) == What::Sign(b']') {
                self.at += 2;
                arrays = arrays.saturating_add(1);
            } else {
                self.at = here;
                break;
            }
        }
        let name = self.number_of(&name);
        Ok(Some(Type { name, arrays }))
    }

    /// Without what it is made of, and without brackets.
    fn type_name(&mut self) -> Result<Option<String>> {
        self.annotations()?;
        let mut out = String::new();
        loop {
            let What::Name(word) = self.what() else {
                return Ok(None);
            };
            if RESERVED.contains(&word) {
                return Ok(None);
            }
            self.next()?;
            out.push_str(word);
            if self.is(b'<') && !self.type_arguments()? {
                return Ok(None);
            }
            let here = self.at;
            if self.is(b'.') {
                self.next()?;
                self.annotations()?;
                if matches!(self.what(), What::Name(word) if !RESERVED.contains(&word)) {
                    out.push('.');
                    continue;
                }
            }
            self.at = here;
            return Ok(Some(out));
        }
    }

    /// `<String, ? extends List<T>>`, or `false` if it is something else.
    fn type_arguments(&mut self) -> Result<bool> {
        let before = self.unit.type_uses.len();
        let read = self.one_type_arguments()?;
        if !read {
            self.unit.type_uses.truncate(before);
        }
        Ok(read)
    }

    fn one_type_arguments(&mut self) -> Result<bool> {
        self.next()?;
        if self.takes(b'>')? {
            return Ok(true);
        }
        loop {
            self.annotations()?;
            if self.takes(b'?')? {
                if (self.takes_word("extends")? || self.takes_word("super")?)
                    && !self.type_argument()?
                {
                    return Ok(false);
                }
            } else if !self.type_argument()? {
                return Ok(false);
            }
            // Of what a type stands for: `<T extends A & B>`.
            while self.is(b'&') || self.is_word("extends") {
                self.next()?;
                if !self.type_argument()? {
                    return Ok(false);
                }
            }
            if self.takes(b',')? {
                continue;
            }
            return self.takes(b'>');
        }
    }

    fn type_argument(&mut self) -> Result<bool> {
        let kind = self.deeper(Self::kind)?;
        if let Some(kind) = kind {
            self.unit
                .type_uses
                .push((self.class.unwrap_or_default(), kind.name));
        }
        if let (Some(kind), Some(class)) = (kind, self.class) {
            let name = self.program.name(kind.name);
            let is_hash = HASHES.iter().any(|hash| is_named(name, hash));
            if is_hash && self.unit.made_of.last() != Some(&(kind.name, class)) {
                self.unit.made_of.push((kind.name, class));
            }
        }
        Ok(kind.is_some())
    }

    /// A class or whatever is like one, if one is declared here.
    fn class(&mut self) -> Result<bool> {
        let word = match (self.what(), self.ahead(1), self.ahead(2)) {
            (What::Name(word @ ("class" | "interface" | "enum")), What::Name(_), _) => word,
            (What::Sign(b'@'), What::Name("interface"), _) => {
                self.next()?;
                "interface"
            }
            (What::Name("record"), What::Name(_), What::Sign(b'(' | b'<')) => "record",
            _ => return Ok(false),
        };
        self.next()?;
        let name = self.word()?;
        let type_start = self.unit.type_uses.len();
        if self.is(b'<') && !self.type_arguments()? {
            return Err(NOT_JAVA);
        }
        let header = if word == "record" {
            let at = self.at;
            self.skip()?;
            Some(at)
        } else {
            None
        };
        let mut above = Vec::new();
        while let What::Name(word @ ("extends" | "implements" | "permits")) = self.what() {
            self.next()?;
            loop {
                let kind = self.kind()?.ok_or(NOT_JAVA)?;
                if word != "permits" {
                    above.push(kind);
                } else {
                    self.unit
                        .type_uses
                        .push((self.class.unwrap_or_default(), kind.name));
                }
                if !self.takes(b',')? {
                    break;
                }
            }
        }
        let path = match self.class {
            Some(outer) => {
                let outer = self.unit.classes[outer as usize].path;
                let outer = self.program.name(outer).to_owned();
                // Those in a method have a number too.
                match self.scopes.len() == self.members {
                    true => format!("{outer}${name}"),
                    false => format!("{outer}$1{name}"),
                }
            }
            None => format!("{}{name}", self.unit.package),
        };
        let class = self.unit.classes.len() as u32;
        for (owner, _) in &mut self.unit.type_uses[type_start..] {
            *owner = class;
        }
        self.body(&path, name, above, word, header)?;
        Ok(true)
    }

    /// What a class has in it, from the bracket on.
    fn body(
        &mut self,
        path: &str,
        name: &'a str,
        above: Vec<Type>,
        word: &str,
        header: Option<usize>,
    ) -> Result<()> {
        let (path, simple) = (self.number_of(path), self.number_of(name));
        let class = self.unit.classes.len() as u32;
        self.unit.classes.push(Class {
            path,
            simple,
            outer: self.class,
            above,
            companion: None,
            is_file: false,
        });
        let before = (self.class, self.method, self.lambdas, self.members);
        let nothing = Type {
            name: self.number_of("void"),
            arrays: 0,
        };
        let first = self.unit.methods.len() as u32;
        for name in ["<init>", "<clinit>"] {
            let name = self.number_of(name);
            self.unit.methods.push(Method {
                is_made_up: true,
                ..Method::new(class, name, nothing)
            });
        }
        (self.class, self.lambdas, self.members) = (Some(class), 0, self.scopes.len() + 1);
        let yields = std::mem::take(&mut self.yields);
        self.unit.spans.push((self.unit.nodes.len() as Id, class));
        let read = |parser: &mut Self| {
            if let Some(at) = header {
                parser.record(class, first, at)?;
            }
            if word.is_empty() {
                while parser.what() != What::End {
                    parser.member(class, first, name, false)?;
                }
                return Ok(());
            }
            parser.wants(b'{')?;
            if word == "enum" {
                parser.constants(class, first + 1, name)?;
            }
            while !parser.takes(b'}')? {
                parser.member(class, first, name, word == "interface")?;
            }
            Ok(())
        };
        let start = self.at as u32;
        self.scoped(read)?;
        // Those of the classes in it are theirs already.
        let end = self.at as u32;
        let (own, others) = std::mem::take(&mut self.marks)
            .into_iter()
            .partition::<Vec<_>, _>(|(_, at)| (start..end).contains(at));
        self.marks = others;
        for (name, at) in own {
            if self
                .unit
                .marks
                .last()
                .is_none_or(|(last, of, _)| (*last, *of) != (name, class))
            {
                let line = self.tokens[at as usize].line;
                self.unit.marks.push((name, class, line));
            }
        }
        (self.class, self.method, self.lambdas, self.members) = before;
        self.yields = yields;
        if let Some(outer) = self.class {
            self.unit.spans.push((self.unit.nodes.len() as Id, outer));
        }
        Ok(())
    }

    /// What a record is made of: a field for each, one method that sets all, and
    /// one for each that gives it.
    fn record(&mut self, class: u32, first: u32, header: usize) -> Result<()> {
        let end = std::mem::replace(&mut self.at, header);
        self.scopes.push(HashMap::new());
        let line = self.line();
        let made = self.unit.methods.len() as u32;
        let init = self.number_of("<init>");
        let returns = self.unit.methods[first as usize].returns;
        self.unit.methods.push(Method::new(class, init, returns));
        self.parameters(made)?;
        self.at = end;
        let names: Vec<_> = self.scopes.pop().unwrap_or_default().into_iter().collect();
        for (name, variable) in names {
            let kind = self.unit.variables[variable as usize].kind;
            let name = self.number_of(name);
            let value = self.node(Node::Local(variable));
            self.unit.fields.push(Field {
                class,
                name,
                kind,
                value: Some(value),
                is_constant: false,
                method: made,
                line,
                getter: None,
                setter: None,
                is_asked: false,
                is_empty: false,
            });
            let given = self.node(Node::Name(name));
            self.unit.methods.push(Method {
                returned: vec![(given, line)],
                ..Method::new(class, name, kind)
            });
        }
        Ok(())
    }

    /// `AES("AES/GCM/NoPadding", 128) { … }, DES`.
    fn constants(&mut self, class: u32, method: u32, own: &'a str) -> Result<()> {
        let kind = Type {
            name: self.number_of(own),
            arrays: 0,
        };
        loop {
            self.annotations()?;
            if self.takes(b';')? || self.is(b'}') {
                return Ok(());
            }
            let line = self.line();
            let name = self.word()?;
            self.method = method;
            let arguments = if self.is(b'(') {
                self.arguments()?
            } else {
                (0, 0)
            };
            let made = self.call(None, Some(kind), "<init>", arguments, line);
            if self.is(b'{') {
                self.nameless(kind)?;
            }
            let name = self.number_of(name);
            self.unit.fields.push(Field {
                class,
                name,
                kind,
                value: Some(made),
                is_constant: false,
                method,
                line,
                getter: None,
                setter: None,
                is_asked: false,
                is_empty: false,
            });
            if !self.takes(b',')? && !self.is(b';') && !self.is(b'}') {
                return Err(NOT_JAVA);
            }
        }
    }

    fn member(&mut self, class: u32, first: u32, own: &'a str, is_interface: bool) -> Result<()> {
        if self.takes(b';')? {
            return Ok(());
        }
        let modifiers = self.modifiers()?;
        if self.is(b'{') {
            self.method = first + u32::from(modifiers.is_static);
            return self.scoped(Self::block);
        }
        if self.class()? {
            return Ok(());
        }
        if self.is(b'<') && !self.type_arguments()? {
            return Err(NOT_JAVA);
        }
        self.annotations()?;
        let init = self.number_of("<init>");
        let returns = self.unit.methods[first as usize].returns;
        let method = Method {
            is_static: modifiers.is_static,
            is_open: !(modifiers.is_static || modifiers.is_final || modifiers.is_private),
            ..Method::new(class, init, returns)
        };
        if self.is_word(own) && matches!(self.ahead(1), What::Sign(b'(' | b'{')) {
            self.next()?;
            if self.is(b'{') {
                // A record's own code for what it is made of, which has its
                // variables but can't be told from here.
                self.method = first;
                return self.scoped(Self::block);
            }
            return self.method(Method {
                is_open: false,
                ..method
            });
        }
        let kind = self.kind()?.ok_or(NOT_JAVA)?;
        loop {
            let line = self.line();
            let name = self.word()?;
            if self.is(b'(') {
                let name = self.number_of(name);
                return self.method(Method {
                    name,
                    returns: kind,
                    ..method
                });
            }
            let kind = self.brackets(kind)?;
            let is_static = modifiers.is_static || is_interface;
            self.method = first + u32::from(is_static);
            let value = if self.takes(b'=')? {
                Some(self.value()?)
            } else {
                None
            };
            let name = self.number_of(name);
            self.unit.fields.push(Field {
                class,
                name,
                kind,
                value,
                is_constant: modifiers.is_final || is_interface,
                method: self.method,
                line,
                getter: None,
                setter: None,
                is_asked: false,
                is_empty: false,
            });
            if !self.takes(b',')? {
                return self.wants(b';');
            }
        }
    }

    /// Brackets behind a name, which belong to its type.
    fn brackets(&mut self, kind: Type) -> Result<Type> {
        let mut arrays = kind.arrays;
        while self.is(b'[') && self.ahead(1) == What::Sign(b']') {
            self.next()?;
            self.next()?;
            arrays = arrays.saturating_add(1);
        }
        Ok(Type { arrays, ..kind })
    }

    /// From its parameters on.
    fn method(&mut self, method: Method) -> Result<()> {
        let number = self.unit.methods.len() as u32;
        self.unit.methods.push(method);
        self.method = number;
        self.scoped(|parser| {
            parser.parameters(number)?;
            let returns = parser.unit.methods[number as usize].returns;
            let returns = parser.brackets(returns)?;
            parser.unit.methods[number as usize].returns = returns;
            if parser.takes_word("throws")? {
                while let Some(kind) = parser.kind()? {
                    parser
                        .unit
                        .type_uses
                        .push((parser.class.unwrap_or_default(), kind.name));
                    if !parser.takes(b',')? {
                        break;
                    }
                }
            }
            if parser.takes_word("default")? {
                parser.value()?;
            }
            if parser.is(b'{') {
                let from = parser.at;
                parser.block()?;
                return parser.unchecked(number, from);
            }
            parser.unit.methods[number as usize].has_code = false;
            parser.wants(b';')
        })
    }

    fn written(&self) -> Written<'a, '_> {
        Written {
            tokens: &self.tokens,
            closes: &self.closes,
        }
    }

    /// Look again at the code of a method that says whether to go on with a
    /// connection. The bracket that opens it is at this place.
    fn unchecked(&mut self, number: u32, open: usize) -> Result<()> {
        let method = &self.unit.methods[number as usize];
        if !(2..=4).contains(&method.parameters.len()) {
            return Ok(());
        }
        let simple = |kind: Type| {
            let name = self.program.name(kind.name);
            name.rsplit(['.', '/', '$']).next().unwrap_or(name)
        };
        let kinds = method.parameters.iter();
        let kinds: Vec<_> = kinds.map(|kind| (simple(*kind), kind.arrays)).collect();
        let name = self.program.name(method.name);
        let Some(asked) = checks::asked_in_source(name, &kinds, simple(method.returns)) else {
            return Ok(());
        };
        let within = (open + 1, self.closes[open] as usize);
        let body = body::read(asked.check(), &self.written(), within, self.budget);
        self.tells(number, asked, open + 1, &body.ok_or(SPENT)?, true);
        Ok(())
    }

    fn tells(&mut self, method: u32, asked: Asked, at: usize, body: &Body, is_only: bool) {
        if let Some(is_certain) = asked.verdict(body) {
            let line = self.tokens.get(at).map_or(0, |token| token.line);
            let is_certain = is_certain && is_only;
            self.unit.unchecked.push((method, line, asked, is_certain));
        }
    }

    /// What the function without a name that starts here is for, if that can be
    /// told from what is in front of it, and whether it is always the one that is
    /// used there.
    fn is_asked(&self) -> Result<Option<(Asked, bool)>> {
        const FAR: usize = 128;
        let before = |back: usize| self.at.checked_sub(back).map(|at| self.tokens[at].what);
        let name = |back: usize| match before(back) {
            Some(What::Name(name)) => Some(name),
            _ => None,
        };
        // `(HostnameVerifier) `
        if before(1) == Some(What::Sign(b')')) {
            return Ok(name(2)
                .and_then(checks::asked_of)
                .map(|asked| (asked, true)));
        }
        let (mut depth, mut is_only, mut is_given) = (0_usize, true, false);
        let mut kind = None;
        for back in 1..FAR {
            self.budget.spend(1).ok_or(SPENT)?;
            match before(back) {
                Some(What::Sign(b')' | b']' | b'}')) => depth += 1,
                Some(What::Sign(b'(' | b'[' | b'{')) if depth > 0 => depth -= 1,
                _ if depth > 0 => {}
                Some(What::Sign(b'(')) => {
                    // Or it is only in brackets.
                    kind = name(back + 1);
                    if kind.is_some() {
                        break;
                    }
                }
                Some(What::Sign(b',')) => is_given = true,
                // `strict ? null : `
                Some(What::Sign(b'?' | b':')) => is_only = false,
                // `HostnameVerifier all = `
                Some(What::Sign(b'=')) if !is_given => {
                    kind = name(back + 2);
                    break;
                }
                Some(What::Name("return")) if !is_given => {
                    if self.lambdas == 0 {
                        let method = &self.unit.methods[self.method as usize];
                        let returns = self.program.name(method.returns.name);
                        kind = returns.rsplit('/').next();
                    }
                    break;
                }
                Some(What::Sign(b'[' | b'{' | b';' | ARROW)) | None => break,
                // Something else than what is given or chosen begins with it.
                _ if back == 1 => break,
                _ => {}
            }
        }
        Ok(kind
            .and_then(checks::asked_of)
            .map(|asked| (asked, is_only)))
    }

    fn parameters(&mut self, method: u32) -> Result<()> {
        self.wants(b'(')?;
        let mut index = 0_u16;
        while !self.takes(b')')? {
            self.modifiers()?;
            let mut kind = self.kind()?.ok_or(NOT_JAVA)?;
            self.annotations()?;
            if self.takes(DOTS)? {
                kind.arrays = kind.arrays.saturating_add(1);
                self.unit.methods[method as usize].takes_more = true;
            }
            let name = self.word()?;
            // `Outer.this`, which only says what the method is in.
            if self.takes(b'.')? {
                self.next()?;
            } else if name != "this" {
                let kind = self.brackets(kind)?;
                let variable = self.declare(name, kind, None);
                self.unit.variables[variable as usize].parameter = Some((method, index));
                self.unit.methods[method as usize].parameters.push(kind);
                index = index.checked_add(1).ok_or(NOT_JAVA)?;
            }
            if !self.takes(b',')? && !self.is(b')') {
                return Err(NOT_JAVA);
            }
        }
        Ok(())
    }

    fn block(&mut self) -> Result<()> {
        self.wants(b'{')?;
        while !self.takes(b'}')? {
            self.statement()?;
        }
        Ok(())
    }

    fn statement(&mut self) -> Result<()> {
        // What follows an `else` or a label is no deeper than what is before.
        while self.deeper(Self::one)? {}
        Ok(())
    }

    /// `true` if another one belongs to it.
    fn one(&mut self) -> Result<bool> {
        let What::Name(word) = self.what() else {
            match self.what() {
                What::Sign(b'{') => self.scoped(Self::block)?,
                What::Sign(b';') => {
                    self.next()?;
                }
                What::Sign(b'@') => self.declares()?,
                _ => {
                    self.expression()?;
                    self.wants(b';')?;
                }
            }
            return Ok(false);
        };
        match word {
            "if" => {
                self.next()?;
                self.condition()?;
                self.scoped(Self::statement)?;
                return self.takes_word("else");
            }
            "while" => {
                self.next()?;
                self.condition()?;
                self.scoped(Self::statement)?;
            }
            "do" => {
                self.next()?;
                self.scoped(Self::statement)?;
                if !self.takes_word("while")? {
                    return Err(NOT_JAVA);
                }
                self.condition()?;
                self.wants(b';')?;
            }
            "for" => {
                self.next()?;
                self.scoped(Self::repeats)?;
            }
            "try" => {
                self.next()?;
                self.scoped(Self::tries)?;
            }
            "switch" => {
                self.switch()?;
                // A call can follow what it gives.
                if self.is(b'.') {
                    return Err(NOT_JAVA);
                }
            }
            "synchronized" if self.ahead(1) == What::Sign(b'(') => {
                self.next()?;
                self.condition()?;
                self.scoped(Self::block)?;
            }
            "return" | "throw" => {
                let line = self.line();
                self.next()?;
                if !self.is(b';') {
                    let value = self.expression()?;
                    if word == "return" && self.lambdas == 0 {
                        let method = &mut self.unit.methods[self.method as usize];
                        method.returned.push((value, line));
                    }
                }
                self.wants(b';')?;
            }
            "break" | "continue" => {
                self.next()?;
                if !self.is(b';') {
                    self.word()?;
                }
                self.wants(b';')?;
            }
            "assert" => {
                self.next()?;
                self.expression()?;
                if self.takes(b':')? {
                    self.expression()?;
                }
                self.wants(b';')?;
            }
            "yield"
                if !matches!(
                    self.ahead(1),
                    What::Sign(b'=' | b'.' | b'[' | STEP | ADDS | SETS)
                ) =>
            {
                self.next()?;
                let value = self.expression()?;
                if let Some(yields) = self.yields.last_mut() {
                    yields.push(value);
                }
                self.wants(b';')?;
            }
            _ if self.ahead(1) == What::Sign(b':') => {
                self.at += 2;
                return Ok(true);
            }
            _ => self.declares()?,
        }
        Ok(false)
    }

    fn condition(&mut self) -> Result<Id> {
        self.wants(b'(')?;
        let value = self.expression()?;
        self.wants(b')')?;
        Ok(value)
    }

    /// Variables, a class, or anything that is done.
    fn declares(&mut self) -> Result<()> {
        let start = self.at;
        self.modifiers()?;
        if self.class()? {
            return Ok(());
        }
        if !self.variables()? {
            if self.at != start {
                return Err(NOT_JAVA);
            }
            self.expression()?;
        }
        self.wants(b';')
    }

    /// `String a = "AES", b`, if that stands here.
    fn variables(&mut self) -> Result<bool> {
        let start = self.at;
        let before = self.unit.type_uses.len();
        let Some(kind) = self.kind()? else {
            return Ok(false);
        };
        let is_variable = matches!(self.what(), What::Name(name) if !RESERVED.contains(&name))
            && matches!(
                self.ahead(1),
                What::Sign(b'=' | b';' | b',' | b':' | b'[' | b')')
            );
        if !is_variable {
            self.at = start;
            self.unit.type_uses.truncate(before);
            return Ok(false);
        }
        loop {
            let name = self.word()?;
            let kind = self.brackets(kind)?;
            // It can be used in what it is set to, as in a class made there.
            let variable = self.declare(name, kind, None);
            if self.takes(b'=')? {
                let value = self.value()?;
                self.unit.variables[variable as usize].values.push(value);
            }
            if !self.takes(b',')? {
                return Ok(true);
            }
        }
    }

    fn repeats(&mut self) -> Result<()> {
        self.wants(b'(')?;
        self.modifiers()?;
        if !self.is(b';') {
            if self.variables()? {
                let last = self.unit.variables.len().saturating_sub(1);
                if self.takes(b':')? {
                    // Any of what is in it.
                    let value = self.expression()?;
                    if let Some(variable) = self.unit.variables.get_mut(last) {
                        variable.values.push(value);
                    }
                    self.wants(b')')?;
                    return self.statement();
                }
            } else {
                self.expressions()?;
            }
        }
        self.wants(b';')?;
        if !self.is(b';') {
            self.expression()?;
        }
        self.wants(b';')?;
        if !self.is(b')') {
            self.expressions()?;
        }
        self.wants(b')')?;
        self.statement()
    }

    fn expressions(&mut self) -> Result<()> {
        loop {
            self.expression()?;
            if !self.takes(b',')? {
                return Ok(());
            }
        }
    }

    fn tries(&mut self) -> Result<()> {
        if self.takes(b'(')? {
            while !self.takes(b')')? {
                self.modifiers()?;
                if !self.variables()? {
                    self.expression()?;
                }
                if !self.takes(b';')? && !self.is(b')') {
                    return Err(NOT_JAVA);
                }
            }
        }
        self.scoped(Self::block)?;
        while self.takes_word("catch")? {
            self.scoped(|parser| {
                parser.wants(b'(')?;
                parser.modifiers()?;
                let kind = parser.kind()?.ok_or(NOT_JAVA)?;
                while parser.takes(b'|')? {
                    parser.kind()?.ok_or(NOT_JAVA)?;
                }
                let name = parser.word()?;
                let value = parser.node(Node::Unknown);
                parser.declare(name, kind, Some(value));
                parser.wants(b')')?;
                parser.block()
            })?;
        }
        if self.takes_word("finally")? {
            self.scoped(Self::block)?;
        }
        Ok(())
    }

    /// A `switch` of either kind, and whatever it gives.
    fn switch(&mut self) -> Result<Id> {
        self.next()?;
        self.condition()?;
        self.yields.push(Vec::new());
        let read = self.scoped(|parser| {
            parser.wants(b'{')?;
            while !parser.takes(b'}')? {
                if !matches!(parser.what(), What::Name("case" | "default")) {
                    parser.statement()?;
                    continue;
                }
                while !matches!(parser.what(), What::Sign(b':' | ARROW)) {
                    match parser.what() {
                        What::Sign(b'(' | b'[' | b'{') => parser.skip()?,
                        What::Name(word) => {
                            if is_constant(word) {
                                let case = (parser.number_of(word), parser.method, parser.line());
                                parser.unit.cases.push(case);
                            }
                            parser.next()?;
                        }
                        _ => {
                            parser.next()?;
                        }
                    }
                }
                if parser.next()? == What::Sign(b':') {
                    continue;
                }
                if parser.is(b'{') || parser.is_word("throw") {
                    parser.statement()?;
                    continue;
                }
                let value = parser.expression()?;
                if let Some(yields) = parser.yields.last_mut() {
                    yields.push(value);
                }
                parser.wants(b';')?;
            }
            Ok(())
        });
        let yields = self.yields.pop().unwrap_or_default();
        read?;
        let yields = self.list(&yields);
        Ok(self.node(Node::Any(yields)))
    }

    /// What a variable is set to, which can also be `{"a", "b"}`.
    fn value(&mut self) -> Result<Id> {
        if self.is(b'@') {
            // What an annotation has if nothing is said.
            self.annotations()?;
            return Ok(self.node(Node::Unknown));
        }
        if !self.is(b'{') {
            return self.expression();
        }
        self.deeper(|parser| {
            parser.next()?;
            let mut all = Vec::new();
            while !parser.takes(b'}')? {
                if parser.takes(b',')? {
                    continue;
                }
                all.push(parser.value()?);
            }
            let all = parser.list(&all);
            Ok(parser.node(Node::List(all)))
        })
    }

    fn expression(&mut self) -> Result<Id> {
        self.deeper(|parser| {
            if parser.is_lambda()? {
                return parser.lambda();
            }
            let line = parser.line();
            let to = parser.choice()?;
            let (sign, adds) = match parser.what() {
                What::Sign(sign @ (b'=' | ADDS | SETS)) => (sign, sign == ADDS),
                // `>>=`
                _ => return Ok(to),
            };
            parser.next()?;
            let mut value = parser.expression()?;
            if sign == SETS {
                value = parser.node(Node::Unknown);
            }
            if adds {
                let both = parser.list(&[to, value]);
                value = parser.node(Node::Join(both));
            }
            match parser.unit.node(to) {
                Node::Local(variable) => {
                    let values = &mut parser.unit.variables[variable as usize].values;
                    values.push(value);
                }
                Node::Name(_) | Node::Field(..) => {
                    let method = parser.method;
                    parser.unit.sets.push(Set {
                        method,
                        to,
                        value,
                        line,
                    });
                }
                _ => {}
            }
            Ok(value)
        })
    }

    fn is_lambda(&self) -> Result<bool> {
        Ok(match self.what() {
            What::Name(_) => self.ahead(1) == What::Sign(ARROW),
            What::Sign(b'(') => {
                let end = self.close()?;
                let after = self.tokens.get(end + 1);
                after.is_some_and(|token| token.what == What::Sign(ARROW))
            }
            _ => false,
        })
    }

    fn lambda(&mut self) -> Result<Id> {
        let asked = self.is_asked()?;
        let lambdas = self.lambdas;
        self.lambdas += 1;
        let before = std::mem::take(&mut self.yields);
        let read = self.scoped(|parser| {
            let unknown = Type {
                name: parser.number_of("var"),
                arrays: 0,
            };
            if parser.takes(b'(')? {
                while !parser.takes(b')')? {
                    parser.modifiers()?;
                    let is_plain = matches!(parser.ahead(1), What::Sign(b',' | b')'));
                    let mut kind = match is_plain {
                        true => unknown,
                        false => parser.kind()?.ok_or(NOT_JAVA)?,
                    };
                    if parser.takes(DOTS)? {
                        kind.arrays = kind.arrays.saturating_add(1);
                    }
                    let name = parser.word()?;
                    let kind = parser.brackets(kind)?;
                    let value = parser.node(Node::Unknown);
                    parser.declare(name, kind, Some(value));
                    if !parser.takes(b',')? && !parser.is(b')') {
                        return Err(NOT_JAVA);
                    }
                }
            } else {
                let name = parser.word()?;
                let value = parser.node(Node::Unknown);
                parser.declare(name, unknown, Some(value));
            }
            parser.wants(ARROW)?;
            let from = parser.at;
            let is_block = parser.is(b'{');
            if is_block {
                parser.block()?;
            } else {
                parser.expression()?;
            }
            let Some((asked, is_only)) = asked else {
                return Ok(());
            };
            let first = from + usize::from(is_block);
            let body = if is_block {
                let within = (first, parser.closes[from] as usize);
                body::read(asked.check(), &parser.written(), within, parser.budget)
            } else {
                let within = (from, parser.at);
                body::answer(asked.check(), &parser.written(), within, parser.budget)
            };
            parser.tells(parser.method, asked, first, &body.ok_or(SPENT)?, is_only);
            Ok(())
        });
        self.yields = before;
        self.lambdas = lambdas;
        read?;
        Ok(self.node(Node::Function))
    }

    /// `a ? b : c`
    fn choice(&mut self) -> Result<Id> {
        let mut any = Vec::new();
        loop {
            let first = self.sum()?;
            if !self.takes(b'?')? {
                if any.is_empty() {
                    return Ok(first);
                }
                any.push(first);
                break;
            }
            any.push(self.expression()?);
            self.wants(b':')?;
            if self.is_lambda()? {
                any.push(self.lambda()?);
                break;
            }
        }
        let any = self.list(&any);
        Ok(self.node(Node::Any(any)))
    }

    /// Values with signs between them. Only what is added matters here.
    fn sum(&mut self) -> Result<Id> {
        let mut all = vec![self.unary()?];
        let mut shift = None;
        // It says yes or no, or is a number that isn't told.
        let mut is_other = false;
        loop {
            match self.what() {
                What::Sign(b'+') => {
                    self.next()?;
                    is_other |= shift.is_some();
                    all.push(self.unary()?);
                }
                What::Sign(sign @ (b'*' | b'/' | b'%')) => {
                    self.next()?;
                    let by = self.unary()?;
                    is_other |= shift.is_some();
                    let last = all.last_mut().ok_or(NOT_JAVA)?;
                    let node = match (self.unit.node(*last), self.unit.node(by)) {
                        (Node::Number(one), Node::Number(other)) if sign == b'*' => {
                            one.checked_mul(other).map_or(Node::Unknown, Node::Number)
                        }
                        _ => Node::Unknown,
                    };
                    self.unit.nodes.push(node);
                    *last = self.unit.nodes.len() as Id - 1;
                }
                What::Sign(SHIFT_LEFT) => {
                    self.next()?;
                    let right = self.unary()?;
                    if let [left] = all[..] {
                        is_other |= shift.is_some();
                        shift = match (self.unit.node(left), self.unit.node(right)) {
                            (Node::Number(left), Node::Number(right)) => {
                                Some(left.wrapping_shl(right as u32))
                            }
                            _ => None,
                        };
                        is_other |= shift.is_none();
                    } else {
                        is_other = true;
                    }
                }
                What::Sign(b'-' | b'&' | b'|' | b'^' | b'<' | b'>' | LOGIC | COMPARES) => {
                    is_other = true;
                    self.next()?;
                    // `>>`, `>>>`, and `>>=`, which sets what is before.
                    while matches!(self.what(), What::Sign(b'>' | COMPARES)) {
                        self.next()?;
                    }
                    if self.is_lambda()? {
                        self.lambda()?;
                    } else {
                        self.unary()?;
                    }
                }
                What::Name("instanceof") => {
                    is_other = true;
                    self.next()?;
                    self.pattern()?;
                }
                _ => break,
            }
        }
        if is_other {
            return Ok(self.node(Node::Unknown));
        }
        if let Some(shifted) = shift {
            return Ok(self.node(Node::Number(shifted)));
        }
        if let [one] = all[..] {
            return Ok(one);
        }
        let numbers = all.iter().map(|id| match self.unit.node(*id) {
            Node::Number(number) => Some(number),
            _ => None,
        });
        if let Some(numbers) = numbers.collect::<Option<Vec<_>>>() {
            let sum = numbers.into_iter().try_fold(0_i32, i32::checked_add);
            return Ok(self.node(sum.map_or(Node::Unknown, Node::Number)));
        }
        let all = self.list(&all);
        Ok(self.node(Node::Join(all)))
    }

    /// `String text`, `Point(var x, var y)`.
    fn pattern(&mut self) -> Result<()> {
        self.modifiers()?;
        let kind = self.kind()?.ok_or(NOT_JAVA)?;
        if self.takes(b'(')? {
            while !self.takes(b')')? {
                self.deeper(Self::pattern)?;
                if !self.takes(b',')? && !self.is(b')') {
                    return Err(NOT_JAVA);
                }
            }
        }
        if let What::Name(name) = self.what() {
            if !RESERVED.contains(&name) {
                self.next()?;
                let value = self.node(Node::Unknown);
                self.declare(name, kind, Some(value));
            }
        }
        Ok(())
    }

    fn unary(&mut self) -> Result<Id> {
        match self.what() {
            What::Sign(sign @ (b'+' | b'-' | b'!' | b'~' | STEP)) => {
                self.next()?;
                let value = self.deeper(Self::unary)?;
                Ok(match (sign, self.unit.node(value)) {
                    (b'-', Node::Number(number)) => {
                        self.node(number.checked_neg().map_or(Node::Unknown, Node::Number))
                    }
                    (b'+', _) => value,
                    _ => self.node(Node::Unknown),
                })
            }
            What::Sign(b'(') => match self.cast()? {
                Some(value) => Ok(value),
                None => {
                    self.next()?;
                    let value = self.expression()?;
                    self.wants(b')')?;
                    self.behind(value)
                }
            },
            _ => {
                let value = self.primary()?;
                self.behind(value)
            }
        }
    }

    /// `(String) value`, if that stands here.
    fn cast(&mut self) -> Result<Option<Id>> {
        let start = self.at;
        let before = self.unit.type_uses.len();
        self.next()?;
        let Some(kind) = self.kind()? else {
            self.at = start;
            return Ok(None);
        };
        while self.is(b'&') {
            self.next()?;
            if self.kind()?.is_none() {
                break;
            }
        }
        if !self.takes(b')')? {
            self.at = start;
            self.unit.type_uses.truncate(before);
            return Ok(None);
        }
        let is_primitive = kind.arrays == 0 && {
            let name = self.program.name(kind.name);
            PRIMITIVES.contains(&name)
        };
        let is_value = match self.what() {
            What::Name(word) => word != "instanceof",
            What::Text(_) | What::Block(_) | What::Number(_) => true,
            What::Sign(b'(' | b'!' | b'~') => true,
            What::Sign(b'+' | b'-' | STEP) => is_primitive,
            _ => false,
        };
        if !is_value {
            self.at = start;
            self.unit.type_uses.truncate(before);
            return Ok(None);
        }
        let value = if self.is_lambda()? {
            self.lambda()?
        } else {
            self.deeper(Self::unary)?
        };
        if is_primitive {
            return Ok(Some(value));
        }
        // As if it was put into a variable of that type.
        let class = self.class.unwrap_or_default();
        self.unit.variables.push(Variable {
            name: kind.name,
            class,
            kind,
            values: vec![value],
            parameter: None,
        });
        let number = self.unit.variables.len() as u32 - 1;
        Ok(Some(self.node(Node::Local(number))))
    }

    fn primary(&mut self) -> Result<Id> {
        let line = self.line();
        let node = match self.next()? {
            What::Text(text) => self.text(line, unescaped(text)),
            What::Block(text) => self.text(line, block(text)),
            What::Number(number) => value(number).map_or(Node::Unknown, Node::Number),
            What::Name("true") => Node::Truth(true),
            What::Name("false") => Node::Truth(false),
            What::Name("null") => Node::Nothing,
            What::Name(word @ ("this" | "super")) => {
                if self.is(b'(') {
                    let arguments = self.arguments()?;
                    let name = format!("<{word}>");
                    return Ok(self.call(None, None, &name, arguments, line));
                }
                Node::This
            }
            What::Name("new") => return self.creation(line),
            What::Name("switch") => {
                self.at -= 1;
                return self.switch();
            }
            What::Name(word) if RESERVED.contains(&word) => return Err(NOT_JAVA),
            What::Name(word) => {
                if self.is(b'(') {
                    let arguments = self.arguments()?;
                    return Ok(self.call(None, None, word, arguments, line));
                }
                if self.is_type(word)? {
                    Node::Unknown
                } else {
                    let known = self.scopes.iter().rev().find_map(|scope| scope.get(word));
                    match known {
                        Some(variable) => Node::Local(*variable),
                        None => {
                            let name = self.number_of(word);
                            return Ok(self.reference(Node::Name(name), line));
                        }
                    }
                }
            }
            _ => return Err(NOT_JAVA),
        };
        Ok(self.node(node))
    }

    fn reference(&mut self, node: Node, line: u32) -> Id {
        let id = self.node(node);
        if matches!(node, Node::Field(..)) || self.imports_members {
            self.unit.references.push(Reference {
                id,
                method: self.method,
                line,
                is_qualifier: self.is(b'.'),
            });
        }
        id
    }

    /// `int[]::new`, `List<String>::size`: a type that can't be anything else,
    /// of which the start was read.
    fn is_type(&mut self, word: &str) -> Result<bool> {
        let is_primitive = PRIMITIVES.contains(&word);
        let is_array = self.is(b'[') && self.ahead(1) == What::Sign(b']');
        if !is_primitive && !is_array && !self.is(b'<') {
            return Ok(false);
        }
        let start = self.at;
        let before = self.unit.type_uses.len();
        self.at -= 1;
        let is_type = self.kind()?.is_some()
            && (self.is(HANDLE) || self.is(b'.') && self.ahead(1) == What::Name("class"));
        if !is_type {
            self.at = start;
            self.unit.type_uses.truncate(before);
        }
        Ok(is_type)
    }

    fn text(&mut self, line: u32, text: Option<String>) -> Node {
        let Some(text) = text else {
            return Node::Unknown;
        };
        let name = self.number_of(&text);
        if text.len() < 64 && !choice(&text).is_empty() {
            let class = self.class.unwrap_or_default();
            self.unit.names.push((name, class, line));
        }
        Node::Text(name)
    }

    fn arguments(&mut self) -> Result<Ids> {
        self.wants(b'(')?;
        let mut all = Vec::new();
        while !self.takes(b')')? {
            all.push(self.expression()?);
            if !self.takes(b',')? && !self.is(b')') {
                return Err(NOT_JAVA);
            }
        }
        Ok(self.list(&all))
    }

    fn call(
        &mut self,
        on: Option<Id>,
        made: Option<Type>,
        name: &str,
        arguments: Ids,
        line: u32,
    ) -> Id {
        let name = self.number_of(name);
        let method = self.method;
        self.unit.calls.push(Call {
            method,
            on,
            made,
            is_nameless: false,
            name,
            arguments,
            line,
            receiver: None,
            has_outer_receiver: false,
        });
        let number = self.unit.calls.len() as u32 - 1;
        self.node(Node::Call(number))
    }

    /// Behind `new`.
    fn creation(&mut self, line: u32) -> Result<Id> {
        let name = self.type_name()?.ok_or(NOT_JAVA)?;
        let mut kind = Type {
            name: self.number_of(&name),
            arrays: 0,
        };
        self.annotations()?;
        if self.is(b'[') {
            while self.is(b'[') {
                kind.arrays = kind.arrays.saturating_add(1);
                self.next()?;
                if !self.is(b']') {
                    self.expression()?;
                }
                self.wants(b']')?;
            }
            let value = if self.is(b'{') {
                self.value()?
            } else {
                self.node(Node::Nothing)
            };
            self.unit.arrays.insert(value, kind);
            return Ok(value);
        }
        let arguments = self.arguments()?;
        let made = self.call(None, Some(kind), "<init>", arguments, line);
        if self.is(b'{') {
            if let Node::Call(call) = self.unit.node(made) {
                self.unit.calls[call as usize].is_nameless = true;
            }
            self.nameless(kind)?;
        }
        Ok(made)
    }

    /// A class that is made where it is used.
    fn nameless(&mut self, above: Type) -> Result<()> {
        let class = self.class.ok_or(NOT_JAVA)?;
        let count = self.nameless.entry(class).or_default();
        *count += 1;
        let outer = self.unit.classes[class as usize].path;
        let path = format!("{}${count}", self.program.name(outer));
        self.deeper(|parser| parser.body(&path, "", vec![above], "class", None))
    }

    /// All that is done with a value: `.name`, `.call()`, `[1]`, `::name`.
    fn behind(&mut self, mut value: Id) -> Result<Id> {
        loop {
            match self.what() {
                What::Sign(b'.') => {
                    self.next()?;
                    if self.is(b'<') && !self.type_arguments()? {
                        return Err(NOT_JAVA);
                    }
                    let line = self.line();
                    let word = self.word()?;
                    value = match word {
                        "new" => self.creation(line)?,
                        "class" => self.node(Node::Class(value)),
                        "this" if !self.is(b'(') => {
                            let receiver = self.node(Node::This);
                            self.unit.qualified_this.insert(receiver, value);
                            receiver
                        }
                        "super" if !self.is(b'(') => self.node(Node::This),
                        _ if self.is(b'(') => {
                            let arguments = self.arguments()?;
                            self.call(Some(value), None, word, arguments, line)
                        }
                        _ => {
                            let name = self.number_of(word);
                            self.reference(Node::Field(value, name), line)
                        }
                    };
                }
                What::Sign(b'[') if self.ahead(1) == What::Sign(b']') => {
                    // `Map.Entry[]::new`, `Map.Entry[].class`
                    self.next()?;
                    self.next()?;
                    value = self.node(Node::Unknown);
                }
                What::Sign(b'[') => {
                    self.next()?;
                    self.expression()?;
                    self.wants(b']')?;
                }
                What::Sign(b'<') if matches!(self.unit.node(value), Node::Field(..)) => {
                    // `Map.Entry<String, String>::getKey`
                    let start = self.at;
                    if !self.type_arguments()? || !matches!(self.what(), What::Sign(HANDLE | b'['))
                    {
                        self.at = start;
                        return Ok(value);
                    }
                }
                What::Sign(STEP) => {
                    self.next()?;
                    value = self.node(Node::Unknown);
                }
                What::Sign(HANDLE) => {
                    let line = self.line();
                    self.next()?;
                    if self.is(b'<') && !self.type_arguments()? {
                        return Err(NOT_JAVA);
                    }
                    let name = match self.word()? {
                        "new" => "<init>",
                        name => name,
                    };
                    let name = self.number_of(name);
                    let at = self.node(Node::Function);
                    let method = self.method;
                    self.unit.handles.push(Handle {
                        on: value,
                        name,
                        at,
                        is_alone: false,
                        method,
                        line,
                    });
                    value = at;
                }
                _ => return Ok(value),
            }
        }
    }
}

/// The same with all 64 bits, in every way to write it.
fn wide(number: &str) -> Option<u64> {
    let number = number.replace('_', "").to_ascii_lowercase();
    let number = number.trim_end_matches('l');
    let (digits, base) = match number.as_bytes() {
        [b'0', b'x', ..] => (&number[2..], 16),
        [b'0', b'b', ..] => (&number[2..], 2),
        [b'0', _, ..] => (&number[1..], 8),
        _ => (number, 10),
    };
    u64::from_str_radix(digits, base).ok()
}

/// Whether this may be a constant that a library has for an algorithm.
fn is_constant(word: &str) -> bool {
    word.starts_with(|c: char| c.is_ascii_uppercase())
        && (word.contains(|c: char| c.is_ascii_digit())
            || matches!(word, "ECDH_ES" | "EdDSA" | "RSA_OAEP"))
}

fn value(number: &str) -> Option<i32> {
    let number = number.replace('_', "").to_ascii_lowercase();
    let number = number.trim_end_matches('l');
    match number.strip_prefix("0x") {
        Some(digits) => i32::from_str_radix(digits, 16).ok(),
        None => number.parse().ok(),
    }
}
