//! Kotlin source (Kotlin language specification, "Syntax and grammar"), told in
//! the same words as Java's, since both become the same classes and use each
//! other. A line's end matters here, and every block gives its last value.

mod checks;

use super::{
    names::choice,
    parse::{
        count_lines, is_line_end, Call, Class, Field, Handle, Id, Ids, Import, Method, Node,
        Reference, Set, Type, Unit, Variable, PRIMITIVES,
    },
    program::{Name, Program},
};
use crate::{crypto::name as short, Budget, SPENT};
use std::collections::{HashMap, HashSet};

type Result<T> = std::result::Result<T, &'static str>;

const NOT_KOTLIN: &str = "could not be read as Kotlin";
const TOO_DEEP: &str = "nests deeper than it is read";
const TOO_LARGE: &str = "has more code in it than is read of one file";
/// Real code stays under fifty.
const MAX_DEPTH: usize = 100;
/// The largest files that people generate have a tenth of these.
const MAX_TOKENS: usize = 4 << 20;

#[derive(Clone, Copy, PartialEq, Debug)]
enum What<'a> {
    Name(&'a str),
    /// A name in backticks, which is never a word of the language.
    Quoted(&'a str),
    /// A part of a text as it is written, between two of `QUOTE`.
    Text(&'a str),
    /// The same of a text in three quotes, where nothing is escaped.
    Raw(&'a str),
    Letter,
    Number(&'a str),
    /// One character that says something, or one of those below.
    Sign(u8),
    End,
}

/// `->`, `::`, `..`, `++` or `--`, `&&` or `||`, and all that compare.
const ARROW: u8 = b'A';
const HANDLE: u8 = b'H';
const RANGE: u8 = b'R';
const STEP: u8 = b'S';
const LOGIC: u8 = b'L';
const COMPARES: u8 = b'C';
/// `+=`, and the others like it.
const ADDS: u8 = b'P';
const SETS: u8 = b'O';
/// `?:` and `!!`.
const ELSE: u8 = b'E';
const SURE: u8 = b'B';
/// Where a text starts and ends, and what is before a name in it.
const QUOTE: u8 = b'"';
const INSERT: u8 = b'$';

#[derive(Clone, Copy)]
struct Token<'a> {
    what: What<'a>,
    line: u32,
    /// Whether it is the first of its line.
    is_first: bool,
}

/// What the tokens are in: a text with one or three quotes, or code in one.
enum Inside {
    Text,
    Raw,
    Code { open: usize },
}

struct Tokens<'a> {
    text: &'a str,
    at: usize,
    line: u32,
    is_first: bool,
    inside: Vec<Inside>,
    out: Vec<Token<'a>>,
}

fn is_name(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte >= 0x80
}

/// Where a line ends, which can be written with any of `\n`, `\r\n` and `\r`.
fn line_end(text: &str) -> usize {
    text.find(['\n', '\r']).unwrap_or(text.len())
}

impl<'a> Tokens<'a> {
    fn read(text: &'a str) -> Result<Vec<Token<'a>>> {
        let mut tokens = Self {
            text,
            at: 0,
            line: 1,
            is_first: true,
            inside: Vec::new(),
            out: Vec::new(),
        };
        if text.starts_with("#!") {
            tokens.at = line_end(text);
        }
        while tokens.at < text.len() {
            match tokens.inside.last() {
                Some(Inside::Text) => tokens.text(false)?,
                Some(Inside::Raw) => tokens.text(true)?,
                _ => tokens.code()?,
            }
            if tokens.out.len() > MAX_TOKENS {
                return Err(TOO_LARGE);
            }
        }
        if tokens.inside.is_empty() {
            Ok(tokens.out)
        } else {
            Err(NOT_KOTLIN)
        }
    }

    fn add(&mut self, what: What<'a>, length: usize) -> Result<()> {
        self.out.push(Token {
            what,
            line: self.line,
            is_first: std::mem::take(&mut self.is_first),
        });
        let taken = self.text.get(self.at..self.at + length);
        self.line += count_lines(taken.ok_or(NOT_KOTLIN)?.as_bytes());
        self.at += length;
        Ok(())
    }

    /// The part of a text up to what is put into it, or to its end.
    fn text(&mut self, is_raw: bool) -> Result<()> {
        let bytes = &self.text.as_bytes()[self.at..];
        let mut end = 0;
        loop {
            match bytes.get(end).ok_or(NOT_KOTLIN)? {
                b'\\' if !is_raw => end += 2,
                b'\n' | b'\r' if !is_raw => return Err(NOT_KOTLIN),
                b'"' if !is_raw || bytes[end..].starts_with(b"\"\"\"") => break,
                b'$' if bytes.get(end + 1).is_some_and(|next| {
                    is_name(*next) && !next.is_ascii_digit() || *next == b'{'
                }) =>
                {
                    break
                }
                _ => end += 1,
            }
        }
        // Quotes just before the end belong to the text.
        while is_raw && bytes[end..].starts_with(b"\"\"\"\"") {
            end += 1;
        }
        let part = self.text.get(self.at..self.at + end).ok_or(NOT_KOTLIN)?;
        if end > 0 {
            self.add(
                if is_raw {
                    What::Raw(part)
                } else {
                    What::Text(part)
                },
                end,
            )?;
        }
        if bytes[end] == b'"' {
            self.inside.pop();
            return self.add(What::Sign(QUOTE), if is_raw { 3 } else { 1 });
        }
        self.add(What::Sign(INSERT), 1)?;
        if bytes[end + 1] == b'{' {
            self.inside.push(Inside::Code { open: 0 });
            return self.add(What::Sign(b'{'), 1);
        }
        let name = &bytes[end + 1..];
        let length = name.iter().take_while(|byte| is_name(**byte)).count();
        let name = &self.text[self.at..self.at + length];
        self.add(What::Name(name), length)
    }

    fn code(&mut self) -> Result<()> {
        let text = &self.text[self.at..];
        let rest = text.as_bytes();
        match rest[0] {
            byte if is_line_end(byte, rest.get(1)) => {
                self.is_first = true;
                self.line += 1;
                self.at += 1;
                Ok(())
            }
            b' ' | b'\t' | b'\r' | 0x0c => {
                self.at += 1;
                Ok(())
            }
            b'/' if rest.starts_with(b"//") => {
                self.at += line_end(text);
                Ok(())
            }
            b'/' if rest.starts_with(b"/*") => {
                let length = comment(rest).ok_or(NOT_KOTLIN)?;
                let lines = count_lines(&rest[..length]);
                self.line += lines;
                self.is_first |= lines > 0;
                self.at += length;
                Ok(())
            }
            b'"' if rest.starts_with(b"\"\"\"") => {
                self.inside.push(Inside::Raw);
                self.add(What::Sign(QUOTE), 3)
            }
            b'"' => {
                self.inside.push(Inside::Text);
                self.add(What::Sign(QUOTE), 1)
            }
            b'\'' => {
                let mut end = 1;
                while *rest.get(end).ok_or(NOT_KOTLIN)? != b'\'' {
                    end += if rest[end] == b'\\' { 2 } else { 1 };
                }
                self.add(What::Letter, end + 1)
            }
            b'`' => {
                let end = text[1..].find('`').ok_or(NOT_KOTLIN)?;
                self.add(What::Quoted(&text[1..=end]), end + 2)
            }
            // `.5`, which nothing else begins with.
            b'.' if rest.get(1).is_some_and(u8::is_ascii_digit) => {
                let length = 1 + number(&rest[1..]);
                self.add(What::Number(&text[..length]), length)
            }
            b'0'..=b'9' => {
                let length = number(rest);
                self.add(What::Number(&text[..length]), length)
            }
            byte if is_name(byte) => {
                let length = rest.iter().take_while(|byte| is_name(**byte)).count();
                self.add(What::Name(&text[..length]), length)
            }
            byte => {
                let (length, sign) = sign(rest);
                if let Some(Inside::Code { open }) = self.inside.last_mut() {
                    match byte {
                        b'{' => *open += 1,
                        b'}' if *open == 0 => {
                            self.inside.pop();
                        }
                        b'}' => *open -= 1,
                        _ => {}
                    }
                }
                self.add(What::Sign(sign), length)
            }
        }
    }
}

/// How long a comment is, with those that are inside of it.
fn comment(rest: &[u8]) -> Option<usize> {
    let (mut at, mut open) = (0, 0_usize);
    loop {
        match rest.get(at..at + 2)? {
            b"/*" => {
                open += 1;
                at += 2;
            }
            b"*/" => {
                open -= 1;
                at += 2;
                if open == 0 {
                    return Some(at);
                }
            }
            _ => at += 1,
        }
    }
}

fn number(bytes: &[u8]) -> usize {
    let is_hex = bytes.starts_with(b"0x") || bytes.starts_with(b"0X");
    let mut at = 0;
    while let Some(byte) = bytes.get(at) {
        let is_part = byte.is_ascii_alphanumeric()
            || *byte == b'_'
            // `1.5`, but neither `1..2` nor `1.toString()`.
            || *byte == b'.' && bytes.get(at + 1).is_some_and(u8::is_ascii_digit)
            || matches!(byte, b'+' | b'-') && !is_hex && matches!(bytes[at - 1], b'e' | b'E');
        if !is_part {
            break;
        }
        at += 1;
    }
    at
}

fn sign(rest: &[u8]) -> (usize, u8) {
    const SIGNS: &[(&[u8], u8)] = &[
        (b"===", COMPARES),
        (b"!==", COMPARES),
        (b"..<", RANGE),
        (b"..", RANGE),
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
        // Which of both it is doesn't matter for where a value comes from.
        (b"?.", b'.'),
        (b"?:", ELSE),
        (b"!!", SURE),
    ];
    // `String?::length` has a type before it.
    let known = SIGNS
        .iter()
        .find(|(text, _)| rest.starts_with(text) && !rest.starts_with(b"?::"));
    known.map_or((1, rest[0]), |(text, sign)| (text.len(), *sign))
}

/// What a part of a text says. `None` for what isn't written as Kotlin has it.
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
            'u' => {
                let rest = chars.as_str();
                let digits = rest.get(..4)?;
                chars = rest[4..].chars();
                char::from_u32(u32::from_str_radix(digits, 16).ok()?)?
            }
            other => other,
        });
    }
    Some(out)
}

/// Words that nothing is called by, unless it is in backticks.
const RESERVED: &[&str] = &[
    "as",
    "break",
    "class",
    "continue",
    "do",
    "else",
    "false",
    "for",
    "fun",
    "if",
    "in",
    "interface",
    "is",
    "null",
    "object",
    "package",
    "return",
    "super",
    "this",
    "throw",
    "true",
    "try",
    "typealias",
    "val",
    "var",
    "when",
    "while",
];

const MODIFIERS: &[&str] = &[
    "abstract",
    "actual",
    "annotation",
    "companion",
    "const",
    "crossinline",
    "data",
    "enum",
    "expect",
    "external",
    "final",
    "infix",
    "inline",
    "inner",
    "internal",
    "lateinit",
    "noinline",
    "open",
    "operator",
    "out",
    "override",
    "private",
    "protected",
    "public",
    "reified",
    "sealed",
    "suspend",
    "tailrec",
    "value",
    "vararg",
];

/// The types that Kotlin has other names for than Java.
const TYPES: &[(&str, &str)] = &[
    ("Any", "Object"),
    ("Boolean", "boolean"),
    ("Byte", "byte"),
    ("Char", "char"),
    ("Double", "double"),
    ("Float", "float"),
    ("Int", "int"),
    ("Long", "long"),
    ("Short", "short"),
    ("Unit", "void"),
];

/// Functions that give a list of what they are given.
const LISTS: &[&str] = &[
    "arrayListOf",
    "arrayOf",
    "hashSetOf",
    "linkedSetOf",
    "listOf",
    "listOfNotNull",
    "mapOf",
    "mutableListOf",
    "mutableMapOf",
    "mutableSetOf",
    "sequenceOf",
    "setOf",
];

/// The type of a value that says it by itself.
pub(super) const INFERRED: &str = "var";

#[derive(Default, Clone, Copy)]
struct Modifiers {
    is_private: bool,
    is_open: bool,
    is_abstract: bool,
    is_const: bool,
    is_companion: bool,
    is_enum: bool,
    is_vararg: bool,
    is_override: bool,
}

struct Parser<'a, 'b> {
    tokens: Vec<Token<'a>>,
    at: usize,
    /// Where each bracket is closed.
    closes: Vec<u32>,
    budget: &'b Budget,
    program: &'b mut Program,
    unit: Unit,
    /// The variables that can be seen, by the block they are in.
    scopes: Vec<HashMap<&'a str, u32>>,
    method: u32,
    class: u32,
    /// Whether a function is being read, and not what a class has.
    is_code: bool,
    is_interface: bool,
    /// What a call without anything before it can be on: `x.apply { init() }`.
    receivers: Vec<Id>,
    /// A block here is not for what stands before it.
    ends_at_block: bool,
    /// What each function without a name gives where it says so.
    given: Vec<Vec<Id>>,
    depth: usize,
    /// Values and variables that can only be numbers.
    numbers: HashSet<Id>,
    counts: HashSet<u32>,
    /// What a name of an import is at the place that it is from.
    renamed: HashMap<Name, Name>,
    /// How many classes without a name each class has.
    nameless: HashMap<u32, usize>,
    /// The first of the two methods that set what each class has.
    setters: Vec<u32>,
}

/// The class that has what a file declares outside of all classes: `AuthKt`.
fn file_class(path: &str) -> String {
    let file = path.rsplit('/').next().unwrap_or(path);
    let stem = file.split_once('.').map_or(file, |(stem, _)| stem);
    let mut out = String::new();
    for (at, c) in stem.chars().enumerate() {
        match c {
            _ if at == 0 => out.extend(c.to_uppercase()),
            _ if c.is_alphanumeric() || c == '_' => out.push(c),
            _ => out.push('_'),
        }
    }
    out + "Kt"
}

pub(super) fn parse(
    path: &str,
    text: &str,
    budget: &Budget,
    program: &mut Program,
) -> Result<Unit> {
    let mut tokens = Tokens::read(text.trim_start_matches('\u{feff}'))?;
    let mut closes = vec![0; tokens.len()];
    let mut open = Vec::new();
    for (at, token) in tokens.iter_mut().enumerate() {
        // Lines only end things in curly brackets.
        token.is_first &= !matches!(open.last(), Some((_, b'(' | b'[')));
        match token.what {
            What::Sign(sign @ (b'(' | b'[' | b'{')) => open.push((at, sign)),
            What::Sign(sign @ (b')' | b']' | b'}')) => {
                let (from, with) = open.pop().ok_or(NOT_KOTLIN)?;
                if !matches!((with, sign), (b'(', b')') | (b'[', b']') | (b'{', b'}')) {
                    return Err(NOT_KOTLIN);
                }
                closes[from] = u32::try_from(at).map_err(|_| NOT_KOTLIN)?;
            }
            _ => {}
        }
    }
    if !open.is_empty() {
        return Err(NOT_KOTLIN);
    }
    let unit = Unit {
        is_kotlin: true,
        ..Unit::default()
    };
    let mut parser = Parser {
        tokens,
        at: 0,
        closes,
        budget,
        program,
        unit,
        scopes: Vec::new(),
        method: 0,
        class: 0,
        is_code: false,
        is_interface: false,
        receivers: Vec::new(),
        ends_at_block: false,
        given: Vec::new(),
        depth: 0,
        numbers: HashSet::new(),
        renamed: HashMap::new(),
        counts: HashSet::new(),
        nameless: HashMap::new(),
        setters: Vec::new(),
    };
    parser.file(path)?;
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

    /// Whether something else can start here: on a line of its own.
    fn is_new_line(&self) -> bool {
        self.tokens.get(self.at).is_none_or(|token| token.is_first)
    }

    fn line(&self) -> u32 {
        let token = self.tokens.get(self.at).or(self.tokens.last());
        token.map_or(1, |token| token.line)
    }

    fn next(&mut self) -> Result<What<'a>> {
        self.budget.spend(4).ok_or(SPENT)?;
        let what = self.what();
        if what == What::End {
            return Err(NOT_KOTLIN);
        }
        self.at += 1;
        Ok(what)
    }

    /// Whether it is a function without a name: `fun Request.(name: String)`. It
    /// has only a type before its parameters.
    fn is_unnamed(&self) -> bool {
        let at = self.parameters_at(self.at + 1);
        at.is_some_and(|at| at == self.at + 1 || self.tokens[at - 1].what == What::Sign(b'.'))
    }

    /// Where the parameters of a function start, looking from behind `fun`.
    fn parameters_at(&self, from: usize) -> Option<usize> {
        let is = |at: usize, sign: u8| {
            self.tokens
                .get(at)
                .is_some_and(|token| token.what == What::Sign(sign))
        };
        let mut at = from;
        while let Some(token) = self.tokens.get(at) {
            match token.what {
                What::Sign(b'(') => {
                    let after = self.closes[at] as usize + 1;
                    // `fun (() -> Unit).name()`
                    if !is(after, b'.') {
                        return Some(at);
                    }
                    at = after;
                }
                What::Name(_) | What::Quoted(_) => at += 1,
                What::Sign(b'.' | b'?' | b'<' | b'>' | b',' | b'*' | b':' | b'&') => at += 1,
                _ => break,
            }
        }
        None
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
            Err(NOT_KOTLIN)
        }
    }

    /// A name that is given to something.
    fn word(&mut self) -> Result<&'a str> {
        match self.next()? {
            What::Quoted(name) => Ok(name),
            What::Name(name) if !RESERVED.contains(&name) => Ok(name),
            _ => Err(NOT_KOTLIN),
        }
    }

    fn close(&self) -> Result<usize> {
        match self.closes.get(self.at) {
            Some(0) | None => Err(NOT_KOTLIN),
            Some(at) => Ok(*at as usize),
        }
    }

    /// What is behind the brackets that open this far ahead.
    fn after_brackets(&self, count: usize) -> Result<What<'a>> {
        match self.closes.get(self.at + count) {
            Some(0) | None => Err(NOT_KOTLIN),
            Some(close) => {
                let token = self.tokens.get(*close as usize + 1);
                Ok(token.map_or(What::End, |token| token.what))
            }
        }
    }

    /// Past the bracket that closes the one here.
    fn skip(&mut self) -> Result<()> {
        self.at = self.close()? + 1;
        Ok(())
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

    fn inferred(&mut self) -> Type {
        Type {
            name: self.number_of(INFERRED),
            arrays: 0,
        }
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

    /// Any of these values, which is unknown if there are none.
    fn any(&mut self, ids: &[Id]) -> Id {
        match ids {
            [] => self.node(Node::Unknown),
            [one] => *one,
            _ => {
                let all = self.list(ids);
                self.node(Node::Any(all))
            }
        }
    }

    fn declare(&mut self, name: &'a str, kind: Type, value: Option<Id>) -> u32 {
        let number = self.unit.variables.len() as u32;
        let called = self.number_of(name);
        self.unit.variables.push(Variable {
            name: called,
            class: self.class,
            kind,
            values: value.into_iter().collect(),
            parameter: None,
        });
        if is_number(self.program.name(kind.name))
            || value.is_some_and(|value| self.counts((value, self.unit.node(value))))
        {
            self.counts.insert(number);
        }
        if let Some(scope) = self.scopes.last_mut() {
            scope.insert(name, number);
        }
        number
    }

    fn file(&mut self, path: &str) -> Result<()> {
        let mut name = file_class(path);
        let (mut given, mut is_part) = (None, false);
        // Those of what comes first in a file without a package stay.
        while self.is(b'@') && self.ahead(1) == What::Name("file") {
            // `@file:JvmName("Auth")`
            let start = self.at;
            self.annotation()?;
            let mut last = "";
            for at in start + 1..self.at {
                match self.tokens[at].what {
                    What::Name(name) => last = name,
                    What::Text(own) if last == "JvmName" && given.is_none() => given = Some(own),
                    _ => {}
                }
                is_part |= last == "JvmMultifileClass";
            }
        }
        if let Some(own) = given {
            // Several files can make one class, and each has its own part of it.
            name = match is_part {
                true => format!("{own}__{name}"),
                false => own.to_owned(),
            };
        }
        if self.takes_word("package")? {
            let (package, _) = self.dotted()?;
            self.unit.package = format!("{}/", short(&package).replace('.', "/"));
        }
        self.takes(b';')?;
        while self.takes_word("import")? {
            let (path, is_all) = self.dotted()?;
            let alias = match self.takes_word("as")? {
                true => Some(self.word()?),
                false => None,
            };
            let last = path.rsplit('.').next().unwrap_or(&path);
            let last = alias.map(|_| self.number_of(last));
            let alias = alias.map(|alias| self.number_of(alias));
            self.renamed.extend(alias.zip(last));
            let path = self.number_of(&path);
            self.unit.imports.push(Import {
                path,
                // It can be a class, or something that a package or object has.
                is_static: false,
                is_all,
                is_implicit: false,
                alias,
            });
            self.takes(b';')?;
        }
        self.type_names()?;
        let path = format!("{}{name}", self.unit.package);
        self.class(&path, "", None, Vec::new());
        self.unit.classes[0].is_file = true;
        self.scoped(|parser| {
            while parser.what() != What::End {
                parser.member()?;
            }
            Ok(())
        })
    }

    /// `java.util.List`, and whether a star is behind it.
    fn dotted(&mut self) -> Result<(String, bool)> {
        let mut out = String::new();
        loop {
            match self.next()? {
                What::Name(word) | What::Quoted(word) => out.push_str(word),
                _ => return Err(NOT_KOTLIN),
            }
            if self.is_new_line() || !self.takes(b'.')? {
                return Ok((out, false));
            }
            if self.takes(b'*')? {
                return Ok((out, true));
            }
            out.push('.');
        }
    }

    /// `@Name(…)`, `@get:Name`, `@[Name Other]`
    fn annotation(&mut self) -> Result<()> {
        self.wants(b'@')?;
        if matches!(self.what(), What::Name(_)) && self.ahead(1) == What::Sign(b':') {
            self.at += 2;
        }
        if self.is(b'[') {
            return self.annotation_values();
        }
        self.dotted()?;
        if self.is(b'<') && !self.type_arguments()? {
            return Err(NOT_KOTLIN);
        }
        let token = self.tokens.get(self.at);
        if self.is(b'(') && token.is_some_and(|token| !token.is_first) {
            self.annotation_values()?;
        }
        Ok(())
    }

    fn annotation_values(&mut self) -> Result<()> {
        let end = self.close()?;
        let class = self.class;
        super::parse::annotation_types(
            &self.tokens[self.at + 1..end],
            |token| match token.what {
                What::Name(name) | What::Quoted(name) => Some(name),
                _ => None,
            },
            |token| token.what == What::Sign(b'.'),
            |token| token.what == What::Sign(HANDLE),
            |_, _| false,
            self.budget,
            |path| {
                self.unit
                    .type_uses
                    .push((class, self.program.number(&short(path))))
            },
        )?;
        self.at = end + 1;
        Ok(())
    }

    fn modifiers(&mut self) -> Result<Modifiers> {
        let mut out = Modifiers::default();
        loop {
            match self.what() {
                What::Sign(b'@') => self.annotation()?,
                // `context(log: Log) fun save()`
                What::Name("context")
                    if self.ahead(1) == What::Sign(b'(')
                        && matches!(self.after_brackets(1)?, What::Name(word)
                            if MODIFIERS.contains(&word) || matches!(word, "fun" | "val" | "var")) =>
                {
                    self.next()?;
                    self.skip()?;
                }
                What::Name(word) if MODIFIERS.contains(&word) => {
                    // All of these can be names too.
                    let is_one = matches!(self.ahead(1), What::Name(_) | What::Quoted(_))
                        || self.ahead(1) == What::Sign(b'@');
                    if !is_one || matches!(self.ahead(1), What::Name("in" | "is" | "as")) {
                        return Ok(out);
                    }
                    out.is_private |= word == "private";
                    out.is_open |= matches!(word, "open" | "abstract" | "override" | "expect");
                    out.is_abstract |= matches!(word, "abstract" | "expect");
                    out.is_const |= word == "const";
                    out.is_companion |= word == "companion";
                    out.is_enum |= word == "enum";
                    out.is_vararg |= word == "vararg";
                    out.is_override |= word == "override";
                    self.next()?;
                }
                _ => return Ok(out),
            }
        }
    }

    /// A type, if one stands here. It goes back to where it was otherwise.
    fn kind(&mut self) -> Result<Option<Type>> {
        let start = self.at;
        let before = self.unit.type_uses.len();
        let kind = self.deeper(Self::one_kind)?;
        if kind.is_none() {
            self.at = start;
            self.unit.type_uses.truncate(before);
        }
        Ok(kind)
    }

    fn one_kind(&mut self) -> Result<Option<Type>> {
        while self.is(b'@') {
            self.annotation()?;
        }
        let is_suspended =
            self.is_word("suspend") && matches!(self.ahead(1), What::Sign(b'(') | What::Name(_));
        if is_suspended {
            self.next()?;
        }
        if self.is_word("context") && self.ahead(1) == What::Sign(b'(') {
            self.next()?;
            self.skip()?;
        }
        let function = Type {
            name: self.number_of("kotlin.Function"),
            arrays: 0,
        };
        let mut out = if self.is(b'(') {
            // `(String) -> Unit`, or a type in brackets.
            let start = self.at;
            self.skip()?;
            if !self.takes(ARROW)? {
                let end = std::mem::replace(&mut self.at, start + 1);
                let inner = self.kind()?;
                if inner.is_none() || self.at + 1 != end {
                    return Ok(None);
                }
                self.at = end;
                inner
            } else if self.kind()?.is_none() {
                return Ok(None);
            } else {
                Some(function)
            }
        } else if self.takes(b'*')? {
            Some(self.inferred())
        } else {
            self.named_kind()?
        };
        loop {
            if self.is_new_line() {
                break;
            }
            match self.what() {
                What::Sign(b'?') => {
                    self.next()?;
                }
                // `T & Any`
                What::Sign(b'&') => {
                    self.next()?;
                    if self.kind()?.is_none() {
                        return Ok(None);
                    }
                }
                // `String.(Int) -> Unit`
                What::Sign(b'.') if self.ahead(1) == What::Sign(b'(') => {
                    self.next()?;
                    self.skip()?;
                    if !self.takes(ARROW)? || self.kind()?.is_none() {
                        return Ok(None);
                    }
                    out = Some(function);
                }
                _ => break,
            }
        }
        Ok(out)
    }

    fn named_kind(&mut self) -> Result<Option<Type>> {
        let mut name = String::new();
        let mut inner = None;
        loop {
            match self.what() {
                What::Quoted(word) => name.push_str(word),
                What::Name(word) if !RESERVED.contains(&word) => name.push_str(word),
                _ => return Ok(None),
            }
            self.next()?;
            if self.is(b'<') {
                let start = self.at;
                if !self.type_arguments()? {
                    return Ok(None);
                }
                if name == "Array" {
                    // The end has to be the same, whatever it is.
                    let end = std::mem::replace(&mut self.at, start + 1);
                    while matches!(self.what(), What::Name("out" | "in")) {
                        self.next()?;
                    }
                    inner = self.kind()?;
                    self.at = end;
                }
            }
            let has_more =
                self.is(b'.') && matches!(self.ahead(1), What::Name(_) | What::Quoted(_));
            if !has_more {
                break;
            }
            self.next()?;
            name.push('.');
        }
        if let Some(inner) = inner {
            let arrays = inner.arrays.saturating_add(1);
            return Ok(Some(Type { arrays, ..inner }));
        }
        let own = TYPES.iter().find(|(kotlin, _)| *kotlin == name);
        let name = own.map_or(&*name, |(_, java)| java);
        let name = name.strip_prefix("kotlin.").unwrap_or(name);
        Ok(Some(Type {
            name: self.number_of(name),
            arrays: 0,
        }))
    }

    /// `<String, out T, *>`, or `false` if it is something else. It also takes
    /// what declares such types: `<reified T : Any>`.
    fn type_arguments(&mut self) -> Result<bool> {
        let before = self.unit.type_uses.len();
        let read = self.one_type_arguments()?;
        if !read {
            self.unit.type_uses.truncate(before);
        }
        Ok(read)
    }

    fn one_type_arguments(&mut self) -> Result<bool> {
        self.wants(b'<')?;
        loop {
            if self.takes(b'>')? {
                return Ok(true);
            }
            while matches!(self.what(), What::Name("out" | "in" | "reified"))
                && !matches!(self.ahead(1), What::Sign(b',' | b'>' | b':'))
            {
                self.next()?;
            }
            let Some(kind) = self.kind()? else {
                return Ok(false);
            };
            self.unit.type_uses.push((self.class, kind.name));
            if self.takes(b':')? {
                let Some(bound) = self.kind()? else {
                    return Ok(false);
                };
                self.unit.type_uses.push((self.class, bound.name));
            }
            if !self.takes(b',')? && !self.is(b'>') {
                return Ok(false);
            }
        }
    }

    /// `where T : Any, T : Other`
    fn bounds(&mut self) -> Result<()> {
        if self.takes_word("where")? {
            loop {
                while self.is(b'@') {
                    self.annotation()?;
                }
                self.word()?;
                self.wants(b':')?;
                let bound = self.kind()?.ok_or(NOT_KOTLIN)?;
                self.unit.type_uses.push((self.class, bound.name));
                if !self.takes(b',')? {
                    break;
                }
            }
        }
        Ok(())
    }

    /// Adds a class with the two methods for what is outside of all others.
    fn class(&mut self, path: &str, name: &str, outer: Option<u32>, above: Vec<Type>) -> u32 {
        let (path, simple) = (self.number_of(path), self.number_of(name));
        let class = self.unit.classes.len() as u32;
        self.unit.classes.push(Class {
            path,
            simple,
            outer,
            above,
            companion: None,
            is_file: false,
        });
        self.setters.push(self.unit.methods.len() as u32);
        for (name, is_static) in [("<init>", false), ("<clinit>", true)] {
            let name = self.number_of(name);
            let returns = self.nothing();
            self.unit.methods.push(Method {
                is_made_up: true,
                is_static,
                ..Method::new(class, name, returns)
            });
        }
        self.unit.spans.push((self.unit.nodes.len() as Id, class));
        class
    }

    fn nothing(&mut self) -> Type {
        Type {
            name: self.number_of("void"),
            arrays: 0,
        }
    }

    /// Where the values of a class are set: when one is made, or when the class
    /// is loaded, as with what is outside of all classes.
    fn setter(&self, class: u32, is_static: bool) -> u32 {
        self.setters[class as usize] + u32::from(is_static)
    }

    /// Read something that belongs to another class, and come back.
    fn within<T>(
        &mut self,
        class: u32,
        method: u32,
        read: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        let before = (self.class, self.method, self.is_code, self.is_interface);
        let around = (
            std::mem::take(&mut self.receivers),
            std::mem::take(&mut self.given),
        );
        (self.class, self.method, self.is_code, self.is_interface) = (class, method, false, false);
        let out = self.scoped(read)?;
        (self.class, self.method, self.is_code, self.is_interface) = before;
        (self.receivers, self.given) = around;
        self.unit
            .spans
            .push((self.unit.nodes.len() as Id, self.class));
        Ok(out)
    }

    /// One thing that a class or a file declares.
    fn member(&mut self) -> Result<()> {
        if self.takes(b';')? || self.takes(b',')? {
            return Ok(());
        }
        let start = self.at;
        let modifiers = self.modifiers()?;
        if self.is_word("init") && self.ahead(1) == What::Sign(b'{') {
            self.next()?;
            self.scoped(|parser| parser.block().map(|_| ()))?;
            return Ok(());
        }
        if self.is_word("constructor") && self.ahead(1) == What::Sign(b'(') {
            return self.constructor();
        }
        if self.declaration(modifiers)? {
            return Ok(());
        }
        // Scripts do things outside of all functions.
        self.at = start;
        self.statement()?;
        Ok(())
    }

    /// A class, function or variable, if one is declared here.
    fn declaration(&mut self, modifiers: Modifiers) -> Result<bool> {
        match (self.what(), self.ahead(1)) {
            (What::Name("fun"), What::Name("interface")) => {
                self.next()?;
                self.class_like(modifiers)?;
            }
            (What::Name("class" | "interface"), _) => self.class_like(modifiers)?,
            (What::Name("object"), What::Name(_) | What::Quoted(_)) => {
                self.class_like(modifiers)?;
            }
            (What::Name("object"), _) if modifiers.is_companion => self.class_like(modifiers)?,
            (What::Name("fun"), _) if self.is_unnamed() => return Ok(false),
            (What::Name("fun"), after)
                if after != What::Sign(b'(') || self.after_brackets(1)? == What::Sign(b'.') =>
            {
                self.function(modifiers)?;
            }
            (What::Name("val" | "var"), _) => {
                if self.is_code {
                    self.variables()?;
                } else {
                    self.property(modifiers)?;
                }
            }
            (What::Name("typealias"), _) => {
                self.next()?;
                let alias = self.word()?;
                if self.is(b'<') && !self.type_arguments()? {
                    return Err(NOT_KOTLIN);
                }
                self.wants(b'=')?;
                let kind = self.kind()?.ok_or(NOT_KOTLIN)?;
                let alias = self.number_of(alias);
                self.unit.aliases.insert(alias, kind);
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// Other names for types can stand behind what uses them.
    fn type_names(&mut self) -> Result<()> {
        let start = self.at;
        for at in start..self.tokens.len() {
            if self.tokens[at].what != What::Name("typealias") {
                continue;
            }
            self.at = at + 1;
            let (What::Name(alias) | What::Quoted(alias)) = self.next()? else {
                continue;
            };
            // What is wrong with it is told when it is read.
            if self.is(b'<') && !self.type_arguments().unwrap_or_default() {
                continue;
            }
            if !self.takes(b'=')? {
                continue;
            }
            if let Ok(Some(kind)) = self.kind() {
                let alias = self.number_of(alias);
                self.unit.aliases.insert(alias, kind);
            }
        }
        self.at = start;
        Ok(())
    }

    fn class_like(&mut self, modifiers: Modifiers) -> Result<()> {
        let What::Name(word) = self.next()? else {
            return Err(NOT_KOTLIN);
        };
        let is_named = matches!(self.what(), What::Quoted(_))
            || matches!(self.what(), What::Name(name) if !RESERVED.contains(&name))
                && !(modifiers.is_companion && self.is_new_line());
        let name = if is_named { self.word()? } else { "Companion" };
        let type_start = self.unit.type_uses.len();
        if self.is(b'<') && !self.type_arguments()? {
            return Err(NOT_KOTLIN);
        }
        let is_file = self.unit.classes[self.class as usize].is_file;
        let outer = (!is_file || self.is_code).then_some(self.class);
        let path = match outer {
            Some(outer) => {
                let outer = self.unit.classes[outer as usize].path;
                let between = if self.is_code { "$1" } else { "$" };
                format!("{}{between}{name}", self.program.name(outer))
            }
            None => format!("{}{name}", self.unit.package),
        };
        let class = self.class(&path, name, outer, Vec::new());
        for (owner, _) in &mut self.unit.type_uses[type_start..] {
            *owner = class;
        }
        if modifiers.is_companion {
            let path = self.unit.classes[class as usize].path;
            self.unit.classes[self.class as usize].companion = Some(path);
        }
        // What an object has is set when it is loaded, and for a companion that
        // is with the class around it.
        let method = match word {
            "object" if modifiers.is_companion => self.setter(self.class, true),
            "object" => self.setter(class, true),
            _ => self.setter(class, false),
        };
        self.within(class, method, |parser| {
            parser.header()?;
            parser.takes_above()?;
            parser.bounds()?;
            parser.is_interface = word == "interface";
            if parser.is(b'{') {
                parser.body(modifiers.is_enum)?;
            }
            Ok(())
        })?;
        Ok(())
    }

    /// `(val name: String = "AES", size: Int)` behind the name of a class.
    fn header(&mut self) -> Result<()> {
        let start = self.at;
        self.modifiers()?;
        if !self.takes_word("constructor")? && !self.is(b'(') {
            self.at = start;
            return Ok(());
        }
        let name = self.number_of("<init>");
        let returns = self.nothing();
        let number = self.unit.methods.len() as u32;
        self.unit
            .methods
            .push(Method::new(self.class, name, returns));
        let own = self.parameters(number)?;
        for kept in own {
            let value = self.node(Node::Local(kept.variable));
            let kind = self.unit.variables[kept.variable as usize].kind;
            let is_open = kept.modifiers.is_open;
            let is_seen = !kept.modifiers.is_private;
            let getter = is_seen.then(|| self.accessor(kept.name, kind, false, is_open));
            let is_set = is_seen && kept.is_changed;
            let setter = is_set.then(|| self.accessor(kept.name, kind, true, is_open));
            let name = self.number_of(kept.name);
            self.unit.fields.push(Field {
                class: self.class,
                name,
                kind,
                value: Some(value),
                is_constant: false,
                method: number,
                line: kept.line,
                getter,
                setter,
                is_asked: is_open && is_seen,
                is_empty: false,
            });
        }
        Ok(())
    }

    /// A method that gives or sets a variable, without code of its own here.
    fn accessor(&mut self, name: &str, kind: Type, is_setter: bool, is_open: bool) -> u32 {
        let (getter, setter) = accessor_names(name);
        let called = self.number_of(if is_setter { &setter } else { &getter });
        let nothing = self.nothing();
        let is_static = self.unit.classes[self.class as usize].is_file;
        let mut method = Method {
            is_static,
            is_open: is_open && !is_static,
            ..Method::new(self.class, called, if is_setter { nothing } else { kind })
        };
        if is_setter {
            method.parameters.push(kind);
            method.names.push(called);
        }
        self.unit.methods.push(method);
        self.unit.methods.len() as u32 - 1
    }

    /// `: Base("AES"), Other, List<T> by all`
    fn takes_above(&mut self) -> Result<()> {
        if !self.takes(b':')? {
            return Ok(());
        }
        loop {
            while self.is(b'@') {
                self.annotation()?;
            }
            let line = self.line();
            let kind = self.kind()?.ok_or(NOT_KOTLIN)?;
            self.unit.classes[self.class as usize].above.push(kind);
            if self.is(b'(') {
                let arguments = self.arguments()?;
                self.call(None, None, "<super>", &arguments, line);
            } else if self.takes_word("by")? {
                self.without_block()?;
            }
            if !self.takes(b',')? {
                return Ok(());
            }
        }
    }

    /// A value where a bracket behind it begins the class.
    fn without_block(&mut self) -> Result<()> {
        let before = std::mem::replace(&mut self.ends_at_block, true);
        self.expression()?;
        self.ends_at_block = before;
        Ok(())
    }

    /// The same for what is in brackets, where it can't be meant.
    fn enclosed<T>(&mut self, read: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        let before = std::mem::replace(&mut self.ends_at_block, false);
        let out = read(self);
        self.ends_at_block = before;
        out
    }

    fn body(&mut self, is_enum: bool) -> Result<()> {
        self.wants(b'{')?;
        if is_enum {
            self.entries()?;
        }
        while !self.takes(b'}')? {
            self.member()?;
        }
        Ok(())
    }

    /// `AES("AES/GCM/NoPadding") { … }, DES;`
    fn entries(&mut self) -> Result<()> {
        let kind = Type {
            name: self.unit.classes[self.class as usize].simple,
            arrays: 0,
        };
        let method = self.setter(self.class, true);
        loop {
            while self.is(b'@') {
                self.annotation()?;
            }
            if self.takes(b';')? || self.is(b'}') {
                return Ok(());
            }
            let line = self.line();
            let name = self.word()?;
            let before = std::mem::replace(&mut self.method, method);
            let arguments = if self.is(b'(') {
                self.arguments()?
            } else {
                Vec::new()
            };
            let made = self.call(None, Some(kind), "<init>", &arguments, line);
            if self.is(b'{') {
                self.nameless(vec![kind])?;
            }
            self.method = before;
            let name = self.number_of(name);
            self.unit.fields.push(Field {
                class: self.class,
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
                return Err(NOT_KOTLIN);
            }
        }
    }

    /// A class that is made where it is used.
    fn nameless(&mut self, above: Vec<Type>) -> Result<()> {
        let count = self.nameless.entry(self.class).or_default();
        *count += 1;
        let outer = self.unit.classes[self.class as usize].path;
        let path = format!("{}${count}", self.program.name(outer));
        let class = self.class(&path, "", Some(self.class), above);
        let method = self.setter(class, false);
        self.within(class, method, |parser| parser.body(false))
    }

    /// Gives back those that the class keeps.
    fn parameters(&mut self, method: u32) -> Result<Vec<Kept<'a>>> {
        let mut kept = Vec::new();
        self.wants(b'(')?;
        while !self.takes(b')')? {
            let modifiers = self.modifiers()?;
            let line = self.line();
            let is_changed = self.is_word("var");
            let is_kept = is_changed || self.is_word("val");
            if is_kept {
                self.next()?;
            }
            let name = self.word()?;
            let mut kind = if self.takes(b':')? {
                self.kind()?.ok_or(NOT_KOTLIN)?
            } else {
                self.inferred()
            };
            let about = &mut self.unit.methods[method as usize];
            if modifiers.is_vararg {
                kind.arrays = kind.arrays.saturating_add(1);
                about.takes_more = true;
            }
            let index = u16::try_from(about.parameters.len()).map_err(|_| NOT_KOTLIN)?;
            about.parameters.push(kind);
            let called = self.number_of(name);
            self.unit.methods[method as usize].names.push(called);
            let variable = self.declare(name, kind, None);
            self.unit.variables[variable as usize].parameter = Some((method, index));
            if self.takes(b'=')? {
                let value = self.expression()?;
                self.unit.variables[variable as usize].values.push(value);
                self.unit.defaults.push((variable, value, line));
                self.unit.methods[method as usize].optional += 1;
            }
            if is_kept {
                kept.push(Kept {
                    name,
                    variable,
                    is_changed,
                    modifiers,
                    line,
                });
            }
            if !self.takes(b',')? && !self.is(b')') {
                return Err(NOT_KOTLIN);
            }
        }
        Ok(kept)
    }

    /// Code of its own, which doesn't see what the class was made with.
    fn code<T>(&mut self, method: u32, read: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        let before = (self.method, self.is_code);
        let receiver_count = self.receivers.len();
        let receivers = (!self.is_code).then(|| std::mem::take(&mut self.receivers));
        let given = std::mem::take(&mut self.given);
        let hidden = match before.1 {
            true => None,
            false => self.scopes.last_mut().map(std::mem::take),
        };
        (self.method, self.is_code) = (method, true);
        let out = self.scoped(read);
        (self.method, self.is_code) = before;
        self.given = given;
        if let Some(receivers) = receivers {
            self.receivers = receivers;
        } else {
            self.receivers.truncate(receiver_count);
        }
        if let (Some(hidden), Some(scope)) = (hidden, self.scopes.last_mut()) {
            *scope = hidden;
        }
        out
    }

    fn constructor(&mut self) -> Result<()> {
        self.next()?;
        let name = self.number_of("<init>");
        let returns = self.nothing();
        let number = self.unit.methods.len() as u32;
        self.unit
            .methods
            .push(Method::new(self.class, name, returns));
        self.code(number, |parser| {
            parser.parameters(number)?;
            if parser.takes(b':')? {
                let line = parser.line();
                let What::Name(word @ ("this" | "super")) = parser.next()? else {
                    return Err(NOT_KOTLIN);
                };
                let arguments = parser.arguments()?;
                parser.call(None, None, &format!("<{word}>"), &arguments, line);
            }
            if parser.is(b'{') {
                parser.block()?;
            }
            Ok(())
        })
    }

    fn function(&mut self, modifiers: Modifiers) -> Result<()> {
        self.next()?;
        if self.is(b'<') && !self.type_arguments()? {
            return Err(NOT_KOTLIN);
        }
        let on = self.extended()?;
        let name = self.word()?;
        if self.is(b'<') && !self.type_arguments()? {
            return Err(NOT_KOTLIN);
        }
        let name = self.number_of(name);
        let returns = self.nothing();
        let number = self.unit.methods.len() as u32;
        let above = self.unit.classes[self.class as usize].is_file;
        self.unit.methods.push(Method {
            is_static: above,
            is_open: !above && !modifiers.is_private,
            ..Method::new(self.class, name, returns)
        });
        self.code(number, |parser| {
            parser.extends(number, on);
            parser.parameters(number)?;
            if parser.takes(b':')? {
                let kind = parser.kind()?.ok_or(NOT_KOTLIN)?;
                parser.unit.methods[number as usize].returns = kind;
            }
            parser.bounds()?;
            let from = parser.at;
            parser.gives(number)?;
            parser.unchecked(number, from, modifiers)
        })
    }

    /// The code behind the name and parameters of a function, if it has any.
    fn gives(&mut self, method: u32) -> Result<()> {
        if self.is(b'{') {
            self.block()?;
            return Ok(());
        }
        let line = self.line();
        if !self.takes(b'=')? {
            self.unit.methods[method as usize].has_code = false;
            return Ok(());
        }
        let value = self.expression()?;
        let nothing = self.nothing();
        let inferred = self.inferred();
        let about = &mut self.unit.methods[method as usize];
        about.returned.push((value, line));
        if about.returns == nothing {
            about.returns = inferred;
        }
        Ok(())
    }

    /// `String.` before the name of what is declared for it.
    fn extended(&mut self) -> Result<Option<Type>> {
        if self.ahead(1) == What::Sign(b'(') && !self.is(b'(') {
            return Ok(None);
        }
        let start = self.at;
        // The last name is what is declared, so it is read as a part of the type
        // and then given back.
        let Some(kind) = self.kind()? else {
            return Err(NOT_KOTLIN);
        };
        if self.takes(b'.')? {
            return Ok(Some(kind));
        }
        let mut last = None;
        let end = std::mem::replace(&mut self.at, start);
        while self.at < end {
            match self.what() {
                What::Sign(b'.') => last = Some(self.at),
                What::Sign(b'<') if !self.type_arguments()? => return Err(NOT_KOTLIN),
                What::Sign(b'<') => continue,
                What::Sign(b'(') => {
                    self.skip()?;
                    continue;
                }
                _ => {}
            }
            self.at += 1;
        }
        self.at = start;
        let Some(last) = last else { return Ok(None) };
        // Only up to there it is the type.
        let token = std::mem::replace(&mut self.tokens[last].what, What::Sign(b';'));
        let kind = self.kind();
        self.tokens[last].what = token;
        self.at = last + 1;
        kind
    }

    /// What a function is declared for is its first parameter.
    fn extends(&mut self, method: u32, on: Option<Type>) {
        let Some(kind) = on else { return };
        let name = self.number_of("this");
        let about = &mut self.unit.methods[method as usize];
        about.is_extension = true;
        about.parameters.push(kind);
        about.names.push(name);
        let variable = self.declare("this", kind, None);
        self.unit.variables[variable as usize].parameter = Some((method, 0));
        let value = self.node(Node::Local(variable));
        self.receivers.push(value);
    }

    /// `val name: String = "AES"`, `val name get() = "AES"`, `val name by lazy { }`
    fn property(&mut self, modifiers: Modifiers) -> Result<()> {
        let is_changed = self.is_word("var");
        self.next()?;
        if self.is(b'<') && !self.type_arguments()? {
            return Err(NOT_KOTLIN);
        }
        if self.is(b'(') {
            self.at -= 1;
            // Only scripts take a value apart here.
            return self.variables();
        }
        let line = self.line();
        let on = self.extended()?;
        let name = self.word()?;
        let kind = match self.takes(b':')? {
            true => Some(self.kind()?.ok_or(NOT_KOTLIN)?),
            false => None,
        };
        self.bounds()?;
        let value = if self.takes(b'=')? {
            Some(self.expression()?)
        } else if self.takes_word("by")? {
            Some(self.delegate()?)
        } else {
            None
        };
        self.takes(b';')?;
        let inferred = self.inferred();
        // `field` in the code below is what the variable has.
        let known = kind.unwrap_or(inferred);
        let called = self.number_of("field");
        self.unit.variables.push(Variable {
            name: called,
            class: self.class,
            kind: known,
            values: value.into_iter().collect(),
            parameter: None,
        });
        let field = self.unit.variables.len() as u32 - 1;
        let is_open = modifiers.is_open || self.is_interface;
        let (mut getter, mut setter) = (None, None);
        loop {
            // `private set`
            let start = self.at;
            self.modifiers()?;
            let word = match (self.what(), self.ahead(1), self.ahead(2)) {
                (What::Name("get"), What::Sign(b'('), What::Sign(b')')) => "get",
                (What::Name("set"), What::Sign(b'('), What::Name(_) | What::Sign(b'@')) => "set",
                (What::Name("get" | "set"), _, _) if self.at > start => {
                    self.next()?;
                    self.takes(b';')?;
                    continue;
                }
                _ => {
                    self.at = start;
                    break;
                }
            };
            self.next()?;
            let is_setter = word == "set";
            let method = self.accessor(name, known, is_setter, is_open);
            self.unit.methods[method as usize].parameters.clear();
            self.unit.methods[method as usize].names.clear();
            self.code(method, |parser| {
                parser.extends(method, on);
                parser.parameters(method)?;
                if parser.takes(b':')? {
                    parser.kind()?.ok_or(NOT_KOTLIN)?;
                }
                if let Some(scope) = parser.scopes.last_mut() {
                    scope.insert("field", field);
                }
                if let Some(last) = parser.unit.methods[method as usize].parameters.last_mut() {
                    if is_setter {
                        *last = known;
                    }
                }
                parser.gives(method)
            })?;
            *(if is_setter { &mut setter } else { &mut getter }) = Some(method);
            self.takes(b';')?;
        }
        let has_getter = getter.is_some();
        let is_seen = !modifiers.is_const && !modifiers.is_private && on.is_none();
        // A property with a method that gives it has nothing itself.
        let is_only_asked = has_getter && setter.is_none();
        let is_abstract = !has_getter && (modifiers.is_abstract || self.is_interface);
        if is_seen && getter.is_none() {
            getter = Some(self.accessor(name, known, false, is_open));
        }
        if is_seen && is_changed && setter.is_none() {
            setter = Some(self.accessor(name, known, true, is_open));
        }
        let name = self.number_of(name);
        self.unit.fields.push(Field {
            class: self.class,
            name,
            kind: known,
            value,
            is_constant: !is_changed && !has_getter && !is_open,
            method: self.method,
            line,
            getter,
            setter,
            is_asked: getter.is_some() && (has_getter || is_open),
            is_empty: value.is_none() && (is_only_asked || is_abstract),
        });
        Ok(())
    }

    /// Behind `by`. What `lazy` gives is known, and of others only that they are
    /// asked for it.
    fn delegate(&mut self) -> Result<Id> {
        let is_lazy = self.is_word("lazy");
        let value = self.expression()?;
        Ok(match is_lazy {
            true => value,
            false => self.node(Node::Unknown),
        })
    }

    /// `val a = "AES"`, `val (a, b) = pair` inside of code.
    fn variables(&mut self) -> Result<()> {
        self.next()?;
        if self.is(b'<') && !self.type_arguments()? {
            return Err(NOT_KOTLIN);
        }
        let inferred = self.inferred();
        if self.is(b'(') {
            let names = self.taken_apart()?;
            self.wants(b'=')?;
            self.expression()?;
            for name in names {
                let value = self.node(Node::Unknown);
                self.declare(name, inferred, Some(value));
            }
            return Ok(());
        }
        let name = self.word()?;
        let kind = match self.takes(b':')? {
            true => self.kind()?.ok_or(NOT_KOTLIN)?,
            false => inferred,
        };
        // It can be used in what it is set to, as in a class made there.
        let value = if self.takes(b'=')? {
            Some(self.expression()?)
        } else if self.takes_word("by")? {
            Some(self.delegate()?)
        } else {
            None
        };
        self.declare(name, kind, value);
        Ok(())
    }

    /// `(a, _, b: Int)`
    fn taken_apart(&mut self) -> Result<Vec<&'a str>> {
        let mut names = Vec::new();
        self.wants(b'(')?;
        while !self.takes(b')')? {
            while self.is(b'@') {
                self.annotation()?;
            }
            names.push(self.word()?);
            if self.takes(b':')? {
                self.kind()?.ok_or(NOT_KOTLIN)?;
            }
            if !self.takes(b',')? && !self.is(b')') {
                return Err(NOT_KOTLIN);
            }
        }
        Ok(names)
    }

    /// Gives back its last value, if it has one.
    fn block(&mut self) -> Result<Option<Id>> {
        self.wants(b'{')?;
        self.statements()
    }

    fn statements(&mut self) -> Result<Option<Id>> {
        let is_code = std::mem::replace(&mut self.is_code, true);
        let mut last = None;
        while !self.takes(b'}')? {
            if self.takes(b';')? {
                continue;
            }
            last = self.statement()?;
        }
        self.is_code = is_code;
        Ok(last)
    }

    /// What follows `if`, `for` and others: one thing, or a block of them.
    fn branch(&mut self) -> Result<Option<Id>> {
        self.scoped(|parser| {
            if parser.is(b'{') && !parser.is_lambda()? {
                parser.block()
            } else if parser.is(b';') {
                Ok(None)
            } else {
                parser.statement()
            }
        })
    }

    fn statement(&mut self) -> Result<Option<Id>> {
        self.deeper(|parser| {
            while parser.is(b'@') {
                parser.annotation()?;
            }
            let start = parser.at;
            let modifiers = parser.modifiers()?;
            if parser.declaration(modifiers)? {
                return Ok(None);
            }
            // A word such as `data` can be a variable.
            parser.at = start;
            // `outer@ for (…)`
            if matches!(parser.what(), What::Name(_)) && parser.ahead(1) == What::Sign(b'@') {
                let after = parser.tokens.get(parser.at + 2);
                let is_label = after.is_some_and(|token| {
                    matches!(token.what, What::Name("for" | "while" | "do" | "run"))
                        || token.what == What::Sign(b'{')
                });
                if is_label && !matches!(parser.what(), What::Name("return" | "break" | "continue"))
                {
                    parser.at += 2;
                }
            }
            match parser.what() {
                What::Name("for") => {
                    parser.next()?;
                    parser.scoped(Self::repeats)?;
                    return Ok(None);
                }
                What::Name("while") => {
                    parser.next()?;
                    parser.condition()?;
                    parser.branch()?;
                    return Ok(None);
                }
                What::Name("do") => {
                    parser.next()?;
                    // What is declared in it can be seen in the condition.
                    parser.scoped(|parser| {
                        if parser.is(b'{') {
                            parser.block()?;
                        } else if !parser.is_word("while") {
                            parser.statement()?;
                        }
                        if !parser.takes_word("while")? {
                            return Err(NOT_KOTLIN);
                        }
                        parser.condition()
                    })?;
                    return Ok(None);
                }
                _ => {}
            }
            let line = parser.line();
            let to = parser.expression()?;
            let What::Sign(sign @ (b'=' | ADDS | SETS)) = parser.what() else {
                return Ok(Some(to));
            };
            parser.next()?;
            let mut value = parser.expression()?;
            if sign == SETS {
                value = parser.counted();
            }
            if sign == ADDS && parser.is_number(&[to, value]) {
                value = parser.counted();
            } else if sign == ADDS {
                let both = parser.list(&[to, value]);
                value = parser.node(Node::Join(both));
            }
            parser.set(to, value, line);
            Ok(None)
        })
    }

    fn set(&mut self, to: Id, value: Id, line: u32) {
        match self.unit.node(to) {
            Node::Local(variable) => {
                let values = &mut self.unit.variables[variable as usize].values;
                values.push(value);
                if self.counts((value, self.unit.node(value))) {
                    self.counts.insert(variable);
                }
            }
            node @ (Node::Name(name) | Node::Field(_, name)) => {
                let method = self.method;
                self.unit.sets.push(Set {
                    method,
                    to,
                    value,
                    line,
                });
                // For a class from Java it is a call: `socket.enabledProtocols =`.
                let on = match node {
                    Node::Field(on, _) => Some(on),
                    _ => self.receivers.last().copied(),
                };
                let is_own = |on: &Id| self.unit.node(*on) == Node::This;
                if let Some(on) = on.filter(|on| !is_own(on)) {
                    let own = self.program.name(name).to_owned();
                    let (_, setter) = accessor_names(&own);
                    self.call(Some(on), None, &setter, &[value], line);
                }
            }
            _ => {}
        }
    }

    fn condition(&mut self) -> Result<Id> {
        self.wants(b'(')?;
        let value = self.enclosed(Self::expression)?;
        self.wants(b')')?;
        Ok(value)
    }

    fn repeats(&mut self) -> Result<()> {
        self.wants(b'(')?;
        self.modifiers()?;
        let names = if self.is(b'(') {
            self.taken_apart()?
        } else {
            let name = self.word()?;
            if self.takes(b':')? {
                self.kind()?.ok_or(NOT_KOTLIN)?;
            }
            vec![name]
        };
        if !self.takes_word("in")? {
            return Err(NOT_KOTLIN);
        }
        // Any of what is in it.
        let value = self.expression()?;
        self.wants(b')')?;
        let inferred = self.inferred();
        for name in &names {
            let value = match names.len() {
                1 => value,
                _ => self.node(Node::Unknown),
            };
            self.declare(name, inferred, Some(value));
        }
        self.branch()?;
        Ok(())
    }

    fn expression(&mut self) -> Result<Id> {
        self.deeper(|parser| {
            let first = parser.otherwise()?;
            let mut is_other = false;
            loop {
                let is_same_line = !parser.is_new_line();
                match parser.what() {
                    What::Sign(LOGIC) => {
                        parser.next()?;
                        parser.otherwise()?;
                    }
                    What::Sign(COMPARES | b'<' | b'>') if is_same_line => {
                        parser.next()?;
                        parser.otherwise()?;
                    }
                    What::Name("in") if is_same_line => {
                        parser.next()?;
                        parser.otherwise()?;
                    }
                    What::Name("is") if is_same_line => {
                        parser.next()?;
                        parser.kind()?.ok_or(NOT_KOTLIN)?;
                    }
                    What::Sign(b'!')
                        if is_same_line && matches!(parser.ahead(1), What::Name("in" | "is")) =>
                    {
                        parser.next()?;
                        continue;
                    }
                    _ => break,
                }
                is_other = true;
            }
            Ok(match is_other {
                true => parser.node(Node::Unknown),
                false => first,
            })
        })
    }

    /// `a ?: b`
    fn otherwise(&mut self) -> Result<Id> {
        let mut all = vec![self.infix()?];
        while self.takes(ELSE)? {
            all.push(self.infix()?);
        }
        Ok(self.any(&all))
    }

    /// `"name" to value`, `1 until 5`
    fn infix(&mut self) -> Result<Id> {
        let mut value = self.range()?;
        loop {
            let name = match self.what() {
                What::Quoted(name) => name,
                What::Name(name) if !RESERVED.contains(&name) => name,
                _ => return Ok(value),
            };
            if self.is_new_line() {
                return Ok(value);
            }
            let line = self.line();
            self.next()?;
            let other = self.range()?;
            value = match name {
                // What a map has is what comes out of it.
                "to" => other,
                _ => self.call(Some(value), None, name, &[other], line),
            };
        }
    }

    fn range(&mut self) -> Result<Id> {
        let mut value = self.sum()?;
        while !self.is_new_line() && self.takes(RANGE)? {
            self.sum()?;
            value = self.node(Node::Unknown);
        }
        Ok(value)
    }

    fn sum(&mut self) -> Result<Id> {
        let first = self.product()?;
        let mut all = vec![first];
        let mut sum = match self.unit.node(first) {
            Node::Number(number) => Some(number),
            _ => None,
        };
        let mut is_other = false;
        while let What::Sign(sign @ (b'+' | b'-')) = self.what() {
            // One on a line of its own belongs to what follows it.
            if self.is_new_line() {
                break;
            }
            self.next()?;
            is_other |= sign == b'-';
            let next = self.product()?;
            all.push(next);
            sum = match (sum, self.unit.node(next)) {
                (Some(left), Node::Number(right)) if sign == b'+' => left.checked_add(right),
                (Some(left), Node::Number(right)) => left.checked_sub(right),
                _ => None,
            };
        }
        if let ([one], false) = (&all[..], is_other) {
            return Ok(*one);
        }

        if let Some(sum) = sum {
            return Ok(self.node(Node::Number(sum)));
        }
        if is_other || self.is_number(&all) {
            return Ok(self.counted());
        }
        let all = self.list(&all);
        Ok(self.node(Node::Join(all)))
    }

    /// Whether what is added can only be a number, as something in it is one and
    /// nothing is a text.
    fn is_number(&self, all: &[Id]) -> bool {
        let mut nodes = all.iter().map(|id| (*id, self.unit.node(*id)));
        let is_text = |(_, node)| matches!(node, Node::Text(_) | Node::Join(_));
        // `prefix + 256` is a text if the first is.
        nodes.next().is_some_and(|first| self.counts(first)) && !nodes.any(is_text)
            || all.iter().any(|id| self.numbers.contains(id))
                && !all.iter().any(|id| is_text((*id, self.unit.node(*id))))
    }

    fn counts(&self, (id, node): (Id, Node)) -> bool {
        match node {
            Node::Number(_) => true,
            Node::Local(variable) => self.counts.contains(&variable),
            _ => self.numbers.contains(&id),
        }
    }

    /// What comes out of doing sums.
    fn counted(&mut self) -> Id {
        let id = self.node(Node::Unknown);
        self.numbers.insert(id);
        id
    }

    fn product(&mut self) -> Result<Id> {
        let mut value = self.unary()?;
        while let What::Sign(sign @ (b'*' | b'/' | b'%')) = self.what() {
            if self.is_new_line() {
                break;
            }
            self.next()?;
            let by = self.unary()?;
            value = match (self.unit.node(value), self.unit.node(by)) {
                (Node::Number(one), Node::Number(other)) if sign == b'*' => {
                    if let Some(product) = one.checked_mul(other) {
                        self.node(Node::Number(product))
                    } else {
                        self.counted()
                    }
                }
                _ => self.counted(),
            };
        }
        Ok(value)
    }

    fn unary(&mut self) -> Result<Id> {
        while self.is(b'@') {
            self.annotation()?;
        }
        if let What::Sign(sign @ (b'+' | b'-' | b'!' | STEP | SURE)) = self.what() {
            self.next()?;
            let value = self.deeper(Self::unary)?;
            return Ok(match (sign, self.unit.node(value)) {
                (b'-', Node::Number(number)) => {
                    if let Some(negated) = number.checked_neg() {
                        self.node(Node::Number(negated))
                    } else {
                        self.counted()
                    }
                }
                (b'+', _) => value,
                _ => self.node(Node::Unknown),
            });
        }
        let value = self.primary()?;
        let mut value = self.behind(value)?;
        while !self.is_new_line() && self.takes_word("as")? {
            self.takes(b'?')?;
            let kind = self.kind()?.ok_or(NOT_KOTLIN)?;
            // As if it was put into a variable of that type.
            self.unit.variables.push(Variable {
                name: kind.name,
                class: self.class,
                kind,
                values: vec![value],
                parameter: None,
            });
            let number = self.unit.variables.len() as u32 - 1;
            value = self.node(Node::Local(number));
        }
        Ok(value)
    }

    /// `@label` behind a word, without a space between them.
    fn label(&mut self) -> Result<Option<&'a str>> {
        if self.is_new_line() || !self.is(b'@') {
            return Ok(None);
        }
        self.next()?;
        self.word().map(Some)
    }

    /// Whether a value can begin here, on the same line.
    fn has_value(&self) -> bool {
        !self.is_new_line()
            && !matches!(
                self.what(),
                What::End | What::Sign(b'}' | b')' | b']' | b';' | b',' | ELSE | ARROW)
            )
            && !self.is_word("else")
    }

    fn primary(&mut self) -> Result<Id> {
        let line = self.line();
        let node = match self.what() {
            What::Sign(QUOTE) => return self.text(line),
            What::Letter => {
                self.next()?;
                Node::Unknown
            }
            What::Number(number) => {
                self.next()?;
                value(number).map_or(Node::Unknown, Node::Number)
            }
            What::Sign(b'(') => return self.condition(),
            What::Sign(b'[') => {
                // A list, which only annotations have.
                self.skip()?;
                Node::Unknown
            }
            What::Sign(b'{') => {
                self.lambda(None)?;
                Node::Function
            }
            What::Sign(HANDLE) => {
                self.next()?;
                return self.handled(None);
            }
            What::Name(truth @ ("true" | "false")) => {
                self.next()?;
                Node::Truth(truth == "true")
            }
            What::Name("null") => {
                self.next()?;
                Node::Nothing
            }
            What::Name("this") => {
                self.next()?;
                let is_labelled = self.label()?.is_some();
                match self.receivers.last() {
                    Some(value) if !is_labelled => return Ok(*value),
                    _ => Node::This,
                }
            }
            What::Name("super") => {
                self.next()?;
                if self.is(b'<') {
                    self.type_arguments()?;
                }
                self.label()?;
                Node::This
            }
            What::Name("if") => return self.branches(),
            What::Name("when") => return self.when(),
            What::Name("try") => return self.tries(),
            What::Name("return") => {
                self.next()?;
                let label = self.label()?;
                if self.has_value() {
                    let value = self.expression()?;
                    let name = self.unit.methods[self.method as usize].name;
                    let is_own = label.is_none_or(|label| label == self.program.name(name));
                    match self.given.last_mut().filter(|_| !is_own) {
                        Some(given) => given.push(value),
                        None => {
                            let method = &mut self.unit.methods[self.method as usize];
                            method.returned.push((value, line));
                        }
                    }
                }
                Node::Nothing
            }
            What::Name("throw") => {
                self.next()?;
                self.expression()?;
                Node::Nothing
            }
            What::Name("break" | "continue") => {
                self.next()?;
                self.label()?;
                Node::Nothing
            }
            What::Name("object") => {
                self.next()?;
                let mut above = Vec::new();
                let mut given = Vec::new();
                if self.takes(b':')? {
                    loop {
                        above.push(self.kind()?.ok_or(NOT_KOTLIN)?);
                        if self.is(b'(') {
                            given = self.arguments()?;
                        } else if self.takes_word("by")? {
                            self.without_block()?;
                        }
                        if !self.takes(b',')? {
                            break;
                        }
                    }
                }
                let made = above.first().copied();
                self.deeper(|parser| parser.nameless(above))?;
                return Ok(match made {
                    Some(_) => {
                        let made = self.call(None, made, "<init>", &given, line);
                        if let Node::Call(call) = self.unit.node(made) {
                            self.unit.calls[call as usize].is_nameless = true;
                        }
                        made
                    }
                    None => self.node(Node::Unknown),
                });
            }
            // `fun(name: String): Int { … }`
            What::Name("fun") => {
                self.next()?;
                self.at = self.parameters_at(self.at).ok_or(NOT_KOTLIN)?;
                self.scoped(|parser| parser.unnamed())?;
                Node::Function
            }
            What::Name("suspend") if self.ahead(1) == What::Sign(b'{') => {
                self.next()?;
                self.lambda(None)?;
                Node::Function
            }
            // `label@ { … }`
            What::Name(_)
                if self.ahead(1) == What::Sign(b'@') && self.ahead(2) == What::Sign(b'{') =>
            {
                self.at += 2;
                self.lambda(None)?;
                Node::Function
            }
            _ => return self.named(line),
        };
        Ok(self.node(node))
    }

    /// The parameters and code of a function without a name.
    fn unnamed(&mut self) -> Result<()> {
        self.wants(b'(')?;
        while !self.takes(b')')? {
            self.modifiers()?;
            let name = self.word()?;
            let mut kind = self.inferred();
            if self.takes(b':')? {
                kind = self.kind()?.ok_or(NOT_KOTLIN)?;
            }
            let value = self.node(Node::Unknown);
            self.declare(name, kind, Some(value));
            if !self.takes(b',')? && !self.is(b')') {
                return Err(NOT_KOTLIN);
            }
        }
        if self.takes(b':')? {
            self.kind()?.ok_or(NOT_KOTLIN)?;
        }
        if self.takes(b'=')? {
            self.expression()?;
            return Ok(());
        }
        // What it returns is not what the function around it does.
        let returned = &self.unit.methods[self.method as usize].returned;
        let before = returned.len();
        self.block()?;
        self.unit.methods[self.method as usize]
            .returned
            .truncate(before);
        Ok(())
    }

    /// A variable, a class, or a call of either.
    fn named(&mut self, line: u32) -> Result<Id> {
        let name = self.word()?;
        if self.is(b'<') && !self.is_new_line() {
            self.call_types()?;
        }
        let known = self.scopes.iter().rev().find_map(|scope| scope.get(name));
        let known = known.copied();
        if self.is_call() {
            if let Some(variable) = known {
                let on = self.node(Node::Local(variable));
                return self.calls(Some(on), "invoke", line);
            }
            if let Some(value) = self.known_call(name)? {
                return Ok(value);
            }
            return self.calls(None, name, line);
        }
        let node = match known {
            Some(variable) => Node::Local(variable),
            None => {
                let node = Node::Name(self.number_of(name));
                let id = self.reference(node, line);
                if name == "signatureValue" && !self.receivers.is_empty() {
                    self.budget.spend(self.receivers.len()).ok_or(SPENT)?;
                    let from = self.unit.lists.len() as u32;
                    self.unit.lists.extend(&self.receivers);
                    let to = self.unit.lists.len() as u32;
                    self.unit.receivers.insert(id, (from, to));
                }
                return Ok(id);
            }
        };
        Ok(self.node(node))
    }

    fn reference(&mut self, node: Node, line: u32) -> Id {
        let id = self.node(node);
        if matches!(node, Node::Field(..)) || !self.unit.imports.is_empty() {
            self.unit.references.push(Reference {
                id,
                method: self.method,
                line,
                is_qualifier: self.is(b'.'),
            });
        }
        id
    }

    /// Whether what is called here is given something.
    fn is_call(&self) -> bool {
        !self.is_new_line() && (self.is(b'(') || self.is_block_behind())
    }

    /// `name { … }`, or `name label@{ … }`
    fn is_block_behind(&self) -> bool {
        !self.ends_at_block
            && (self.is(b'{')
                || matches!(self.what(), What::Name(_))
                    && self.ahead(1) == What::Sign(b'@')
                    && self.ahead(2) == What::Sign(b'{')
                    && !matches!(self.what(), What::Name("return")))
    }

    /// `<String>` between a name and what the call is given. Otherwise it says
    /// that something is less than something else.
    fn call_types(&mut self) -> Result<()> {
        let start = self.at;
        let before = self.unit.type_uses.len();
        let is_type = matches!(self.ahead(1), What::Name(_) | What::Quoted(_))
            || matches!(self.ahead(1), What::Sign(b'(' | b'*' | b'@'));
        let is_type = is_type && matches!(self.type_arguments(), Ok(true));
        let follows = matches!(self.what(), What::Sign(b'(' | b'{' | HANDLE | b'.'));
        if !is_type || !follows {
            self.at = start;
            self.unit.type_uses.truncate(before);
        }
        Ok(())
    }

    /// Functions that every file has, and that give back what they are given.
    fn known_call(&mut self, name: &str) -> Result<Option<Id>> {
        let is_block = match self.is(b'(') {
            true => {
                let end = self.close()?;
                let after = self.tokens.get(end + 1);
                after.is_some_and(|token| token.what == What::Sign(b'{') && !token.is_first)
            }
            false => self.is(b'{'),
        };
        if LISTS.contains(&name) && self.is(b'(') {
            let all: Vec<_> = self.arguments()?.into_iter().map(|given| given.0).collect();
            let all = self.list(&all);
            return Ok(Some(self.node(Node::Any(all))));
        }
        match name {
            "with" if is_block && self.is(b'(') => {
                let given = self.arguments()?;
                let on = given.first().map(|(on, _)| (*on, true));
                return self.lambda(on).map(Some);
            }
            "run" | "lazy" | "runBlocking" | "synchronized" if is_block => {
                if self.is(b'(') {
                    self.arguments()?;
                }
                return self.lambda(None).map(Some);
            }
            _ => {}
        }
        Ok(None)
    }

    /// From what the call is given on.
    fn calls(&mut self, on: Option<Id>, name: &str, line: u32) -> Result<Id> {
        let mut arguments = if self.is(b'(') {
            self.arguments()?
        } else {
            Vec::new()
        };
        if !self.is_new_line() && self.is_block_behind() {
            if !self.is(b'{') {
                self.at += 2;
            }
            self.lambda(None)?;
            let function = self.node(Node::Function);
            arguments.push((function, None));
        }
        // What is called like a class makes one, unless there is none. This is
        // told once all files are known.
        let is_class = name.starts_with(char::is_uppercase);
        let base = match on.map(|on| self.unit.node(on)) {
            None => Some(String::new()),
            Some(_) => self.path(on, 0),
        };
        let made = base.filter(|_| is_class).map(|base| {
            let name = self.number_of(&format!("{base}{name}"));
            Type { name, arrays: 0 }
        });
        let on = on.filter(|_| made.is_none());
        Ok(self.call(on, made, name, &arguments, line))
    }

    /// `KeyGenParameterSpec.` of what stands before a name.
    fn path(&self, on: Option<Id>, depth: usize) -> Option<String> {
        let name = |name: Name| self.program.name(name).to_owned();
        match self.unit.node(on?) {
            Node::Name(first) => Some(name(first) + "."),
            Node::Field(on, second) if depth < 20 => {
                let base = self.path(Some(on), depth + 1)?;
                Some(format!("{base}{}.", name(second)))
            }
            _ => None,
        }
    }

    /// The values, with the names of the parameters that they are for.
    fn arguments(&mut self) -> Result<Vec<(Id, Option<Name>)>> {
        self.wants(b'(')?;
        let mut all = Vec::new();
        while !self.takes(b')')? {
            while self.is(b'@') {
                self.annotation()?;
            }
            let is_named = matches!(self.what(), What::Name(_) | What::Quoted(_))
                && self.ahead(1) == What::Sign(b'=');
            let name = if is_named {
                let name = self.word()?;
                self.next()?;
                Some(self.number_of(name))
            } else {
                None
            };
            // All of an array.
            self.takes(b'*')?;
            all.push((self.enclosed(Self::expression)?, name));
            if !self.takes(b',')? && !self.is(b')') {
                return Err(NOT_KOTLIN);
            }
        }
        Ok(all)
    }

    fn call<T: Into<Given> + Copy>(
        &mut self,
        on: Option<Id>,
        made: Option<Type>,
        name: &str,
        arguments: &[T],
        line: u32,
    ) -> Id {
        let name = self.number_of(name);
        let arguments: Vec<Given> = arguments.iter().map(|given| (*given).into()).collect();
        let ids: Vec<_> = arguments.iter().map(|given| given.0).collect();
        for Given(id, name) in arguments {
            if let Some(name) = name {
                self.unit.named.insert(id, name);
            }
        }
        let arguments = self.list(&ids);
        let method = self.method;
        let receiver = self.receivers.last().copied().filter(|_| on.is_none());
        self.unit.calls.push(Call {
            method,
            on,
            made,
            name,
            arguments,
            line,
            receiver,
            has_outer_receiver: receiver.is_some() && self.receivers.len() > 1,
            is_nameless: false,
        });
        let number = self.unit.calls.len() as u32 - 1;
        self.node(Node::Call(number))
    }

    /// `{ a, (b, c) -> … }`. With a value, that is what it is called with, either
    /// as `this` or as `it`. Gives back what the block does.
    fn lambda(&mut self, on: Option<(Id, bool)>) -> Result<Id> {
        let open = self.at;
        let asked = self.is_asked(open)?;
        self.given.push(Vec::new());
        let receivers = self.receivers.len();
        if let Some((value, true)) = on {
            self.receivers.push(value);
        }
        let given = on.filter(|(_, is_this)| !is_this).map(|(value, _)| value);
        let read = self.scoped(|parser| {
            parser.wants(b'{')?;
            let inferred = parser.inferred();
            let mut names = Vec::new();
            let has_names = parser.has_parameters()?;
            while has_names && !parser.takes(ARROW)? {
                if parser.is(b'(') {
                    names.extend(parser.taken_apart()?.into_iter().map(|name| (name, None)));
                    if parser.takes(b':')? {
                        parser.kind()?.ok_or(NOT_KOTLIN)?;
                    }
                } else {
                    let name = parser.word()?;
                    let kind = match parser.takes(b':')? {
                        true => parser.kind()?.ok_or(NOT_KOTLIN)?,
                        false => inferred,
                    };
                    names.push((name, Some(kind)));
                }
                if !parser.takes(b',')? && !parser.is(ARROW) {
                    return Err(NOT_KOTLIN);
                }
            }
            if !has_names {
                names.push(("it", Some(inferred)));
            }
            let is_unnamed = asked.is_none() && names.len() == 2;
            for (name, kind) in names {
                let value = match (given, kind) {
                    (Some(given), Some(_)) => given,
                    _ => parser.node(Node::Unknown),
                };
                parser.declare(name, kind.unwrap_or(inferred), Some(value));
            }
            let from = parser.at;
            let last = parser.enclosed(Self::statements)?;
            parser.lets_through(asked, from)?;
            if is_unnamed {
                parser.may_let_through(open, from)?;
            }
            Ok(last)
        });
        self.receivers.truncate(receivers);
        let mut given = self.given.pop().unwrap_or_default();
        given.extend(read?);
        Ok(self.any(&given))
    }

    fn is_lambda(&mut self) -> Result<bool> {
        self.at += 1;
        let is = self.is(ARROW) || self.has_parameters()?;
        self.at -= 1;
        Ok(is)
    }

    /// Whether names and an arrow follow the bracket of a function.
    fn has_parameters(&mut self) -> Result<bool> {
        let mut at = self.at;
        loop {
            self.budget.spend(1).ok_or(SPENT)?;
            let Some(token) = self.tokens.get(at) else {
                return Ok(false);
            };
            at = match token.what {
                What::Sign(ARROW) => return Ok(true),
                What::Sign(b'(') => self.closes[at] as usize + 1,
                What::Sign(b':' | b',' | b'<' | b'>' | b'?' | b'.' | b'*' | b'@')
                | What::Quoted(_) => at + 1,
                What::Name(name) if !RESERVED.contains(&name) => at + 1,
                _ => return Ok(false),
            };
        }
    }

    fn text(&mut self, line: u32) -> Result<Id> {
        self.next()?;
        let mut pieces = Vec::new();
        loop {
            let text = match self.next()? {
                What::Sign(QUOTE) => break,
                What::Text(text) => unescaped(text),
                What::Raw(text) => Some(text.to_owned()),
                What::Sign(INSERT) => {
                    if self.takes(b'{')? {
                        let value = self.scoped(Self::statements)?;
                        let value = value.unwrap_or_else(|| self.node(Node::Unknown));
                        pieces.push(value);
                    } else if self.is_word("this") {
                        let value = self.primary()?;
                        pieces.push(value);
                    } else {
                        let What::Name(name) = self.next()? else {
                            return Err(NOT_KOTLIN);
                        };
                        let known = self.scopes.iter().rev().find_map(|scope| scope.get(name));
                        let node = match known {
                            Some(variable) => Node::Local(*variable),
                            None => Node::Name(self.number_of(name)),
                        };
                        pieces.push(self.node(node));
                    }
                    continue;
                }
                _ => return Err(NOT_KOTLIN),
            };
            let node = match text {
                Some(text) => self.written(&text, line),
                None => Node::Unknown,
            };
            pieces.push(self.node(node));
        }
        Ok(match pieces[..] {
            [] => {
                let empty = self.number_of("");
                self.node(Node::Text(empty))
            }
            [one] if matches!(self.unit.node(one), Node::Text(_)) => one,
            _ => {
                let all = self.list(&pieces);
                self.node(Node::Join(all))
            }
        })
    }

    fn written(&mut self, text: &str, line: u32) -> Node {
        let name = self.number_of(text);
        if text.len() < 64 && !choice(text).is_empty() {
            self.unit.names.push((name, self.class, line));
        }
        Node::Text(name)
    }

    fn branches(&mut self) -> Result<Id> {
        let mut all = Vec::new();
        // What follows an `else` is no deeper than what is before.
        loop {
            self.next()?;
            self.condition()?;
            all.extend(self.branch()?);
            if self.ahead(1) == What::Name("else") {
                self.takes(b';')?;
            }
            // Behind an arrow it belongs to the `when` around this.
            if self.ahead(1) == What::Sign(ARROW) || !self.takes_word("else")? {
                break;
            }
            if !self.is_word("if") {
                all.extend(self.branch()?);
                break;
            }
        }
        Ok(self.any(&all))
    }

    fn when(&mut self) -> Result<Id> {
        self.next()?;
        self.scoped(|parser| {
            if parser.takes(b'(')? {
                parser.modifiers()?;
                if parser.is_word("val") {
                    parser.variables()?;
                } else {
                    parser.expression()?;
                }
                parser.wants(b')')?;
            }
            parser.wants(b'{')?;
            let mut all = Vec::new();
            while !parser.takes(b'}')? {
                if parser.takes(b';')? {
                    continue;
                }
                while !parser.takes(ARROW)? {
                    match parser.what() {
                        What::Name("else") => {
                            parser.next()?;
                        }
                        What::Sign(b'!') if matches!(parser.ahead(1), What::Name("in" | "is")) => {
                            parser.next()?;
                        }
                        What::Name("is") => {
                            parser.next()?;
                            parser.kind()?.ok_or(NOT_KOTLIN)?;
                        }
                        What::Name("in") => {
                            parser.next()?;
                            parser.expression()?;
                        }
                        // `is A if a.b ->`
                        What::Name("if") => {
                            parser.next()?;
                            parser.expression()?;
                        }
                        What::Sign(b',' | LOGIC) => {
                            parser.next()?;
                        }
                        _ => {
                            parser.expression()?;
                        }
                    }
                }
                all.extend(parser.branch()?);
            }
            Ok(parser.any(&all))
        })
    }

    fn tries(&mut self) -> Result<Id> {
        self.next()?;
        let mut all = Vec::new();
        all.extend(self.branch()?);
        while self.takes_word("catch")? {
            let value = self.scoped(|parser| {
                parser.wants(b'(')?;
                parser.modifiers()?;
                let name = parser.word()?;
                parser.wants(b':')?;
                let kind = parser.kind()?.ok_or(NOT_KOTLIN)?;
                parser.takes(b',')?;
                parser.wants(b')')?;
                let value = parser.node(Node::Unknown);
                parser.declare(name, kind, Some(value));
                parser.block()
            })?;
            all.extend(value);
        }
        if self.takes_word("finally")? {
            self.branch()?;
        }
        Ok(self.any(&all))
    }

    /// `::name`, of which the sign was read.
    fn handled(&mut self, on: Option<Id>) -> Result<Id> {
        let line = self.line();
        let word = match self.next()? {
            What::Name(word) | What::Quoted(word) => word,
            _ => return Err(NOT_KOTLIN),
        };
        // `String::class`
        if word == "class" {
            return Ok(self.node(on.map_or(Node::Unknown, Node::Class)));
        }
        let is_alone = on.is_none();
        // `::DigestUtils` makes one, like `DigestUtils::new` in Java.
        let made = (is_alone && word.starts_with(char::is_uppercase)).then(|| {
            let class = self.number_of(word);
            (self.node(Node::Name(class)), self.number_of("<init>"))
        });
        let on = on.unwrap_or_else(|| self.node(Node::This));
        let own = (on, self.number_of(word));
        let at = self.node(Node::Function);
        for (on, name) in [Some(own), made].into_iter().flatten() {
            self.unit.handles.push(Handle {
                on,
                name,
                at,
                is_alone,
                method: self.method,
                line,
            });
        }
        Ok(at)
    }

    /// All that is done with a value: `.name`, `.call()`, `[1]`, `::name`, `!!`.
    fn behind(&mut self, mut value: Id) -> Result<Id> {
        loop {
            // Only what goes on with a point can be on the next line.
            if self.is(b'.') {
                self.next()?;
                value = self.part(value)?;
                continue;
            }
            if self.is_new_line() {
                return Ok(value);
            }
            match self.what() {
                What::Sign(b'?') if self.ahead(1) == What::Sign(HANDLE) => {
                    self.next()?;
                }
                What::Sign(SURE) => {
                    self.next()?;
                }
                What::Sign(STEP) => {
                    self.next()?;
                    value = self.node(Node::Unknown);
                }
                What::Sign(b'[') => {
                    self.next()?;
                    while !self.takes(b']')? {
                        self.expression()?;
                        if !self.takes(b',')? && !self.is(b']') {
                            return Err(NOT_KOTLIN);
                        }
                    }
                }
                What::Sign(HANDLE) => {
                    self.next()?;
                    value = self.handled(Some(value))?;
                }
                // What a function gives back can be one too.
                What::Sign(b'(') => {
                    let line = self.line();
                    let arguments = self.arguments()?;
                    value = self.call(Some(value), None, "invoke", &arguments, line);
                }
                What::Sign(b'{')
                    if !self.ends_at_block && matches!(self.unit.node(value), Node::Call(_)) =>
                {
                    self.lambda(None)?;
                }
                _ => return Ok(value),
            }
        }
    }

    /// Behind the point.
    fn part(&mut self, on: Id) -> Result<Id> {
        let line = self.line();
        let word = match self.next()? {
            What::Name(word) | What::Quoted(word) => word,
            // `call.(function)()`
            _ => return Err(NOT_KOTLIN),
        };
        if self.is(b'<') && !self.is_new_line() {
            self.call_types()?;
        }
        if !self.is_call() {
            let name = self.number_of(word);
            return Ok(self.reference(Node::Field(on, name), line));
        }
        if self.is(b'{') {
            match word {
                "apply" => {
                    self.lambda(Some((on, true)))?;
                    return Ok(on);
                }
                "also" => {
                    self.lambda(Some((on, false)))?;
                    return Ok(on);
                }
                "run" => return self.lambda(Some((on, true))),
                "let" | "use" => return self.lambda(Some((on, false))),
                "takeIf" | "takeUnless" | "ifEmpty" | "ifBlank" => {
                    let other = self.lambda(Some((on, false)))?;
                    return Ok(match word.starts_with("if") {
                        true => self.any(&[on, other]),
                        false => on,
                    });
                }
                // What is done with each of a list.
                "forEach"
                | "onEach"
                | "map"
                | "filter"
                | "first"
                | "firstOrNull"
                | "find"
                | "any"
                | "all"
                | "none"
                | "firstNotNullOfOrNull"
                | "mapNotNull"
                | "flatMap" => {
                    let given = self.lambda(Some((on, false)))?;
                    return Ok(match word {
                        "map" | "firstNotNullOfOrNull" | "mapNotNull" | "flatMap" => given,
                        "any" | "all" | "none" => self.node(Node::Unknown),
                        _ => on,
                    });
                }
                _ => {}
            }
        }
        let is_plain = self.is(b'(') && self.ahead(1) == What::Sign(b')');
        if is_plain
            && matches!(
                word,
                "toTypedArray"
                    | "toList"
                    | "toSet"
                    | "first"
                    | "last"
                    | "single"
                    | "firstOrNull"
                    | "asList"
                    | "asSequence"
                    | "trimIndent"
                    | "trimMargin"
                    | "orEmpty"
                    | "uppercase"
                    | "lowercase"
            )
        {
            self.skip()?;
            return Ok(on);
        }
        self.calls(Some(on), word, line)
    }
}

/// A value that a call is given, and the name of the parameter it is for.
#[derive(Clone, Copy)]
struct Given(Id, Option<Name>);

impl From<Id> for Given {
    fn from(id: Id) -> Self {
        Self(id, None)
    }
}

impl From<(Id, Option<Name>)> for Given {
    fn from((id, name): (Id, Option<Name>)) -> Self {
        Self(id, name)
    }
}

struct Kept<'a> {
    name: &'a str,
    variable: u32,
    is_changed: bool,
    modifiers: Modifiers,
    line: u32,
}

/// What Java calls to get and set a variable of a class.
pub(super) fn accessor_names(name: &str) -> (String, String) {
    let is_yes = name.starts_with("is") && !name[2..].starts_with(char::is_lowercase);
    let capital = capital(name);
    match is_yes {
        true => (name.to_owned(), format!("set{}", &name[2..])),
        false => (format!("get{capital}"), format!("set{capital}")),
    }
}

/// Types that no text is of.
pub(super) fn is_number(kind: &str) -> bool {
    PRIMITIVES.contains(&kind) || matches!(kind, "UByte" | "UInt" | "ULong" | "UShort")
}

fn capital(name: &str) -> String {
    let mut letters = name.chars();
    let first = letters.next().map(|c| c.to_uppercase().to_string());
    first.unwrap_or_default() + letters.as_str()
}

fn value(number: &str) -> Option<i32> {
    let number = number.replace('_', "").to_ascii_lowercase();
    let number = number.trim_end_matches(['l', 'u']);
    match number.strip_prefix("0x") {
        Some(digits) => i32::from_str_radix(digits, 16).ok(),
        None => number.parse().ok(),
    }
}
