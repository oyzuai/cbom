//! Python's grammar, as far as it matters for what code asks for: which names
//! get which values, and what is called with what. Everything else of the
//! language is recognized and passed over, and what isn't Python is refused, so
//! that a file is never half read without anyone knowing.

use super::{
    lexer::{Bad, Kind, Token},
    names_cryptography, Names, Sym,
};

pub(super) enum Expr {
    Name(Sym, u32),
    Text(Sym),
    /// How long it is, and what it says if that is the name of an algorithm. Of
    /// anything else it is not kept, since it can be a key.
    Bytes(u32, Sym),
    Int(i64),
    Bool(bool),
    Nothing,
    Attr(Box<Expr>, Sym, u32),
    Index(Box<(Expr, Expr)>),
    Call(Box<Call>),
    Lambda(Box<Def>),
    /// `a or b`, `a if test else b`: one of these, and what decides.
    Either(Vec<Expr>, Option<Box<Expr>>),
    /// Texts put together.
    Join(Vec<Expr>),
    /// A possible text format using `%`.
    Percent(Box<(Expr, Expr)>),
    List(Vec<Expr>),
    Dict(Vec<(Expr, Expr)>),
    Named(Sym, Box<Expr>),
    /// What each round gives, with the loops and tests around it.
    Loop(Box<Loop>),
    Spread(Box<Expr>),
    /// Given away, and so a result of the function around it.
    Yield(Box<Expr>),
    /// Something that is made of these.
    Other(Vec<Expr>),
}

pub(super) struct Loop {
    pub gives: Vec<Expr>,
    pub each: Vec<(Expr, Expr)>,
    pub tests: Vec<Expr>,
}

pub(super) struct Call {
    pub function: Expr,
    pub args: Vec<(Pass, Expr)>,
    pub line: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, serde::Serialize, serde::Deserialize)]
pub(super) enum Pass {
    Place,
    Name(Sym),
    /// `*list` (also `**dict` in earlier saved modules)
    Spread,
    /// `**dict`
    Keywords,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, serde::Serialize, serde::Deserialize)]
pub(super) enum Take {
    Any,
    NameOnly,
    Rest,
}

pub(super) struct Param {
    pub name: Sym,
    pub take: Take,
    pub default: Option<Expr>,
    pub kind: Option<Expr>,
}

pub(super) struct Def {
    pub name: Sym,
    pub params: Vec<Param>,
    pub decorators: Vec<Expr>,
    pub returns: Option<Expr>,
    pub body: Vec<Stmt>,
    pub line: u32,
}

pub(super) enum Stmt {
    Expr(Expr),
    Assign(Vec<Expr>, Expr),
    /// A name with its type, and its value where it has one.
    Typed(Expr, Expr, Option<Expr>),
    Each(Expr, Expr),
    Import {
        path: Sym,
        name: Option<Sym>,
        line: u32,
    },
    From {
        level: u32,
        path: Sym,
        /// Each with the name it gets. Empty for all there are.
        names: Vec<(Sym, Sym)>,
        line: u32,
    },
    Def(Box<Def>),
    Class {
        name: Sym,
        bases: Vec<Expr>,
        decorators: Vec<Expr>,
        body: Vec<Stmt>,
        line: u32,
    },
    Return(Expr),
    Global(Vec<Sym>),
    Nonlocal(Vec<Sym>),
}

/// How deep the tree may get. Whoever goes through it does so by calling itself.
const MAX_HEIGHT: u32 = 800;
/// The longest name of an algorithm.
const MAX_SAID: usize = 32;
/// Expressions in expressions while they are read.
const MAX_DEPTH: u32 = 210;

pub(super) struct Parser<'s, 'n> {
    text: &'s str,
    tokens: &'s [Token],
    at: usize,
    names: &'n mut Names,
    depth: u32,
    height: u32,
    /// In the pattern of a `case`, where `as` can stand anywhere.
    pattern: bool,
    /// The names behind `as` in it.
    captured: Vec<Sym>,
}

type Got<T> = Result<T, Bad>;

pub(super) fn parse(text: &str, tokens: &[Token], names: &mut Names) -> Got<Vec<Stmt>> {
    let mut parser = Parser {
        text,
        tokens,
        at: 0,
        names,
        depth: 0,
        height: 0,
        pattern: false,
        captured: Vec::new(),
    };
    let mut out = Vec::new();
    while parser.kind() != Kind::End {
        parser.statement(&mut out)?;
    }
    Ok(out)
}

const KEYWORDS: &[&str] = &[
    "False", "None", "True", "and", "as", "assert", "async", "await", "break", "class", "continue",
    "def", "del", "elif", "else", "except", "finally", "for", "from", "global", "if", "import",
    "in", "is", "lambda", "nonlocal", "not", "or", "pass", "raise", "return", "try", "while",
    "with", "yield",
];

impl<'s> Parser<'s, '_> {
    fn token(&self) -> Token {
        self.tokens[self.at.min(self.tokens.len() - 1)]
    }

    fn kind(&self) -> Kind {
        self.token().kind
    }

    fn line(&self) -> u32 {
        self.token().line
    }

    fn text_of(&self, token: Token) -> &'s str {
        &self.text[token.start as usize..token.end as usize]
    }

    /// Whether this operator or keyword is next.
    fn is(&self, wanted: &str) -> bool {
        self.is_at(self.at, wanted)
    }

    fn is_at(&self, at: usize, wanted: &str) -> bool {
        self.tokens.get(at).is_some_and(|token| {
            matches!(token.kind, Kind::Name | Kind::Op) && self.text_of(*token) == wanted
        })
    }

    fn eat(&mut self, wanted: &str) -> bool {
        let is = self.is(wanted);
        self.at += usize::from(is);
        is
    }

    fn need(&mut self, wanted: &str) -> Got<()> {
        self.eat(wanted).then_some(()).ok_or(Bad)
    }

    fn eat_kind(&mut self, kind: Kind) -> bool {
        let is = self.kind() == kind;
        self.at += usize::from(is && kind != Kind::End);
        is
    }

    fn need_kind(&mut self, kind: Kind) -> Got<()> {
        self.eat_kind(kind).then_some(()).ok_or(Bad)
    }

    fn name(&mut self) -> Got<Sym> {
        let token = self.token();
        let text = self.text_of(token);
        if token.kind != Kind::Name || KEYWORDS.contains(&text) {
            return Err(Bad);
        }
        self.at += 1;
        Ok(self.names.of(&super::spelled(text)))
    }

    fn statement(&mut self, out: &mut Vec<Stmt>) -> Got<()> {
        if self.kind() == Kind::Op && self.is("@") {
            let mut decorators = Vec::new();
            while self.eat("@") {
                decorators.push(self.expression()?);
                self.need_kind(Kind::Newline)?;
            }
            self.eat("async");
            return if self.is("class") {
                self.class(decorators, out)
            } else {
                self.def(decorators, out)
            };
        }
        if self.kind() == Kind::Name && self.compound(out)? {
            return Ok(());
        }
        loop {
            self.simple(out)?;
            if !self.eat(";") {
                break;
            }
            if self.kind() == Kind::Newline {
                break;
            }
        }
        self.need_kind(Kind::Newline)
    }

    /// Statements with a block. What is in the block goes to the statements
    /// around it, unless it is one of a function or class.
    fn compound(&mut self, out: &mut Vec<Stmt>) -> Got<bool> {
        if self.is("async") {
            let next = |wanted: &str| self.is_at(self.at + 1, wanted);
            if !(next("def") || next("for") || next("with")) {
                return Err(Bad);
            }
            self.at += 1;
        }
        let text = self.text_of(self.token());
        match text {
            "if" | "while" | "elif" => {
                self.at += 1;
                let test = self.named()?;
                out.push(Stmt::Expr(test));
                self.block(out)?;
            }
            "else" | "try" | "finally" => {
                self.at += 1;
                self.block(out)?;
            }
            "except" => {
                self.at += 1;
                self.eat("*");
                if !self.is(":") {
                    let kinds = self.list("")?;
                    out.push(Stmt::Expr(kinds));
                    if self.eat("as") {
                        let name = self.name()?;
                        out.push(self.unknown(name));
                    }
                }
                self.block(out)?;
            }
            "for" => {
                self.at += 1;
                let target = self.targets()?;
                self.need("in")?;
                let from = self.list("")?;
                out.push(Stmt::Each(target, from));
                self.block(out)?;
            }
            "with" => {
                self.at += 1;
                self.with(out)?;
                self.block(out)?;
            }
            "def" => self.def(Vec::new(), out)?,
            "class" => self.class(Vec::new(), out)?,
            "match" => return self.matches(out),
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn block(&mut self, out: &mut Vec<Stmt>) -> Got<()> {
        self.need(":")?;
        if !self.eat_kind(Kind::Newline) {
            loop {
                self.simple(out)?;
                if !self.eat(";") || self.kind() == Kind::Newline {
                    break;
                }
            }
            return self.need_kind(Kind::Newline);
        }
        self.need_kind(Kind::Indent)?;
        while !self.eat_kind(Kind::Dedent) {
            if self.kind() == Kind::End {
                return Err(Bad);
            }
            self.statement(out)?;
        }
        Ok(())
    }

    fn with(&mut self, out: &mut Vec<Stmt>) -> Got<()> {
        // `with (a as b, c as d):` and `with (a, b):` look the same at first.
        if self.is("(") {
            let (start, depth) = (self.at, self.depth);
            let known = out.len();
            self.at += 1;
            if self.with_items(out, ")").is_ok() && self.eat(")") && self.is(":") {
                return Ok(());
            }
            out.truncate(known);
            (self.at, self.depth) = (start, depth);
        }
        self.with_items(out, ":")
    }

    fn with_items(&mut self, out: &mut Vec<Stmt>, end: &str) -> Got<()> {
        while !self.is(end) {
            let value = self.expression()?;
            if self.eat("as") {
                let target = self.unary_target()?;
                out.push(Stmt::Assign(vec![target], value));
            } else {
                out.push(Stmt::Expr(value));
            }
            if !self.eat(",") {
                break;
            }
        }
        self.is(end).then_some(()).ok_or(Bad)
    }

    /// The name gets a value that can't be told.
    fn unknown(&self, name: Sym) -> Stmt {
        let target = Expr::Name(name, self.line());
        Stmt::Assign(vec![target], Expr::Other(Vec::new()))
    }

    /// `match` is only a keyword where a block of cases follows.
    fn matches(&mut self, out: &mut Vec<Stmt>) -> Got<bool> {
        let (start, depth) = (self.at, self.depth);
        self.at += 1;
        let subject = self.list("");
        let is_match = subject.is_ok()
            && self.eat(":")
            && self.eat_kind(Kind::Newline)
            && self.eat_kind(Kind::Indent)
            && self.is("case");
        let Some(subject) = subject.ok().filter(|_| is_match) else {
            (self.at, self.depth) = (start, depth);
            return Ok(false);
        };
        out.push(Stmt::Expr(subject));
        while !self.eat_kind(Kind::Dedent) {
            self.need("case")?;
            self.pattern = true;
            let pattern = self.list("if");
            self.pattern = false;
            let pattern = pattern?;
            let mut names = std::mem::take(&mut self.captured);
            captures(&pattern, &mut names);
            out.extend(names.into_iter().map(|name| self.unknown(name)));
            out.push(Stmt::Expr(pattern));
            if self.eat("if") {
                let test = self.named()?;
                out.push(Stmt::Expr(test));
            }
            self.block(out)?;
        }
        Ok(true)
    }

    fn def(&mut self, decorators: Vec<Expr>, out: &mut Vec<Stmt>) -> Got<()> {
        self.need("def")?;
        let line = self.line();
        let name = self.name()?;
        self.type_params()?;
        self.need("(")?;
        let params = self.params(")", true)?;
        self.need(")")?;
        let returns = if self.eat("->") {
            Some(self.list("")?)
        } else {
            None
        };
        let mut body = Vec::new();
        self.block(&mut body)?;
        out.push(Stmt::Def(Box::new(Def {
            name,
            params,
            decorators,
            returns,
            body,
            line,
        })));
        Ok(())
    }

    fn type_params(&mut self) -> Got<()> {
        if self.eat("[") {
            while !self.eat("]") {
                let _ = self.eat("*") || self.eat("**");
                self.name()?;
                if self.eat(":") {
                    self.expression()?;
                }
                if self.eat("=") {
                    self.eat("*");
                    self.expression()?;
                }
                if !self.eat(",") && !self.is("]") {
                    return Err(Bad);
                }
            }
        }
        Ok(())
    }

    fn params(&mut self, end: &str, typed: bool) -> Got<Vec<Param>> {
        let mut out = Vec::new();
        let mut take = Take::Any;
        while !self.is(end) {
            if self.eat("/") {
                // Those before it have no name for the caller, which only
                // matters to a program that can't run.
            } else if self.is("*") && (self.is_at(self.at + 1, ",")) {
                self.at += 1;
                take = Take::NameOnly;
            } else {
                let rest = if self.eat("*") {
                    take = Take::NameOnly;
                    true
                } else {
                    self.eat("**")
                };
                let name = self.name()?;
                let kind = if typed && self.eat(":") {
                    self.eat("*");
                    Some(self.expression()?)
                } else {
                    None
                };
                let default = if self.eat("=") {
                    Some(self.expression()?)
                } else {
                    None
                };
                out.push(Param {
                    name,
                    take: if rest { Take::Rest } else { take },
                    default,
                    kind,
                });
            }
            if !self.eat(",") {
                break;
            }
        }
        Ok(out)
    }

    fn class(&mut self, decorators: Vec<Expr>, out: &mut Vec<Stmt>) -> Got<()> {
        self.need("class")?;
        let line = self.line();
        let name = self.name()?;
        self.type_params()?;
        let mut bases = Vec::new();
        if self.eat("(") {
            let given = self.args()?.into_iter();
            bases = given
                .filter(|(pass, _)| *pass == Pass::Place)
                .map(|(_, base)| base)
                .collect();
        }
        let mut body = Vec::new();
        self.block(&mut body)?;
        out.push(Stmt::Class {
            name,
            bases,
            decorators,
            body,
            line,
        });
        Ok(())
    }

    fn simple(&mut self, out: &mut Vec<Stmt>) -> Got<()> {
        let is_name = self.kind() == Kind::Name;
        let text = if is_name {
            self.text_of(self.token())
        } else {
            ""
        };
        match text {
            "pass" | "break" | "continue" => self.at += 1,
            "import" => return self.import(out),
            "from" => return self.from(out),
            "global" | "nonlocal" => {
                self.at += 1;
                let mut names = vec![self.name()?];
                while self.eat(",") {
                    names.push(self.name()?);
                }
                out.push(match text {
                    "global" => Stmt::Global(names),
                    _ => Stmt::Nonlocal(names),
                });
            }
            "return" => {
                self.at += 1;
                if !matches!(self.kind(), Kind::Newline) && !self.is(";") {
                    let value = self.list("")?;
                    out.push(Stmt::Return(value));
                }
            }
            "raise" | "assert" | "del" => {
                self.at += 1;
                let mut parts = Vec::new();
                while !matches!(self.kind(), Kind::Newline) && !self.is(";") {
                    parts.push(self.expression()?);
                    if !(self.eat(",") || self.eat("from")) {
                        break;
                    }
                }
                out.push(Stmt::Expr(Expr::Other(parts)));
            }
            "type" if self.is_type_alias() => {
                self.at += 1;
                self.name()?;
                self.type_params()?;
                self.need("=")?;
                self.expression()?;
            }
            _ => return self.assignment(out),
        }
        Ok(())
    }

    fn is_type_alias(&self) -> bool {
        let next = self.tokens.get(self.at + 1);
        next.is_some_and(|next| next.kind == Kind::Name && !KEYWORDS.contains(&self.text_of(*next)))
            && (self.is_at(self.at + 2, "=") || self.is_at(self.at + 2, "["))
    }

    fn assignment(&mut self, out: &mut Vec<Stmt>) -> Got<()> {
        let first = self.list("")?;
        if self.eat(":") {
            let kind = self.list("")?;
            let value = if self.eat("=") {
                Some(self.list("")?)
            } else {
                None
            };
            out.push(Stmt::Typed(first, kind, value));
            return Ok(());
        }
        const CHANGES: &[&str] = &[
            "+=", "-=", "*=", "/=", "//=", "%=", "@=", "&=", "|=", "^=", ">>=", "<<=", "**=",
        ];
        if self.kind() == Kind::Op && CHANGES.iter().any(|op| self.is(op)) {
            // What it adds is one more thing that the name can stand for.
            self.at += 1;
            let value = self.list("")?;
            out.push(Stmt::Assign(vec![first], value));
            return Ok(());
        }
        let mut all = vec![first];
        while self.eat("=") {
            all.push(self.list("")?);
        }
        let value = all.pop().ok_or(Bad)?;
        out.push(if all.is_empty() {
            Stmt::Expr(value)
        } else {
            Stmt::Assign(all, value)
        });
        Ok(())
    }

    fn dotted(&mut self) -> Got<String> {
        let first = self.name()?;
        let mut path = self.names.text(first).to_owned();
        while self.eat(".") {
            let next = self.name()?;
            path.push('.');
            path.push_str(self.names.text(next));
        }
        Ok(path)
    }

    fn import(&mut self, out: &mut Vec<Stmt>) -> Got<()> {
        let line = self.line();
        self.need("import")?;
        loop {
            let path = self.dotted()?;
            let path = self.names.of(&path);
            let name = if self.eat("as") {
                Some(self.name()?)
            } else {
                None
            };
            out.push(Stmt::Import { path, name, line });
            if !self.eat(",") {
                return Ok(());
            }
        }
    }

    fn from(&mut self, out: &mut Vec<Stmt>) -> Got<()> {
        let line = self.line();
        self.need("from")?;
        let mut level = 0;
        loop {
            if self.eat(".") {
                level += 1;
            } else if self.eat("...") {
                level += 3;
            } else {
                break;
            }
        }
        let path = if self.is("import") {
            String::new()
        } else {
            self.dotted()?
        };
        let path = self.names.of(&path);
        self.need("import")?;
        let mut names = Vec::new();
        if !self.eat("*") {
            let bracket = self.eat("(");
            loop {
                let name = self.name()?;
                let own = if self.eat("as") { self.name()? } else { name };
                names.push((name, own));
                if !self.eat(",") || bracket && self.is(")") {
                    break;
                }
            }
            if bracket {
                self.need(")")?;
            }
        }
        out.push(Stmt::From {
            level,
            path,
            names,
            line,
        });
        Ok(())
    }

    /// Expressions with commas between them, which make a tuple.
    fn list(&mut self, end: &str) -> Got<Expr> {
        let first = self.element()?;
        if !self.is(",") {
            return Ok(first);
        }
        let mut all = vec![first];
        while self.eat(",") {
            let ends = match self.kind() {
                Kind::Newline | Kind::End | Kind::Close => true,
                Kind::Op => ["=", ")", "]", "}", ":", ";"].iter().any(|op| self.is(op)),
                Kind::Name => self.is("in") || !end.is_empty() && self.is(end),
                _ => false,
            };
            if ends {
                break;
            }
            all.push(self.element()?);
        }
        Ok(Expr::List(all))
    }

    /// One of a list, which can be spread.
    fn element(&mut self) -> Got<Expr> {
        if self.eat("*") {
            let from = self.expression()?;
            return Ok(Expr::Spread(Box::new(from)));
        }
        self.named()
    }

    /// With `:=` or a `yield`.
    fn named(&mut self) -> Got<Expr> {
        if self.is("yield") {
            self.at += 1;
            self.eat("from");
            let ends = matches!(self.kind(), Kind::Newline | Kind::Close)
                || [")", "]", "}", ";", "=", ","].iter().any(|op| self.is(op));
            let value = if ends { Expr::Nothing } else { self.list("")? };
            return Ok(Expr::Yield(Box::new(value)));
        }
        if self.kind() == Kind::Name && self.is_at(self.at + 1, ":=") {
            let name = self.name()?;
            self.at += 1;
            let value = self.expression()?;
            return Ok(Expr::Named(name, Box::new(value)));
        }
        self.expression()
    }

    /// What stands between `for` and `in`.
    fn targets(&mut self) -> Got<Expr> {
        let mut all = Vec::new();
        loop {
            all.push(self.unary_target()?);
            if !self.eat(",") || self.is("in") {
                break;
            }
        }
        if all.len() == 1 && !self.is_at(self.at.wrapping_sub(1), ",") {
            return all.pop().ok_or(Bad);
        }
        Ok(Expr::List(all))
    }

    fn unary_target(&mut self) -> Got<Expr> {
        self.eat("*");
        self.postfix()
    }

    fn expression(&mut self) -> Got<Expr> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(Bad);
        }
        let around = std::mem::replace(&mut self.height, 0);
        let out = self.conditional()?;
        self.depth -= 1;
        // A few layers can be around what was measured.
        self.height += 4;
        if self.height > MAX_HEIGHT {
            return Err(Bad);
        }
        self.height = self.height.max(around);
        Ok(out)
    }

    fn conditional(&mut self) -> Got<Expr> {
        let line = self.line();
        if self.eat("lambda") {
            let params = self.params(":", false)?;
            self.need(":")?;
            let value = self.expression()?;
            return Ok(Expr::Lambda(Box::new(Def {
                name: self.names.of("<lambda>"),
                params,
                decorators: Vec::new(),
                returns: None,
                body: vec![Stmt::Return(value)],
                line,
            })));
        }
        let mut value = self.either()?;
        if !self.pattern && self.eat("if") {
            let test = self.either()?;
            self.need("else")?;
            let other = self.expression()?;
            value = Expr::Either(vec![value, other], Some(Box::new(test)));
        }
        if self.pattern && self.eat("as") {
            let name = self.name()?;
            self.captured.push(name);
        }
        Ok(value)
    }

    fn either(&mut self) -> Got<Expr> {
        let first = self.comparison()?;
        if !(self.is("or") || self.is("and")) {
            return Ok(first);
        }
        let mut all = vec![first];
        while self.eat("or") || self.eat("and") {
            all.push(self.comparison()?);
        }
        Ok(Expr::Either(all, None))
    }

    /// Everything that binds more than `and`. Of these only `+` can give a text.
    fn comparison(&mut self) -> Got<Expr> {
        let mut is_other = false;
        while self.eat("not") {
            is_other = true;
        }
        let mut only_adds = true;
        let (mut only_percent, mut shifted) = (false, false);
        let mut all = vec![self.unary()?];
        loop {
            const OPS: &[&str] = &[
                "-", "*", "/", "//", "@", "**", ">>", "&", "|", "^", "<", ">", "<=", ">=", "==",
                "!=",
            ];
            if self.kind() == Kind::Op && self.eat("+") {
                only_percent = false;
            } else if self.kind() == Kind::Op && self.eat("<<") {
                shifted = all.len() == 1;
                only_adds = false;
            } else if self.kind() == Kind::Op && self.eat("%") {
                only_percent = all.len() == 1;
                only_adds = false;
            } else if self.kind() == Kind::Op && OPS.iter().any(|op| self.eat(op))
                || self.eat("in") && !self.pattern
                || self.eat("is")
            {
                only_adds = false;
                only_percent = false;
                self.eat("not");
            } else if self.is("not") && self.is_at(self.at + 1, "in") {
                self.at += 2;
                only_adds = false;
                only_percent = false;
            } else {
                break;
            }
            all.push(self.unary()?);
        }
        if all.len() == 1 && !is_other {
            return all.pop().ok_or(Bad);
        }
        if shifted && !is_other {
            if let [Expr::Int(value), Expr::Int(bits @ 0..64)] = all.as_slice() {
                if let Ok(shifted) = i64::try_from(i128::from(*value) << *bits) {
                    return Ok(Expr::Int(shifted));
                }
            }
        }
        if only_percent && !is_other && all.len() == 2 {
            let mut values = all.into_iter();
            return Ok(Expr::Percent(Box::new((
                values.next().ok_or(Bad)?,
                values.next().ok_or(Bad)?,
            ))));
        }
        Ok(if only_adds && !is_other {
            Expr::Join(all)
        } else {
            Expr::Other(all)
        })
    }

    fn unary(&mut self) -> Got<Expr> {
        let mut signs = 0;
        while self.kind() == Kind::Op && (self.eat("-") || self.eat("+") || self.eat("~")) {
            signs += 1;
        }
        self.eat("await");
        let value = self.postfix()?;
        Ok(match value {
            Expr::Int(number) if signs == 1 => Expr::Int(number.checked_neg().unwrap_or(0)),
            value if signs > 0 => Expr::Other(vec![value]),
            value => value,
        })
    }

    fn postfix(&mut self) -> Got<Expr> {
        let mut value = self.atom()?;
        while self.kind() == Kind::Op {
            let line = self.line();
            if self.eat(".") {
                let name = self.name()?;
                value = Expr::Attr(Box::new(value), name, line);
            } else if self.eat("(") {
                let args = self.args()?;
                value = Expr::Call(Box::new(Call {
                    function: value,
                    args,
                    line,
                }));
            } else if self.eat("[") {
                let index = self.index()?;
                value = Expr::Index(Box::new((value, index)));
            } else {
                break;
            }
            self.height += 1;
            if self.height > MAX_HEIGHT {
                return Err(Bad);
            }
        }
        Ok(value)
    }

    /// Up to and with the closing bracket.
    fn args(&mut self) -> Got<Vec<(Pass, Expr)>> {
        let mut out = Vec::new();
        while !self.eat(")") {
            if self.is("*") || self.is("**") {
                let pass = if self.eat("*") {
                    Pass::Spread
                } else {
                    self.at += 1;
                    Pass::Keywords
                };
                let value = self.expression()?;
                out.push((pass, value));
            } else if self.kind() == Kind::Name && self.is_at(self.at + 1, "=") {
                let name = self.name()?;
                self.at += 1;
                let value = self.expression()?;
                out.push((Pass::Name(name), value));
            } else {
                let value = self.named()?;
                let value = self.loops(vec![value])?;
                out.push((Pass::Place, value));
            }
            if !self.eat(",") && !self.is(")") {
                return Err(Bad);
            }
        }
        Ok(out)
    }

    fn index(&mut self) -> Got<Expr> {
        let mut all = Vec::new();
        let mut is_one = true;
        while !self.eat("]") {
            if self.eat(":") {
                is_one = false;
            } else if self.eat(",") {
                if all.is_empty() && is_one {
                    return Err(Bad);
                }
                is_one = false;
            } else {
                all.push(self.element()?);
                if ![":", ",", "]"].iter().any(|op| self.is(op)) {
                    return Err(Bad);
                }
            }
        }
        match all.pop() {
            Some(only) if is_one && all.is_empty() => Ok(only),
            Some(last) => {
                all.push(last);
                Ok(Expr::Other(all))
            }
            None if is_one => Err(Bad),
            None => Ok(Expr::Other(all)),
        }
    }

    /// The loops of a comprehension around what it gives, if there are any.
    fn loops(&mut self, mut gives: Vec<Expr>) -> Got<Expr> {
        let (mut each, mut tests) = (Vec::new(), Vec::new());
        loop {
            if self.is("async") && self.is_at(self.at + 1, "for") {
                self.at += 1;
            }
            if self.eat("for") {
                let target = self.targets()?;
                self.need("in")?;
                let from = self.either()?;
                each.push((target, from));
            } else if !each.is_empty() && self.eat("if") {
                let test = if self.kind() == Kind::Name && self.is_at(self.at + 1, ":=") {
                    self.named()?
                } else {
                    self.either()?
                };
                tests.push(test);
            } else {
                break;
            }
        }
        if each.is_empty() {
            return match gives.len() {
                1 => gives.pop().ok_or(Bad),
                _ => Ok(Expr::Other(gives)),
            };
        }
        Ok(Expr::Loop(Box::new(Loop { gives, each, tests })))
    }

    fn atom(&mut self) -> Got<Expr> {
        let token = self.token();
        match token.kind {
            Kind::Name => {
                let known = match self.text_of(token) {
                    "None" => Expr::Nothing,
                    "True" => Expr::Bool(true),
                    "False" => Expr::Bool(false),
                    _ => return Ok(Expr::Name(self.name()?, token.line)),
                };
                self.at += 1;
                Ok(known)
            }
            Kind::Number => {
                self.at += 1;
                Ok(number(self.text_of(token)))
            }
            Kind::Text | Kind::FStart => self.strings(),
            Kind::Op => match self.text_of(token) {
                "(" => {
                    self.at += 1;
                    if self.eat(")") {
                        return Ok(Expr::List(Vec::new()));
                    }
                    let inner = self.expression_group(")")?;
                    self.need(")")?;
                    Ok(inner)
                }
                "[" => {
                    self.at += 1;
                    if self.eat("]") {
                        return Ok(Expr::List(Vec::new()));
                    }
                    let inner = self.expression_group("]")?;
                    self.need("]")?;
                    Ok(match inner {
                        // `[(a, b)]` can't be told from `[a, b]` here, and
                        // either way these are what is in it.
                        list @ (Expr::List(_) | Expr::Loop(_)) => list,
                        one => Expr::List(vec![one]),
                    })
                }
                "{" => {
                    self.at += 1;
                    self.braces()
                }
                "..." => {
                    self.at += 1;
                    Ok(Expr::Nothing)
                }
                // `except*` and patterns such as `-1` are read elsewhere.
                "*" if self.pattern => {
                    self.at += 1;
                    self.postfix()
                }
                _ => Err(Bad),
            },
            _ => Err(Bad),
        }
    }

    fn expression_group(&mut self, end: &str) -> Got<Expr> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(Bad);
        }
        let inner = self.list(end)?;
        let inner = self.loops(vec![inner])?;
        self.depth -= 1;
        Ok(inner)
    }

    fn braces(&mut self) -> Got<Expr> {
        let (mut pairs, mut all) = (Vec::new(), Vec::new());
        while !self.eat("}") {
            if self.eat("**") {
                let from = self.expression()?;
                pairs.push((Expr::Nothing, Expr::Spread(Box::new(from))));
            } else {
                let key = self.element()?;
                if self.eat(":") {
                    let value = self.expression()?;
                    if self.is("for") || self.is("async") {
                        let out = self.loops(vec![key, value])?;
                        self.need("}")?;
                        return Ok(out);
                    }
                    pairs.push((key, value));
                } else {
                    let value = self.loops(vec![key])?;
                    let is_loop = matches!(value, Expr::Loop(_)) && !self.is(",");
                    if is_loop && all.is_empty() {
                        self.need("}")?;
                        return Ok(value);
                    }
                    all.push(value);
                }
            }
            if !self.eat(",") && !self.is("}") {
                return Err(Bad);
            }
        }
        Ok(if all.is_empty() {
            Expr::Dict(pairs)
        } else if pairs.is_empty() {
            Expr::List(all)
        } else {
            return Err(Bad);
        })
    }

    /// Strings that stand next to each other are one.
    fn strings(&mut self) -> Got<Expr> {
        let mut parts: Vec<Expr> = Vec::new();
        let mut text = String::new();
        let mut bytes = None;
        let mut said = String::new();
        loop {
            let token = self.token();
            match token.kind {
                Kind::Text => {
                    self.at += 1;
                    let (value, is_bytes) = string(self.text_of(token)).ok_or(Bad)?;
                    if is_bytes {
                        // Each letter is a byte, whatever it is written as.
                        *bytes.get_or_insert(0) += value.chars().count() as u32;
                        if said.len() + value.len() <= MAX_SAID {
                            said.push_str(&value);
                        }
                    } else {
                        text.push_str(&value);
                    }
                }
                Kind::FStart => {
                    let raw = self.text_of(token).contains(['r', 'R']);
                    self.at += 1;
                    while !self.eat_kind(Kind::FEnd) {
                        let token = self.token();
                        if self.eat_kind(Kind::Piece) {
                            let piece = self.text_of(token);
                            let piece = if raw {
                                piece.into()
                            } else {
                                unescaped(piece, false)
                            };
                            text.push_str(&piece.replace("{{", "{").replace("}}", "}"));
                            continue;
                        }
                        self.need_kind(Kind::Open)?;
                        if !text.is_empty() {
                            let known = std::mem::take(&mut text);
                            parts.push(Expr::Text(self.names.of(&known)));
                        }
                        self.depth += 1;
                        if self.depth > MAX_DEPTH {
                            return Err(Bad);
                        }
                        let value = self.list("")?;
                        self.depth -= 1;
                        self.eat("=");
                        self.need_kind(Kind::Close)?;
                        parts.push(value);
                    }
                }
                _ => break,
            }
        }
        if let Some(length) = bytes {
            // Most are keys and data, and those are never kept.
            let is_name = said.len() == length as usize
                && said.bytes().all(|byte| matches!(byte, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'/'))
                && names_cryptography(&said);
            let said = if is_name { said.as_str() } else { "" };
            return Ok(Expr::Bytes(length, self.names.of(said)));
        }
        if parts.is_empty() || !text.is_empty() {
            parts.push(Expr::Text(self.names.of(&text)));
        }
        if parts.len() == 1 && matches!(parts[0], Expr::Text(_)) {
            return parts.pop().ok_or(Bad);
        }
        self.height += 2;
        Ok(Expr::Join(parts))
    }
}

fn number(text: &str) -> Expr {
    let plain = text.replace('_', "").to_ascii_lowercase();
    let value = if let Some(hex) = plain.strip_prefix("0x") {
        u64::from_str_radix(hex, 16).ok()
    } else if let Some(octal) = plain.strip_prefix("0o") {
        u64::from_str_radix(octal, 8).ok()
    } else if let Some(bits) = plain.strip_prefix("0b") {
        u64::from_str_radix(bits, 2).ok()
    } else {
        plain.parse().ok()
    };
    // Constants of 64 bits are kept by their bits.
    let value = value.map(|value| value as i64);
    value
        .or_else(|| long(&plain))
        .map_or(Expr::Nothing, Expr::Int)
}

/// Stands for how the primes of all groups of RFC 2409 and 3526 start.
pub(super) const DH_PRIME: i64 = 0xc90f_daa2_2168_c234_u64 as i64;
/// Stands for the order of the group of Ed25519, which people write as
/// `2**252 + 27742317777372353535851937790883648493`.
pub(super) const ED25519_ORDER: i64 = 0x5812_631a_5cf5_d3ed;

/// One of the numbers of more than 64 bits that are known.
fn long(plain: &str) -> Option<i64> {
    match plain {
        "27742317777372353535851937790883648493" => Some(ED25519_ORDER),
        _ if plain.starts_with("0xffffffffffffffffc90fdaa22168c234") => Some(DH_PRIME),
        _ => None,
    }
}

/// What a string says, and whether it is one of bytes.
fn string(token: &str) -> Option<(String, bool)> {
    let quote = token.find(['"', '\''])?;
    let (prefix, rest) = token.split_at(quote);
    let has = |letter: char| prefix.chars().any(|c| c.eq_ignore_ascii_case(&letter));
    let quotes = if rest.len() >= 6 && (rest.starts_with("\"\"\"") || rest.starts_with("'''")) {
        3
    } else {
        1
    };
    let inner = rest.get(quotes..rest.len().checked_sub(quotes)?)?;
    let text = if has('r') {
        inner.to_owned()
    } else {
        unescaped(inner, has('b'))
    };
    Some((text, has('b')))
}

fn unescaped(text: &str, bytes: bool) -> String {
    if !text.contains('\\') {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text.chars();
    while let Some(letter) = rest.next() {
        if letter != '\\' {
            out.push(letter);
            continue;
        }
        let code = |rest: &mut std::str::Chars, digits: usize| {
            let text: String = rest.clone().take(digits).collect();
            let value = u32::from_str_radix(&text, 16).ok()?;
            rest.nth(digits - 1);
            char::from_u32(value)
        };
        let Some(next) = rest.next() else { break };
        match next {
            '\n' => {}
            '\r' => {
                if rest.as_str().starts_with('\n') {
                    rest.next();
                }
            }
            'n' => out.push('\n'),
            't' => out.push('\t'),
            'r' => out.push('\r'),
            'a' => out.push('\x07'),
            'b' => out.push('\x08'),
            'f' => out.push('\x0c'),
            'v' => out.push('\x0b'),
            '\\' | '\'' | '"' => out.push(next),
            'x' => out.extend(code(&mut rest, 2)),
            'u' if !bytes => out.extend(code(&mut rest, 4)),
            'U' if !bytes => out.extend(code(&mut rest, 8)),
            '0'..='7' => {
                let mut value = next as u32 - '0' as u32;
                for _ in 0..2 {
                    let Some(digit) = rest.clone().next().and_then(|c| c.to_digit(8)) else {
                        break;
                    };
                    value = value * 8 + digit;
                    rest.next();
                }
                out.extend(char::from_u32(value));
            }
            _ => {
                out.push('\\');
                out.push(next);
            }
        }
    }
    out
}

/// The names that a pattern gives a part of the value to.
fn captures(pattern: &Expr, out: &mut Vec<Sym>) {
    match pattern {
        Expr::Name(name, _) => out.push(*name),
        Expr::Spread(inner) => captures(inner, out),
        Expr::List(all) | Expr::Other(all) | Expr::Either(all, _) => {
            all.iter().for_each(|one| captures(one, out));
        }
        Expr::Dict(pairs) => pairs.iter().for_each(|(_, value)| captures(value, out)),
        Expr::Call(call) => call.args.iter().for_each(|(_, one)| captures(one, out)),
        _ => {}
    }
}
