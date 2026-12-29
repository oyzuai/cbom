//! What one Python file says, without its order: which values each name can
//! have, what each function gives back, and what is asked for where.

use super::{
    parser::{Call, Def, Expr, Pass, Stmt, Take, DH_PRIME, ED25519_ORDER},
    Names, Sym,
};
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    sync::LazyLock,
};

/// The place of a value among those of its file.
pub(super) type At = u32;

#[derive(Clone, Copy, Debug, serde::Serialize, serde::Deserialize)]
pub(super) enum Node {
    Text(Sym),
    Bytes(u32, Sym),
    Int(i64),
    Bool(bool),
    Nothing,
    /// Can't be told from the code.
    Open,
    /// What a caller gives to a parameter, if it isn't a caller that is known.
    Given,
    Var(u32, Sym),
    Attr(At, Sym),
    /// `getattr(value, name)`
    GetAttr(At, At),
    Index(At, At),
    /// One of the file's calls.
    Call(u32),
    /// Parts of the file's lists: from, how many.
    Either(u32, u32),
    List(u32, u32),
    Dict(u32, u32),
    Join(u32, u32),
    Percent(At, At),
    /// One of what is in it.
    Each(At),
    Import(u32, Sym),
    Func(u32),
    Class(u32),
    /// An object of the class.
    Made(u32),
    /// An object of what the type of a parameter names.
    OfType(At),
}

#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct Asks {
    pub function: At,
    pub args: Vec<(Pass, At)>,
    pub line: u32,
    /// The function or class it is in.
    pub scope: u32,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub(super) enum ScopeKind {
    File,
    Class {
        bases: Vec<At>,
        /// One decorator and ordered required fields of a possible data class.
        record: Option<Box<(At, Vec<Sym>)>>,
    },
    Function {
        params: Vec<(Sym, Take)>,
        returns: Vec<At>,
        how: How,
    },
}

/// How a function of a class is reached.
#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) enum How {
    Plain,
    Static,
    /// Its first parameter is the class.
    Class,
    /// Read like a value.
    Property,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct Scope {
    pub around: u32,
    pub name: Sym,
    pub kind: ScopeKind,
    pub line: u32,
}

/// A value that is mentioned, and not only to call it.
#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct Mention {
    pub value: At,
    pub line: u32,
    pub scope: u32,
    /// It only gets another name here.
    pub renamed: bool,
}

/// `into[key] = …`, or a method that does the same.
#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct Put {
    pub into: At,
    /// A list or dictionary with what is new in it.
    pub more: At,
    pub line: u32,
}

/// `object.name = value`
#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct Set {
    pub object: At,
    /// None if the name can't be told.
    pub name: Option<Sym>,
    pub value: At,
    /// It is set on the first parameter of a method.
    pub own: bool,
    pub line: u32,
    pub scope: u32,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct Module {
    /// Where the file is.
    #[serde(with = "crate::wire::path")]
    pub path: String,
    /// Its folder and name, from the archive or folder it is in on.
    pub place: u32,
    pub is_package: bool,
    /// It belongs to something that was installed beside the program.
    pub installed: bool,
    /// Only what other files can use of it was read.
    pub light: bool,
    pub nodes: Vec<Node>,
    pub lists: Vec<At>,
    pub calls: Vec<Asks>,
    pub scopes: Vec<Scope>,
    #[serde(with = "crate::wire::pairs")]
    pub defs: HashMap<(u32, Sym), Vec<At>>,
    /// `from x import *`
    pub stars: Vec<At>,
    pub imports: Vec<(At, u32)>,
    pub mentions: Vec<Mention>,
    /// Numbers and texts that are parts of an algorithm.
    #[serde(deserialize_with = "constants")]
    pub constants: Vec<(&'static str, u32, u32)>,
    /// What is put into lists and dictionaries, wherever they come from.
    pub puts: Vec<Put>,
    /// What is set on objects of any class, and on files.
    pub sets: Vec<Set>,
}

fn constants<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<(&'static str, u32, u32)>, D::Error> {
    let values: Vec<(crate::wire::Label, u32, u32)> =
        serde::Deserialize::deserialize(deserializer)?;
    Ok(values
        .into_iter()
        .map(|(name, start, end)| (name.0, start, end))
        .collect())
}

impl Module {
    pub(super) fn remap(&mut self, symbol: impl Fn(Sym) -> Sym) {
        for node in &mut self.nodes {
            match node {
                Node::Text(name)
                | Node::Bytes(_, name)
                | Node::Var(_, name)
                | Node::Attr(_, name)
                | Node::Import(_, name) => *name = symbol(*name),
                Node::Int(_)
                | Node::Bool(_)
                | Node::Nothing
                | Node::Open
                | Node::Given
                | Node::GetAttr(_, _)
                | Node::Index(_, _)
                | Node::Call(_)
                | Node::Either(_, _)
                | Node::List(_, _)
                | Node::Dict(_, _)
                | Node::Join(_, _)
                | Node::Percent(_, _)
                | Node::Each(_)
                | Node::Func(_)
                | Node::Class(_)
                | Node::Made(_)
                | Node::OfType(_) => {}
            }
        }
        for call in &mut self.calls {
            for (pass, _) in &mut call.args {
                if let Pass::Name(name) = pass {
                    *name = symbol(*name);
                }
            }
        }
        for scope in &mut self.scopes {
            scope.name = symbol(scope.name);
            if let ScopeKind::Class {
                record: Some(record),
                ..
            } = &mut scope.kind
            {
                for field in &mut record.1 {
                    *field = symbol(*field);
                }
            }
            if let ScopeKind::Function { params, .. } = &mut scope.kind {
                for (name, _) in params {
                    *name = symbol(*name);
                }
            }
        }
        self.defs = std::mem::take(&mut self.defs)
            .into_iter()
            .map(|((scope, name), values)| ((scope, symbol(name)), values))
            .collect();
        for set in &mut self.sets {
            set.name = set.name.map(&symbol);
        }
    }

    pub(super) fn part(&self, from: u32, count: u32) -> &[At] {
        let from = from as usize;
        &self.lists[from..from + count as usize]
    }

    /// About how much memory it takes.
    pub(super) fn size(&self) -> usize {
        self.path.len() * 2
            + self.puts.len() * size_of::<Put>()
            + self.sets.len() * size_of::<Set>()
            + self.nodes.len() * size_of::<Node>()
            + self.lists.len() * 4
            + self.calls.len() * size_of::<Asks>()
            + self.scopes.len() * size_of::<Scope>()
            + self
                .scopes
                .iter()
                .map(|scope| match &scope.kind {
                    ScopeKind::Class {
                        record: Some(record),
                        ..
                    } => size_of::<(At, Vec<Sym>)>() + record.1.capacity() * size_of::<Sym>(),
                    _ => 0,
                })
                .sum::<usize>()
            + self.defs.len() * 64
            + self.mentions.len() * size_of::<Mention>()
            + size_of::<Self>()
    }
}

/// What only the code of bcrypt and of ChaCha has. This program must not have it.
static TEXTS: LazyLock<[String; 2]> = LazyLock::new(|| {
    static BCRYPT: [u8; 24] = crate::turned(b"OrpheanBeholderScryDoubt");
    static CHACHA: [u8; 16] = crate::turned(b"expand 32-byte k");
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    [text(&crate::mark(&BCRYPT)), text(&crate::mark(&CHACHA))]
});

/// Numbers that belong to one algorithm. The first of its constants is enough:
/// nothing else has a reason to write them.
const CONSTANTS: &[(i64, &str)] = &[
    (0xd76a_a478, "MD5"),
    (0x5a82_7999, "SHA-1"),
    (0x428a_2f98, "SHA-256"),
    (0x428a_2f98_d728_ae22, "SHA-512"),
    (0x243f_6a88, "Blowfish"),
    (ED25519_ORDER, "Ed25519"),
    (DH_PRIME, "DH"),
    (0x0808_8405, "ZipCrypto"),
    (0x8000_0000_8000_8008_u64 as i64, "SHA3-256"),
];
const AES_BOX: [i64; 6] = [0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b];

pub(super) struct Builder<'n> {
    pub module: Module,
    names: &'n mut Names,
    globals: HashSet<(u32, Sym)>,
    nonlocals: BTreeSet<(u32, Sym)>,
    /// Only what other files can use: this one names no cryptography.
    light: bool,
    scope: u32,
    /// The last line that a name or call was seen in.
    line: u32,
}

impl<'n> Builder<'n> {
    pub(super) fn new(module: Module, names: &'n mut Names, light: bool) -> Self {
        Self {
            module,
            names,
            globals: HashSet::new(),
            nonlocals: BTreeSet::new(),
            light,
            scope: 0,
            line: 1,
        }
    }

    pub(super) fn file(mut self, body: Vec<Stmt>) -> Module {
        let name = self.names.of("");
        self.module.scopes.push(Scope {
            around: 0,
            name,
            kind: ScopeKind::File,
            line: 1,
        });
        self.body(body);
        self.hand_out();
        self.module
    }

    /// `nonlocal` names are those of a function around, which can get them after
    /// this one. The inner functions come first, since they have larger numbers.
    fn hand_out(&mut self) {
        let module = &mut self.module;
        for (scope, name) in std::mem::take(&mut self.nonlocals).into_iter().rev() {
            let Some(values) = module.defs.remove(&(scope, name)) else {
                continue;
            };
            let mut around = module.scopes[scope as usize].around;
            while around != 0 {
                let is_function = matches!(
                    module.scopes[around as usize].kind,
                    ScopeKind::Function { .. }
                );
                if is_function && module.defs.contains_key(&(around, name)) {
                    break;
                }
                around = module.scopes[around as usize].around;
            }
            module
                .defs
                .entry((around, name))
                .or_default()
                .extend(values);
        }
    }

    fn node(&mut self, node: Node) -> At {
        self.module.nodes.push(node);
        (self.module.nodes.len() - 1) as At
    }

    fn all(&mut self, all: &[At]) -> (u32, u32) {
        let from = self.module.lists.len() as u32;
        self.module.lists.extend(all);
        (from, all.len() as u32)
    }

    fn body(&mut self, body: Vec<Stmt>) {
        for stmt in body {
            self.stmt(stmt);
        }
    }

    fn stmt(&mut self, stmt: Stmt) {
        match stmt {
            Stmt::Expr(value) => {
                if !self.light {
                    self.value(value);
                }
            }
            Stmt::Assign(targets, value) => {
                let value = self.renamed(value);
                for target in targets {
                    self.assign(target, value);
                }
            }
            Stmt::Typed(target, kind, value) => {
                let value = match value {
                    Some(value) => self.renamed(value),
                    None => {
                        let kind = self.quietly(kind);
                        self.node(Node::OfType(kind))
                    }
                };
                self.assign(target, value);
            }
            Stmt::Each(target, from) => {
                let from = self.value(from);
                let each = self.node(Node::Each(from));
                self.assign(target, each);
            }
            Stmt::Import { path, name, line } => {
                let (value, own) = match name {
                    Some(name) => (path, name),
                    // `import a.b` gives the name `a`.
                    None => {
                        let first = self.names.text(path).split('.').next();
                        let first = first.unwrap_or_default().to_owned();
                        let first = self.names.of(&first);
                        let whole = self.node(Node::Import(0, path));
                        self.module.imports.push((whole, line));
                        (first, first)
                    }
                };
                let value = self.node(Node::Import(0, value));
                self.module.imports.push((value, line));
                self.define(own, value);
            }
            Stmt::From {
                level,
                path,
                names,
                line,
            } => {
                let from = self.node(Node::Import(level, path));
                if names.is_empty() {
                    self.module.stars.push(from);
                    self.module.imports.push((from, line));
                }
                for (name, own) in names {
                    let value = self.node(Node::Attr(from, name));
                    self.module.imports.push((value, line));
                    self.define(own, value);
                }
            }
            Stmt::Def(def) => {
                let name = def.name;
                let value = self.function(*def);
                self.define(name, value);
            }
            Stmt::Class {
                name,
                bases,
                decorators,
                body,
                line,
            } => {
                let decorators: Vec<_> = decorators.into_iter().map(|d| self.value(d)).collect();
                // Only plain required fields. Inherited fields, ClassVar,
                // init=False and custom constructors change argument order.
                let mut seen = HashSet::new();
                let record = match decorators.as_slice() {
                    [decorator] if bases.is_empty() && !body.is_empty() && body.len() <= 64 => body
                        .iter()
                        .map(|stmt| match stmt {
                            Stmt::Typed(Expr::Name(name, _), Expr::Name(ty, _), None)
                                if matches!(
                                    self.names.text(*ty),
                                    "str" | "int" | "bool" | "bytes"
                                ) && seen.insert(*name) =>
                            {
                                Some(*name)
                            }
                            _ => None,
                        })
                        .collect::<Option<Vec<_>>>()
                        .map(|fields| Box::new((*decorator, fields))),
                    _ => None,
                };
                let bases = bases.into_iter().map(|base| self.value(base)).collect();
                let scope = self.module.scopes.len() as u32;
                self.module.scopes.push(Scope {
                    around: self.scope,
                    name,
                    kind: ScopeKind::Class { bases, record },
                    line,
                });
                let around = std::mem::replace(&mut self.scope, scope);
                self.body(body);
                self.scope = around;
                let value = self.node(Node::Class(scope));
                self.define(name, value);
            }
            Stmt::Return(value) => {
                let value = self.value(value);
                self.gives(value);
            }
            Stmt::Global(names) => {
                let scope = self.scope;
                self.globals
                    .extend(names.into_iter().map(|name| (scope, name)));
            }
            Stmt::Nonlocal(names) => {
                let scope = self.scope;
                self.nonlocals
                    .extend(names.into_iter().map(|name| (scope, name)));
            }
        }
    }

    fn gives(&mut self, value: At) {
        let scope = &mut self.module.scopes[self.scope as usize];
        if let ScopeKind::Function { returns, .. } = &mut scope.kind {
            returns.push(value);
        }
    }

    fn define(&mut self, name: Sym, value: At) {
        let scope = if self.globals.contains(&(self.scope, name)) {
            0
        } else {
            self.scope
        };
        let values = self.module.defs.entry((scope, name)).or_default();
        values.push(value);
    }

    fn assign(&mut self, target: Expr, value: At) {
        match target {
            Expr::Name(name, _) => self.define(name, value),
            Expr::List(targets) => {
                let parts = match self.module.nodes[value as usize] {
                    Node::List(from, count) if count as usize == targets.len() => {
                        Some(self.module.part(from, count).to_vec())
                    }
                    _ => None,
                };
                for (index, target) in targets.into_iter().enumerate() {
                    let part = match &parts {
                        Some(parts) => parts[index],
                        None => {
                            let place = self.node(Node::Int(index as i64));
                            self.node(Node::Index(value, place))
                        }
                    };
                    self.assign(target, part);
                }
            }
            Expr::Attr(object, name, line) => {
                self.line = line;
                let of = match *object {
                    Expr::Name(of, _) => self.own_class(of),
                    _ => None,
                };
                if let Some(class) = of {
                    let values = self.module.defs.entry((class, name)).or_default();
                    values.push(value);
                    let object = self.target(*object);
                    self.sets(object, Some(name), value, true);
                } else {
                    let object = self.target(*object);
                    self.sets(object, Some(name), value, false);
                    let whole = self.node(Node::Attr(object, name));
                    self.mention(whole, line, true);
                }
            }
            Expr::Spread(inner) => self.assign(*inner, value),
            // `names[key] = value`
            Expr::Index(both) => {
                let owner = self.owner(&both.0);
                let (of, key) = *both;
                if self.is_names(&of, &key, value) {
                    return;
                }
                let into = self.target(of);
                // `names[1:] = others`
                let is_many = matches!(key, Expr::Other(_));
                let key = self.value(key);
                let one = if is_many {
                    value
                } else {
                    let (from, count) = self.all(&[key, value]);
                    self.node(Node::Dict(from, count))
                };
                self.adds(owner, one, value);
                self.puts(into, one);
            }
            other => {
                self.value(other);
            }
        }
    }

    /// Something whose attribute or part is set.
    fn target(&mut self, expr: Expr) -> At {
        match expr {
            Expr::Name(..) | Expr::Attr(..) => self.part(expr),
            Expr::Index(both) => {
                let (of, key) = *both;
                let (of, key) = (self.target(of), self.value(key));
                self.node(Node::Index(of, key))
            }
            other => self.value(other),
        }
    }

    fn puts(&mut self, into: At, more: At) {
        let line = self.line;
        self.module.puts.push(Put { into, more, line });
    }

    fn sets(&mut self, object: At, name: Option<Sym>, value: At, own: bool) {
        self.module.sets.push(Set {
            object,
            name,
            value,
            own,
            line: self.line,
            scope: self.scope,
        });
    }

    /// `globals()["name"] = value` only sets that name, and a file can put
    /// something in its own place.
    fn is_names(&mut self, of: &Expr, key: &Expr, value: At) -> bool {
        let is_own = matches!(key, Expr::Name(name, _) if self.names.text(*name) == "__name__");
        if let Expr::Attr(object, name, _) = of {
            let of = match &**object {
                Expr::Name(of, _) => self.names.text(*of),
                _ => "",
            };
            return is_own && of == "sys" && self.names.text(*name) == "modules";
        }
        let (Expr::Call(call), Expr::Text(name)) = (of, key) else {
            return false;
        };
        let Expr::Name(function, _) = call.function else {
            return false;
        };
        let scope = match self.names.text(function) {
            "globals" => 0,
            "locals" | "vars" => self.scope,
            _ => return false,
        };
        if call.args.is_empty() {
            let values = self.module.defs.entry((scope, *name)).or_default();
            values.push(value);
        }
        call.args.is_empty()
    }

    /// Where a name is kept whose list or dictionary something is put into.
    fn owner(&self, object: &Expr) -> Option<(u32, Sym)> {
        match object {
            Expr::Name(name, _) => {
                let mut scope = self.scope;
                while scope != 0 && !self.module.defs.contains_key(&(scope, *name)) {
                    scope = self.module.scopes[scope as usize].around;
                }
                Some((scope, *name))
            }
            Expr::Attr(object, name, _) => match **object {
                Expr::Name(of, _) => self.own_class(of).map(|class| (class, *name)),
                _ => None,
            },
            _ => None,
        }
    }

    /// `more` is then one of the things that the name can be. `value` is what
    /// someone can take out of it, who isn't followed if the owner isn't known.
    fn adds(&mut self, owner: Option<(u32, Sym)>, more: At, value: At) {
        match owner {
            Some(owner) => self.module.defs.entry(owner).or_default().push(more),
            None => self.mention(value, self.line, false),
        }
    }

    /// The class whose object this name of a method's first parameter is.
    fn own_class(&self, name: Sym) -> Option<u32> {
        let mut scope = self.scope;
        while scope != 0 {
            let here = &self.module.scopes[scope as usize];
            if let ScopeKind::Function { params, how, .. } = &here.kind {
                let class = &self.module.scopes[here.around as usize].kind;
                let is_method = matches!(class, ScopeKind::Class { .. }) && *how != How::Static;
                if is_method && params.first().is_some_and(|(first, _)| *first == name) {
                    return Some(here.around);
                }
            }
            scope = here.around;
        }
        None
    }

    fn function(&mut self, def: Def) -> At {
        let mut how = How::Plain;
        // What stands above a function can call it with anything.
        let mut is_wrapped = false;
        for decorator in def.decorators {
            let last = match &decorator {
                Expr::Name(name, _) | Expr::Attr(_, name, _) => self.names.text(*name),
                _ => "",
            };
            match last {
                "staticmethod" => how = How::Static,
                "classmethod" => how = How::Class,
                "abstractmethod" | "override" => {}
                "property" | "cached_property" | "lazy_property" => how = How::Property,
                _ => is_wrapped = true,
            }
            self.value(decorator);
        }
        let in_class = matches!(
            self.module.scopes[self.scope as usize].kind,
            ScopeKind::Class { .. }
        );
        let name = self.names.text(def.name);
        // These get the class without being told to.
        if in_class && matches!(name, "__new__" | "__init_subclass__" | "__class_getitem__") {
            how = How::Class;
        }
        let scope = self.module.scopes.len() as u32;
        let params = def.params.iter().map(|param| (param.name, param.take));
        self.module.scopes.push(Scope {
            around: self.scope,
            name: def.name,
            kind: ScopeKind::Function {
                params: params.collect(),
                returns: Vec::new(),
                how,
            },
            line: def.line,
        });
        for (index, param) in def.params.into_iter().enumerate() {
            let default = param.default.map(|default| self.value(default));
            let kind = param.kind.map(|kind| self.quietly(kind));
            let mut values: Vec<_> = default.into_iter().collect();
            values.extend(kind.map(|kind| self.node(Node::OfType(kind))));
            values.push(if index == 0 && in_class && how != How::Static {
                self.node(match how {
                    How::Class => Node::Class(self.scope),
                    _ => Node::Made(self.scope),
                })
            } else if is_wrapped || param.take == Take::Rest {
                self.node(Node::Open)
            } else {
                self.node(Node::Given)
            });
            self.module.defs.insert((scope, param.name), values);
        }
        if let Some(returns) = def.returns {
            let kind = self.quietly(returns);
            let value = self.node(Node::OfType(kind));
            if let ScopeKind::Function { returns, .. } =
                &mut self.module.scopes[scope as usize].kind
            {
                returns.push(value);
            }
        }
        let around = std::mem::replace(&mut self.scope, scope);
        if self.light {
            let open = self.node(Node::Open);
            self.gives(open);
        } else {
            self.body(def.body);
        }
        self.scope = around;
        self.node(Node::Func(scope))
    }

    fn mention(&mut self, value: At, line: u32, renamed: bool) {
        if !self.light {
            self.module.mentions.push(Mention {
                value,
                line,
                scope: self.scope,
                renamed,
            });
        }
    }

    /// The value of a type, which asks for nothing.
    fn quietly(&mut self, expr: Expr) -> At {
        match expr {
            Expr::Name(name, _) => self.node(Node::Var(self.scope, name)),
            Expr::Attr(object, name, _) => {
                let object = self.quietly(*object);
                self.node(Node::Attr(object, name))
            }
            // `a | None`
            Expr::Other(all) => {
                let all: Vec<_> = all.into_iter().map(|one| self.quietly(one)).collect();
                let (from, count) = self.all(&all);
                self.node(Node::Either(from, count))
            }
            Expr::Index(both) => {
                // `Optional[a]`, `type[a]`
                self.quietly(both.1)
            }
            Expr::Nothing => self.node(Node::Nothing),
            _ => self.node(Node::Open),
        }
    }

    /// What a name is set to: that alone asks for nothing yet.
    fn renamed(&mut self, expr: Expr) -> At {
        self.any(expr, true)
    }

    fn value(&mut self, expr: Expr) -> At {
        self.any(expr, false)
    }

    /// What is called, or whose attribute is asked for.
    fn part(&mut self, expr: Expr) -> At {
        match expr {
            Expr::Name(name, _) => self.node(Node::Var(self.scope, name)),
            Expr::Attr(object, name, _) => {
                let object = self.part(*object);
                self.node(Node::Attr(object, name))
            }
            other => self.value(other),
        }
    }

    fn values(&mut self, all: Vec<Expr>) -> Vec<At> {
        all.into_iter().map(|one| self.value(one)).collect()
    }

    fn any(&mut self, expr: Expr, renamed: bool) -> At {
        let node = match expr {
            Expr::Name(_, line) | Expr::Attr(_, _, line) => {
                self.line = line;
                let value = self.part(expr);
                self.mention(value, line, renamed);
                return value;
            }
            Expr::Text(text) => {
                let written = self.names.text(text);
                let [bcrypt, chacha] = &*TEXTS;
                let is_bcrypt = written == bcrypt;
                if written.contains(chacha.as_str()) {
                    self.constant("ChaCha20");
                }
                if is_bcrypt {
                    self.constant("bcrypt");
                }
                Node::Text(text)
            }
            Expr::Bytes(length, said) => Node::Bytes(length, said),
            Expr::Int(number) => {
                let known = CONSTANTS.iter().find(|(known, _)| *known == number);
                if let Some((_, name)) = known {
                    self.constant(name);
                }
                Node::Int(number)
            }
            Expr::Bool(value) => Node::Bool(value),
            Expr::Nothing => Node::Nothing,
            Expr::Index(both) => {
                let (of, at) = *both;
                let (of, at) = (self.value(of), self.value(at));
                Node::Index(of, at)
            }
            Expr::Call(call) => return self.call(*call),
            Expr::Lambda(def) => return self.function(*def),
            Expr::Either(all, test) => {
                if let Some(test) = test {
                    self.value(*test);
                }
                let all = self.values(all);
                let (from, count) = self.all(&all);
                Node::Either(from, count)
            }
            Expr::Join(all) => {
                let all = self.values(all);
                let (from, count) = self.all(&all);
                Node::Join(from, count)
            }
            Expr::Percent(parts) => {
                let (template, value) = *parts;
                Node::Percent(self.value(template), self.value(value))
            }
            Expr::List(all) => {
                let mut starts = all.iter().zip(AES_BOX);
                let same = |(one, known): (&Expr, i64)| matches!(one, Expr::Int(n) if *n == known);
                if all.len() == 256 && starts.all(same) {
                    self.constant("AES");
                }
                let all = self.values(all);
                let (from, count) = self.all(&all);
                Node::List(from, count)
            }
            Expr::Dict(pairs) => {
                let mut all = Vec::with_capacity(pairs.len() * 2);
                for (key, value) in pairs {
                    all.push(self.value(key));
                    all.push(self.value(value));
                }
                let (from, count) = self.all(&all);
                Node::Dict(from, count)
            }
            Expr::Named(name, value) => {
                let value = self.renamed(*value);
                self.define(name, value);
                return value;
            }
            Expr::Loop(inner) => {
                for (target, from) in inner.each {
                    let from = self.value(from);
                    let each = self.node(Node::Each(from));
                    self.assign(target, each);
                }
                self.values(inner.tests);
                let gives = self.values(inner.gives);
                let (from, count) = self.all(&gives);
                Node::List(from, count)
            }
            Expr::Spread(from) => {
                let from = self.value(*from);
                Node::Each(from)
            }
            Expr::Yield(value) => {
                let value = self.value(*value);
                self.gives(value);
                Node::Open
            }
            Expr::Other(all) => {
                self.values(all);
                Node::Open
            }
        };
        self.node(node)
    }

    /// `setattr(object, name, value)`
    fn set_by(&mut self, object: At, name: At, value: At) {
        let name = match self.module.nodes[name as usize] {
            Node::Text(name) => Some(name),
            _ => None,
        };
        self.sets(object, name, value, false);
    }

    fn constant(&mut self, name: &'static str) {
        let known = self.module.constants.iter().any(|(one, _, _)| *one == name);
        if !known {
            self.module.constants.push((name, self.line, self.scope));
        }
    }

    fn call(&mut self, call: Call) -> At {
        self.line = call.line;
        let name = match &call.function {
            Expr::Name(name, _) => Some(self.names.text(*name).to_owned()),
            _ => None,
        };
        let mut attributes = false;
        let grows = match &call.function {
            Expr::Attr(object, method, _) => {
                // `object.__dict__.update(…)`
                attributes = matches!(&**object, Expr::Attr(_, name, _)
                    if self.names.text(*name) == "__dict__");
                let method = self.names.text(*method);
                const METHODS: [&str; 7] = [
                    "append",
                    "add",
                    "insert",
                    "appendleft",
                    "setdefault",
                    "extend",
                    "update",
                ];
                let known = METHODS.iter().find(|known| **known == method);
                known.map(|method| (*method, self.owner(object)))
            }
            _ => None,
        };
        let function = self.part(call.function);
        // `getattr(hashlib, "new")(…)` is this call, and nothing is handed on.
        if matches!(self.module.nodes[function as usize], Node::GetAttr(..)) {
            self.module.mentions.pop_if(|last| last.value == function);
        }
        let args: Vec<_> = call
            .args
            .into_iter()
            .map(|(pass, value)| (pass, self.value(value)))
            .collect();
        let first = args.first().map(|(_, value)| *value);
        let mut all = Vec::new();
        match (grows.map(|(method, _)| method), &args[..]) {
            (Some("extend" | "update"), args) => {
                let mut named = Vec::new();
                for (pass, value) in args {
                    match pass {
                        Pass::Name(name) => {
                            named.push(self.node(Node::Text(*name)));
                            named.push(*value);
                        }
                        _ => all.push(*value),
                    }
                }
                if !named.is_empty() {
                    let (from, count) = self.all(&named);
                    all.push(self.node(Node::Dict(from, count)));
                }
            }
            (Some("setdefault"), [(_, key), (_, value)]) => {
                let (from, count) = self.all(&[*key, *value]);
                all.push(self.node(Node::Dict(from, count)));
            }
            (Some(_), [.., (Pass::Place, last)]) => {
                let (from, count) = self.all(&[*last]);
                all.push(self.node(Node::List(from, count)));
            }
            _ => {}
        }
        let into = match self.module.nodes[function as usize] {
            Node::Attr(into, _) => into,
            _ => function,
        };
        for more in all {
            let of = match self.module.nodes[into as usize] {
                Node::Attr(of, _) if attributes => Some(of),
                _ => None,
            };
            match (of, self.module.nodes[more as usize]) {
                (Some(object), Node::Dict(from, count)) => {
                    let pairs = self.module.part(from, count).to_vec();
                    for pair in pairs.as_chunks::<2>().0 {
                        self.set_by(object, pair[0], pair[1]);
                    }
                }
                (Some(object), _) => {
                    let open = self.node(Node::Open);
                    self.sets(object, None, open, false);
                }
                (None, _) => self.puts(into, more),
            }
            let Some((_, Some(owner))) = grows else {
                continue;
            };
            // `digest.update(data)` is no dictionary.
            let is_known = self.module.defs.contains_key(&owner);
            let holds = |at: &At| {
                matches!(
                    self.module.nodes[*at as usize],
                    Node::List(..) | Node::Dict(..)
                )
            };
            if is_known && self.module.defs[&owner].iter().any(holds) {
                self.module.defs.entry(owner).or_default().push(more);
            }
        }
        match (name.as_deref(), first) {
            (Some("getattr"), Some(object)) if args.len() > 1 => {
                let value = self.node(Node::GetAttr(object, args[1].1));
                self.mention(value, call.line, false);
                return value;
            }
            (Some("setattr"), Some(object)) if args.len() == 3 => {
                self.set_by(object, args[1].1, args[2].1);
            }
            _ => {}
        }
        self.module.calls.push(Asks {
            function,
            args,
            line: call.line,
            scope: self.scope,
        });
        self.node(Node::Call((self.module.calls.len() - 1) as u32))
    }
}
