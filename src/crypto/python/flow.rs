//! Follows names through all files of a program: which function, class or text
//! can stand behind a name, also when it was imported from another file, given
//! to a function or kept in an object.
//!
//! The order in which things happen isn't followed, so a name can stand for
//! everything that it is ever set to. What can't be told is [`Term::Open`].

use super::{
    libraries,
    module::{Asks, At, How, Module, Node, ScopeKind},
    parser::{Pass, Take},
    Names, Sym,
};
use std::{
    collections::{HashMap, HashSet},
    rc::Rc,
};

/// One thing that a value can be.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(super) enum Term {
    Text(Sym),
    Bytes(u32),
    Int(i64),
    Bool(bool),
    Nothing,
    /// Something of a library that isn't in the artifact, by its path. What a
    /// call gives has `()` behind it, and `from` is the first call in the path.
    Library {
        path: Sym,
        from: Option<(u32, u32)>,
    },
    File(u32),
    Function {
        module: u32,
        scope: u32,
        /// Its first parameter is the object it was read from.
        bound: bool,
    },
    Class(u32, u32),
    Made(u32, u32),
    /// A list, dictionary or tuple, by its node.
    Many(u32, At),
    /// `.values()` and `.items()` of such a dictionary.
    Values(u32, At),
    Pairs(u32, At),
    /// One of those pairs, by its place.
    Pair(u32, At, u32),
    Open,
}

pub(super) type Terms = Rc<Vec<Term>>;

/// More than one name ever stands for in a real program.
const MAX_TERMS: usize = 64;
/// The longest path of calls on calls that is followed.
const MAX_PATH: usize = 300;
const MAX_DEPTH: u32 = 150;
/// How many values are looked at for one artifact.
const MAX_STEPS: u64 = 30_000_000;
/// How much of them is kept, in bytes.
const MAX_HELD: usize = 256 << 20;

/// What callers give to each parameter: its module, function and name.
type Given = HashMap<(u32, u32, Sym), Vec<(u32, At)>>;

pub(super) struct Program<'p> {
    pub modules: &'p [Module],
    pub names: &'p mut Names,
    /// Files by the last name of their path and the one before it.
    index: HashMap<(String, String), Vec<u32>>,
    /// The same by the last name alone.
    alone: HashMap<String, Vec<u32>>,
    folders: HashMap<String, u32>,
    imported: HashMap<(u32, Sym), Option<u32>>,
    known: HashMap<(u32, At), Terms>,
    /// What is being looked up, and how deep each of it is.
    open: HashMap<(u32, At), u32>,
    /// Answers that lack what a circle would add, until the circle is closed,
    /// with the depth at which that is. They are in the order they came.
    partial: HashMap<(u32, At), (Terms, u32)>,
    waiting: Vec<(u32, At)>,
    /// The first of what is open that was asked for again.
    low: u32,
    members: HashMap<(u32, u32, Sym, bool), Terms>,
    variables: HashMap<(u32, u32, Sym), Terms>,
    /// What callers give to the parameters of functions.
    given: Given,
    /// Names of functions that something can call that isn't known.
    loose: HashSet<Sym>,
    /// Functions whose callers are all known.
    called: HashSet<(u32, u32)>,
    /// How many folders are above the name of each first package.
    tops: HashMap<&'p [String], usize>,
    children: HashMap<(u32, u32), Vec<(u32, u32)>>,
    depth: u32,
    pub steps: u64,
    /// How much memory the answers take, in bytes.
    held: usize,
    /// How large the names were before.
    before: usize,
    answers: HashSet<Terms>,
}

impl<'p> Program<'p> {
    pub(super) fn new(modules: &'p [Module], names: &'p mut Names, loose: HashSet<Sym>) -> Self {
        let mut index: HashMap<_, Vec<u32>> = HashMap::new();
        let mut alone: HashMap<_, Vec<u32>> = HashMap::new();
        let mut folders = HashMap::new();
        for (number, module) in modules.iter().enumerate() {
            let number = number as u32;
            let mut end = module.parts.iter().rev().cloned();
            let last = end.next().unwrap_or_default();
            let before = end.next().unwrap_or_default();
            alone.entry(last.clone()).or_default().push(number);
            index.entry((last, before)).or_default().push(number);
            folders.insert(module.parts.join("/"), number);
        }
        let before = names.size;
        let mut program = Self {
            modules,
            names,
            index,
            alone,
            folders,
            imported: HashMap::new(),
            known: HashMap::new(),
            open: HashMap::new(),
            partial: HashMap::new(),
            waiting: Vec::new(),
            low: u32::MAX,
            members: HashMap::new(),
            variables: HashMap::new(),
            given: HashMap::new(),
            loose,
            called: HashSet::new(),
            children: HashMap::new(),
            tops: HashMap::new(),
            depth: 0,
            steps: MAX_STEPS,
            held: 0,
            before,
            answers: HashSet::new(),
        };
        program.imports();
        program.handed_on();
        program.families();
        program.pass_on();
        program
    }

    /// Finds by which names the files import each other. That tells where the
    /// name of a file begins, also in a folder that has no `__init__.py`.
    fn imports(&mut self) {
        let modules = self.modules;
        for (number, module) in modules.iter().enumerate() {
            for node in &module.nodes {
                let Node::Import(0, path) = node else {
                    continue;
                };
                let mut found = Vec::new();
                let text = self.names.text(*path).to_owned();
                self.outside(number as u32, &text, &mut found);
                let [Term::File(file)] = found[..] else {
                    continue;
                };
                let count = text.split('.').count();
                let above = modules[file as usize].parts.len() - count;
                let top = self.top(file);
                let known = self.tops.entry(top).or_insert(above);
                *known = above.min(*known);
            }
        }
    }

    /// The first package or file that has this one in it.
    fn top(&self, module: u32) -> &'p [String] {
        let parts = &self.modules[module as usize].parts;
        let mut end = parts.len();
        while end > 1 {
            match self.folders.get(&parts[..end - 1].join("/")) {
                Some(around) if self.modules[*around as usize].is_package => end -= 1,
                _ => break,
            }
        }
        &parts[..end]
    }

    /// The name that others import a file by, such as `package.module`. It is the
    /// same wherever the package is put.
    pub(super) fn import_name(&self, module: u32) -> &'p [String] {
        let top = self.top(module);
        let above = self.tops.get(top).copied().unwrap_or(usize::MAX);
        &self.modules[module as usize].parts[above.min(top.len().saturating_sub(1))..]
    }

    /// Whatever is named without calling it can be called by anyone.
    fn handed_on(&mut self) {
        for module in self.modules {
            let functions: HashSet<At> = module.calls.iter().map(|call| call.function).collect();
            for (at, node) in module.nodes.iter().enumerate() {
                let name = match *node {
                    Node::Var(_, name) => name,
                    // `from file import name` only brings it here.
                    Node::Attr(of, name)
                        if !matches!(module.nodes[of as usize], Node::Import(..)) =>
                    {
                        name
                    }
                    _ => continue,
                };
                if !functions.contains(&(at as At)) {
                    self.loose.insert(name);
                }
            }
        }
    }

    /// Which classes are made from which.
    fn families(&mut self) {
        let modules = self.modules;
        let mut children: HashMap<_, Vec<_>> = HashMap::new();
        for (number, module) in modules.iter().enumerate() {
            for (scope, here) in module.scopes.iter().enumerate() {
                let ScopeKind::Class { bases } = &here.kind else {
                    continue;
                };
                for base in bases {
                    for term in self.terms(number as u32, *base).iter() {
                        if let Term::Class(of, class) = term {
                            let all = children.entry((*of, *class)).or_default();
                            all.push((number as u32, scope as u32));
                        }
                    }
                }
            }
        }
        self.children = children;
        self.held = 0;
        self.answers.clear();
        self.known.clear();
        self.members.clear();
        self.variables.clear();
    }

    /// Takes the arguments of every call to the parameters they are for. A
    /// function can itself be one, so it is done twice.
    fn pass_on(&mut self) {
        let modules = self.modules;
        for _ in 0..2 {
            let mut given: HashMap<_, Vec<_>> = HashMap::new();
            let mut called = HashSet::new();
            for (number, module) in modules.iter().enumerate() {
                let number = number as u32;
                for call in &module.calls {
                    for term in self.terms(number, call.function).iter() {
                        self.give(*term, number, call, &mut given, &mut called);
                        let is_open = match term {
                            Term::Function { .. } | Term::Class(..) => false,
                            // What a library gives can be an object of ours.
                            Term::Library { path, .. } => {
                                let path = self.names.text(*path);
                                path.contains("()") && !libraries::is_known(path)
                            }
                            _ => true,
                        };
                        if let (true, Node::Attr(_, name) | Node::Var(_, name)) =
                            (is_open, module.nodes[call.function as usize])
                        {
                            self.loose.insert(name);
                        }
                    }
                }
            }
            for values in given.values_mut() {
                // The same text or number is often given in many places, and
                // most of what is given can't be told.
                let mut seen = HashSet::new();
                let mut open = false;
                values.retain(
                    |(module, at)| match modules[*module as usize].nodes[*at as usize] {
                        Node::Text(text) => seen.insert(Term::Text(text)),
                        Node::Int(number) => seen.insert(Term::Int(number)),
                        Node::Bytes(length) => seen.insert(Term::Bytes(length)),
                        Node::Nothing | Node::Bool(_) => false,
                        Node::Open => !std::mem::replace(&mut open, true),
                        _ => true,
                    },
                );
            }
            self.given = given;
            self.called = if self.steps == 0 {
                HashSet::new()
            } else {
                called
            };
            self.held = 0;
            self.answers.clear();
            self.known.clear();
            self.members.clear();
            self.variables.clear();
        }
    }

    fn give(
        &mut self,
        to: Term,
        from: u32,
        call: &Asks,
        given: &mut Given,
        called: &mut HashSet<(u32, u32)>,
    ) {
        let functions = match to {
            Term::Function { .. } => vec![to],
            Term::Class(module, class) => {
                let init = self.names.of("__init__");
                let made = self.member(module, class, init, true);
                made.iter().copied().collect()
            }
            _ => return,
        };
        for function in functions {
            let Term::Function {
                module,
                scope,
                bound,
            } = function
            else {
                continue;
            };
            let here = &self.modules[module as usize].scopes[scope as usize];
            let ScopeKind::Function { params, .. } = &here.kind else {
                continue;
            };
            called.insert((module, scope));
            let mut places = params
                .iter()
                .filter(|(_, take)| *take == Take::Any)
                .skip(usize::from(bound));
            for (pass, value) in &call.args {
                let name = match pass {
                    Pass::Place => places.next().map(|(name, _)| *name),
                    Pass::Name(name) => {
                        let has = |(one, take): &(Sym, Take)| one == name && *take != Take::Rest;
                        params.iter().any(has).then_some(*name)
                    }
                    Pass::Spread => {
                        self.loose.insert(here.name);
                        break;
                    }
                };
                if let Some(name) = name {
                    let values = given.entry((module, scope, name)).or_default();
                    values.push((from, *value));
                }
            }
        }
    }

    /// Everything that the value can be.
    /// Keeps an answer, and each that is the same only once. When there are too
    /// many of them, nothing more is looked up, which is reported.
    fn hold(&mut self, terms: Vec<Term>) -> Terms {
        self.held += 32;
        if let Some(known) = self.answers.get(&terms) {
            return known.clone();
        }
        self.held += 80 + terms.capacity() * size_of::<Term>();
        if self.held + self.names.size - self.before > MAX_HELD {
            self.steps = 0;
        }
        let terms = Rc::new(terms);
        self.answers.insert(terms.clone());
        terms
    }

    pub(super) fn terms(&mut self, module: u32, at: At) -> Terms {
        if let Some(known) = self.known.get(&(module, at)) {
            return known.clone();
        }
        if let Some((known, low)) = self.partial.get(&(module, at)) {
            self.low = self.low.min(*low);
            return known.clone();
        }
        if self.steps == 0 || self.depth > MAX_DEPTH {
            return Rc::new(vec![Term::Open]);
        }
        self.steps -= 1;
        if let Some(depth) = self.open.get(&(module, at)) {
            self.low = self.low.min(*depth);
            return Rc::default();
        }
        let depth = self.depth;
        self.open.insert((module, at), depth);
        let before = std::mem::replace(&mut self.low, u32::MAX);
        let waiting = self.waiting.len();
        self.depth += 1;
        let mut out = Vec::new();
        self.look(module, at, &mut out);
        self.depth -= 1;
        self.open.remove(&(module, at));
        let mut seen = HashSet::new();
        out.retain(|term| seen.insert(*term));
        self.steps = self.steps.saturating_sub(out.len() as u64);
        if out.len() > MAX_TERMS {
            out.truncate(MAX_TERMS);
            out.push(Term::Open);
        }
        let out = self.hold(out);
        if self.low >= depth {
            // Whatever was left out in this circle is looked up again, and then
            // this is known.
            for key in self.waiting.drain(waiting..) {
                self.partial.remove(&key);
            }
            self.known.insert((module, at), out.clone());
            self.low = before;
        } else {
            self.partial.insert((module, at), (out.clone(), self.low));
            self.waiting.push((module, at));
            self.low = self.low.min(before);
        }
        out
    }

    fn look(&mut self, module: u32, at: At, out: &mut Vec<Term>) {
        let here = &self.modules[module as usize];
        match here.nodes[at as usize] {
            Node::Text(text) => out.push(Term::Text(text)),
            Node::Bytes(length) => out.push(Term::Bytes(length)),
            Node::Int(number) => out.push(Term::Int(number)),
            Node::Bool(value) => out.push(Term::Bool(value)),
            Node::Nothing => out.push(Term::Nothing),
            Node::Open | Node::Given => out.push(Term::Open),
            Node::List(..) | Node::Dict(..) => out.push(Term::Many(module, at)),
            Node::Func(scope) => out.push(Term::Function {
                module,
                scope,
                bound: false,
            }),
            Node::Class(scope) => out.push(Term::Class(module, scope)),
            Node::Made(scope) => out.push(Term::Made(module, scope)),
            Node::Var(scope, name) => self.variable(module, scope, name, out),
            Node::Attr(object, name) => {
                for term in self.terms(module, object).iter() {
                    self.attribute(module, *term, name, out);
                }
            }
            Node::GetAttr(object, name) => {
                let names = self.terms(module, name);
                for term in self.terms(module, object).iter() {
                    for name in names.iter() {
                        match name {
                            Term::Text(name) if is_name(self.names.text(*name)) => {
                                self.attribute(module, *term, *name, out);
                            }
                            // One of its functions, but not which.
                            _ => match term {
                                Term::Library { path, from: None } => {
                                    let path = format!("{}.*", self.names.text(*path));
                                    let path = self.names.of(&path);
                                    out.push(Term::Library { path, from: None });
                                }
                                _ => out.push(Term::Open),
                            },
                        }
                    }
                }
            }
            Node::Either(from, count) => {
                for one in here.part(from, count) {
                    out.extend(self.terms(module, *one).iter());
                }
            }
            Node::Join(from, count) => self.join(module, here.part(from, count), out),
            Node::Each(of) => {
                for term in self.terms(module, of).iter() {
                    match term {
                        Term::Many(module, at) => self.items(*module, *at, None, out),
                        Term::Values(module, at) => self.values(*module, *at, out),
                        Term::Pairs(module, at) => {
                            if let Node::Dict(_, count) =
                                self.modules[*module as usize].nodes[*at as usize]
                            {
                                let pairs = 0..(count / 2).min(1 + MAX_TERMS as u32);
                                out.extend(pairs.map(|pair| Term::Pair(*module, *at, pair)));
                            }
                        }
                        Term::Pair(module, at, pair) => self.pair(*module, *at, *pair, None, out),
                        _ => out.push(Term::Open),
                    }
                }
            }
            Node::Index(of, index) => {
                let index = self.terms(module, index);
                for term in self.terms(module, of).iter() {
                    match term {
                        Term::Many(module, at) => self.items(*module, *at, Some(&index), out),
                        Term::Values(module, at) => self.values(*module, *at, out),
                        Term::Pair(module, at, pair) => {
                            self.pair(*module, *at, *pair, Some(&index), out);
                        }
                        _ => out.push(Term::Open),
                    }
                }
            }
            Node::Import(level, path) => self.import(module, level, path, out),
            Node::OfType(kind) => {
                for term in self.terms(module, kind).iter() {
                    match term {
                        Term::Class(module, class) => out.push(Term::Made(*module, *class)),
                        Term::Library { path, from: None }
                            if libraries::is_known(self.names.text(*path)) =>
                        {
                            let path = format!("{}()", self.names.text(*path));
                            let path = self.names.of(&path);
                            out.push(Term::Library { path, from: None });
                        }
                        _ => out.push(Term::Open),
                    }
                }
            }
            Node::Call(number) => {
                let function = here.calls[number as usize].function;
                if let Node::Attr(object, name) = here.nodes[function as usize] {
                    if self.built_in(module, object, name, number, out) {
                        return;
                    }
                }
                for term in self.terms(module, function).iter() {
                    self.result(*term, (module, number), out);
                }
            }
        }
    }

    fn result(&mut self, function: Term, call: (u32, u32), out: &mut Vec<Term>) {
        match function {
            Term::Library { path, from } => {
                let text = self.names.text(path);
                if let Some(
                    "str" | "list" | "tuple" | "set" | "frozenset" | "sorted" | "reversed" | "iter",
                ) = text.strip_prefix("builtins.")
                {
                    return self.same(call, out);
                }
                let fetched = match text {
                    "importlib.import_module" => Some(true),
                    "builtins.__import__" => Some(false),
                    _ => None,
                };
                if let Some(whole) = fetched {
                    return self.fetched(call, whole, out);
                }
                if text.len() > MAX_PATH {
                    return out.push(Term::Open);
                }
                let path = format!("{text}()");
                let path = self.names.of(&path);
                let from = from.or(Some(call));
                out.push(Term::Library { path, from });
            }
            Term::Class(module, class) => out.push(Term::Made(module, class)),
            Term::Function { module, scope, .. } => {
                let kind = &self.modules[module as usize].scopes[scope as usize].kind;
                if let ScopeKind::Function { returns, .. } = kind {
                    for value in returns {
                        out.extend(self.terms(module, *value).iter());
                    }
                }
            }
            _ => out.push(Term::Open),
        }
    }

    /// What `str` and `list` give: the same again.
    fn same(&mut self, call: (u32, u32), out: &mut Vec<Term>) {
        let (module, number) = call;
        let args = &self.modules[module as usize].calls[number as usize].args;
        let [(Pass::Place, value)] = args[..] else {
            return out.push(Term::Open);
        };
        for term in self.terms(module, value).iter() {
            out.push(match term {
                Term::Int(number) => Term::Text(self.names.of(&number.to_string())),
                Term::Text(_) | Term::Many(..) | Term::Values(..) | Term::Pairs(..) => *term,
                _ => Term::Open,
            });
        }
    }

    /// The methods of texts and dictionaries that hand on what is in them. It
    /// says whether the object is one of these and nothing else.
    fn built_in(&mut self, module: u32, of: At, name: Sym, call: u32, out: &mut Vec<Term>) -> bool {
        let name = self.names.text(name);
        const NAMES: [&str; 8] = [
            "get", "values", "items", "keys", "copy", "lower", "upper", "strip",
        ];
        let Some(name) = NAMES.iter().copied().find(|known| *known == name) else {
            return false;
        };
        let objects = self.terms(module, of);
        let is_text = matches!(name, "lower" | "upper" | "strip");
        let fits = |term: &Term| match term {
            Term::Text(_) => is_text,
            Term::Many(..) => !is_text,
            _ => false,
        };
        if objects.is_empty()
            || !objects.iter().all(|term| fits(term) || *term == Term::Open)
            || !objects.iter().any(fits)
        {
            return false;
        }
        let args = &self.modules[module as usize].calls[call as usize].args;
        for term in objects.iter() {
            match (*term, name) {
                (Term::Text(text), _) => {
                    let text = self.names.text(text);
                    let text = match name {
                        "lower" => text.to_lowercase(),
                        "upper" => text.to_uppercase(),
                        _ if args.is_empty() => text.trim().to_owned(),
                        _ => {
                            out.push(Term::Open);
                            continue;
                        }
                    };
                    out.push(Term::Text(self.names.of(&text)));
                }
                (Term::Many(of, at), "get") => {
                    let index = args.first().map(|(_, key)| self.terms(module, *key));
                    self.items(of, at, index.as_ref(), out);
                    if let Some((_, default)) = args.get(1) {
                        out.extend(self.terms(module, *default).iter());
                    }
                }
                (Term::Many(of, at), "values") => out.push(Term::Values(of, at)),
                (Term::Many(of, at), "items") => out.push(Term::Pairs(of, at)),
                (term, _) => out.push(term),
            }
        }
        true
    }

    fn values(&mut self, module: u32, at: At, out: &mut Vec<Term>) {
        let here = &self.modules[module as usize];
        let Node::Dict(from, count) = here.nodes[at as usize] else {
            return out.push(Term::Open);
        };
        for pair in here.part(from, count).as_chunks::<2>().0 {
            if self.is_full(out) {
                break;
            }
            out.extend(self.terms(module, pair[1]).iter());
        }
    }

    /// The key, the value or both of a pair.
    fn pair(&mut self, module: u32, at: At, pair: u32, index: Option<&Terms>, out: &mut Vec<Term>) {
        let here = &self.modules[module as usize];
        let Node::Dict(from, _) = here.nodes[at as usize] else {
            return out.push(Term::Open);
        };
        let both = here.part(from + 2 * pair, 2);
        let wanted = match index.map(|index| &index[..]) {
            Some([Term::Int(0)]) => &both[..1],
            Some([Term::Int(1)]) => &both[1..],
            _ => both,
        };
        for one in wanted {
            out.extend(self.terms(module, *one).iter());
        }
    }

    /// The module that a call imports by its name. `__import__` gives the first
    /// folder of it, unless it is told what is wanted from the last.
    fn fetched(&mut self, call: (u32, u32), whole: bool, out: &mut Vec<Term>) {
        let (module, number) = call;
        let args = &self.modules[module as usize].calls[number as usize].args;
        let Some((_, name)) = args.first() else {
            return;
        };
        let whole = whole || args.len() > 1;
        for term in self.terms(module, *name).iter() {
            let Term::Text(text) = term else {
                out.push(Term::Open);
                continue;
            };
            let path = self.names.text(*text).to_owned();
            let path = match path.split_once('.') {
                Some((first, _)) if !whole => first,
                _ => &path,
            };
            if path.split('.').all(is_name) {
                self.outside(module, path, out);
            } else {
                out.push(Term::Open);
            }
        }
    }

    /// Counts one thing out of many, of which more than enough can be there.
    fn is_full(&mut self, out: &mut Vec<Term>) -> bool {
        self.steps = self.steps.saturating_sub(1);
        let is_full = out.len() > 8 * MAX_TERMS || self.steps == 0;
        if is_full {
            out.push(Term::Open);
        }
        is_full
    }

    /// What is in a list or dictionary, or in the places that are asked for.
    fn items(&mut self, module: u32, at: At, index: Option<&Terms>, out: &mut Vec<Term>) {
        let here = &self.modules[module as usize];
        match here.nodes[at as usize] {
            Node::List(from, count) => {
                let all = here.part(from, count);
                // `[*others, one]` moves the places of what follows.
                let is_fixed = !all
                    .iter()
                    .any(|one| matches!(here.nodes[*one as usize], Node::Each(_)));
                let index = index.filter(|_| is_fixed);
                let place = match index.map(|index| &index[..]) {
                    Some([Term::Int(place)]) if *place < 0 => {
                        usize::try_from(all.len() as i64 + place).ok()
                    }
                    Some([Term::Int(place)]) => usize::try_from(*place).ok(),
                    _ => None,
                };
                match place.and_then(|place| all.get(place)) {
                    Some(one) => out.extend(self.terms(module, *one).iter()),
                    None => {
                        for one in all {
                            if self.is_full(out) {
                                break;
                            }
                            out.extend(self.terms(module, *one).iter());
                        }
                    }
                }
            }
            Node::Dict(from, count) => {
                for pair in here.part(from, count).as_chunks::<2>().0 {
                    if self.is_full(out) {
                        break;
                    }
                    match index {
                        // The keys are what a loop over it gives.
                        None => out.extend(self.terms(module, pair[0]).iter()),
                        Some(index) => {
                            let keys = self.terms(module, pair[0]);
                            let known = |all: &Terms| {
                                !all.is_empty() && all.iter().all(|t| matches!(t, Term::Text(_)))
                            };
                            let other = known(index)
                                && known(&keys)
                                && !keys.iter().any(|key| index.contains(key));
                            if !other {
                                out.extend(self.terms(module, pair[1]).iter());
                            }
                        }
                    }
                }
            }
            _ => out.push(Term::Open),
        }
    }

    /// Texts and numbers put together, as long as all of them are known.
    fn join(&mut self, module: u32, parts: &[At], out: &mut Vec<Term>) {
        let mut all = vec![String::new()];
        for part in parts {
            let terms = self.terms(module, *part);
            let mut next = Vec::new();
            for term in terms.iter() {
                let text = match term {
                    Term::Text(text) => self.names.text(*text).to_owned(),
                    Term::Int(number) => number.to_string(),
                    // Lists that are added are one list.
                    Term::Many(..) => {
                        out.push(*term);
                        continue;
                    }
                    _ => {
                        if !out.contains(&Term::Open) {
                            out.push(Term::Open);
                        }
                        continue;
                    }
                };
                for start in &all {
                    if next.len() < MAX_TERMS && start.len() + text.len() < MAX_PATH {
                        next.push(format!("{start}{text}"));
                    } else if !out.contains(&Term::Open) {
                        out.push(Term::Open);
                    }
                }
            }
            all = next;
            self.steps = self.steps.saturating_sub(all.len() as u64);
            if all.is_empty() {
                return;
            }
        }
        for text in all {
            out.push(Term::Text(self.names.of(&text)));
        }
    }

    fn variable(&mut self, module: u32, start: u32, name: Sym, out: &mut Vec<Term>) {
        let here = &self.modules[module as usize];
        let mut scope = start;
        loop {
            // The names of a class are not those of its methods.
            let is_class = matches!(here.scopes[scope as usize].kind, ScopeKind::Class { .. });
            if (scope == start || !is_class) && here.defs.contains_key(&(scope, name)) {
                return out.extend(self.defined(module, scope, name).iter());
            }
            if scope == 0 {
                break;
            }
            scope = here.scopes[scope as usize].around;
        }
        self.through_stars(module, name, out);
        if out.is_empty() {
            let path = format!("builtins.{}", self.names.text(name));
            let path = self.names.of(&path);
            out.push(Term::Library { path, from: None });
        }
    }

    /// Everything that is ever given to a name of this scope.
    fn defined(&mut self, module: u32, scope: u32, name: Sym) -> Terms {
        let key = (module, scope, name);
        if let Some(known) = self.variables.get(&key) {
            return known.clone();
        }
        let before = std::mem::replace(&mut self.low, u32::MAX);
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        let own = self.modules[module as usize].defs.get(&(scope, name));
        let here = &self.modules[module as usize];
        let is_called = self.called.contains(&(module, scope)) && !self.is_loose(module, scope);
        // It gets what is given here or what it has by itself.
        let own = own
            .into_iter()
            .flatten()
            .filter(|value| !is_called || !matches!(here.nodes[**value as usize], Node::Given));
        let own = own.map(|value| (module, *value));
        let given = self.given.get(&key).cloned().unwrap_or_default();
        for (from, value) in own.chain(given) {
            // That it is a text says nothing about which one it is.
            let is_type = matches!(
                self.modules[from as usize].nodes[value as usize],
                Node::OfType(_)
            );
            for term in self.terms(from, value).iter() {
                let is_told = !(is_called && is_type && *term == Term::Open);
                if is_told && seen.insert(*term) {
                    out.push(*term);
                }
            }
            if out.len() > MAX_TERMS {
                out.push(Term::Open);
                break;
            }
        }
        if out.is_empty() && is_called {
            out.push(Term::Open);
        }
        let out = self.hold(out);
        if self.low == u32::MAX {
            self.variables.insert(key, out.clone());
        }
        self.low = self.low.min(before);
        out
    }

    /// Whether something that isn't known can call the function: by its name, or
    /// by that of its class where it is what makes the object.
    fn is_loose(&self, module: u32, scope: u32) -> bool {
        let here = &self.modules[module as usize];
        let function = &here.scopes[scope as usize];
        let name = match self.names.text(function.name) {
            // `super().__init__(…)`
            "__init__" if self.loose.contains(&function.name) => return true,
            "__init__" => here.scopes[function.around as usize].name,
            name if name.starts_with("__") => return true,
            _ => function.name,
        };
        self.loose.contains(&name)
    }

    /// Files can take everything from each other in circles.
    fn through_stars(&mut self, module: u32, name: Sym, out: &mut Vec<Term>) {
        let modules = self.modules;
        let mut seen = HashSet::from([module]);
        let mut next = vec![module];
        while let Some(module) = next.pop() {
            for star in &modules[module as usize].stars {
                self.steps = self.steps.saturating_sub(1);
                for term in self.terms(module, *star).iter() {
                    match term {
                        Term::File(other) if seen.insert(*other) => {
                            match modules[*other as usize].defs.get(&(0, name)) {
                                Some(values) => {
                                    for value in values {
                                        out.extend(self.terms(*other, *value).iter());
                                    }
                                }
                                None => next.push(*other),
                            }
                        }
                        Term::Library { path, from: None } => {
                            let (path, name) = (self.names.text(*path), self.names.text(name));
                            let path = format!("{path}.{name}");
                            if libraries::is_listed(&path) {
                                let path = self.names.of(&path);
                                out.push(Term::Library { path, from: None });
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    /// A name of another file, if it has it.
    fn of_file(&mut self, module: u32, name: Sym, out: &mut Vec<Term>) {
        if self.depth > MAX_DEPTH || self.steps == 0 {
            return out.push(Term::Open);
        }
        self.steps -= 1;
        if let Some(values) = self.modules[module as usize].defs.get(&(0, name)) {
            for value in values {
                out.extend(self.terms(module, *value).iter());
            }
            return;
        }
        self.through_stars(module, name, out);
    }

    fn attribute(&mut self, module: u32, of: Term, name: Sym, out: &mut Vec<Term>) {
        match of {
            Term::Library { path, from } => {
                let path = self.names.text(path);
                if path.len() > MAX_PATH {
                    return out.push(Term::Open);
                }
                let path = format!("{path}.{}", self.names.text(name));
                if from.is_none() && !path.contains("()") {
                    return self.outside(module, &path, out);
                }
                let path = self.names.of(&path);
                out.push(Term::Library { path, from });
            }
            Term::File(other) => {
                let known = out.len();
                self.of_file(other, name, out);
                if out.len() > known {
                    return;
                }
                // `package.file`
                let there = &self.modules[other as usize];
                let inner = format!("{}/{}", there.parts.join("/"), self.names.text(name));
                match self.folders.get(&inner) {
                    Some(inner) if there.is_package => out.push(Term::File(*inner)),
                    _ => out.push(Term::Open),
                }
            }
            Term::Class(of, class) => {
                let found = self.member(of, class, name, false);
                out.extend(found.iter());
            }
            Term::Made(of, class) => {
                for term in self.member(of, class, name, true).iter().copied() {
                    let Term::Function { module, scope, .. } = term else {
                        out.push(term);
                        continue;
                    };
                    let kind = &self.modules[module as usize].scopes[scope as usize].kind;
                    match kind {
                        ScopeKind::Function {
                            returns,
                            how: How::Property,
                            ..
                        } => {
                            for value in returns {
                                out.extend(self.terms(module, *value).iter());
                            }
                        }
                        _ => out.push(term),
                    }
                }
            }
            _ => out.push(Term::Open),
        }
    }

    /// Something of a class, of those it is made from, or of those made from it.
    fn member(&mut self, module: u32, class: u32, name: Sym, made: bool) -> Rc<Vec<Term>> {
        let key = (module, class, name, made);
        if let Some(known) = self.members.get(&key) {
            return known.clone();
        }
        let before = std::mem::replace(&mut self.low, u32::MAX);
        let out = self.of_class(module, class, name, made);
        let out = self.hold(out);
        if self.low == u32::MAX {
            self.members.insert(key, out.clone());
        }
        self.low = self.low.min(before);
        out
    }

    fn of_class(&mut self, module: u32, class: u32, name: Sym, made: bool) -> Vec<Term> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        let mut open = false;
        let mut next = vec![(module, class, true)];
        while let Some((module, class, up)) = next.pop() {
            if !seen.insert((module, class)) || seen.len() > MAX_TERMS || self.steps == 0 {
                continue;
            }
            self.steps -= 1;
            let here = &self.modules[module as usize];
            if let Some(values) = here.defs.get(&(class, name)) {
                for value in values {
                    for term in self.terms(module, *value).iter() {
                        out.push(match term {
                            Term::Function { module, scope, .. } => {
                                let kind =
                                    &self.modules[*module as usize].scopes[*scope as usize].kind;
                                let is_static = matches!(
                                    kind,
                                    ScopeKind::Function {
                                        how: How::Static,
                                        ..
                                    }
                                );
                                Term::Function {
                                    module: *module,
                                    scope: *scope,
                                    bound: made && !is_static,
                                }
                            }
                            term => *term,
                        });
                    }
                }
            } else if up {
                let ScopeKind::Class { bases } = &here.scopes[class as usize].kind else {
                    continue;
                };
                for base in bases {
                    for term in self.terms(module, *base).iter() {
                        match term {
                            Term::Class(module, class) => next.push((*module, *class, true)),
                            _ => open = true,
                        }
                    }
                }
            }
            if let Some(children) = self.children.get(&(module, class)) {
                next.extend(
                    children
                        .iter()
                        .map(|(module, class)| (*module, *class, false)),
                );
            }
        }
        let mut known = HashSet::new();
        out.retain(|term| known.insert(*term));
        if out.is_empty() || open && seen.len() > MAX_TERMS {
            out.push(Term::Open);
        }
        out
    }

    fn import(&mut self, module: u32, level: u32, path: Sym, out: &mut Vec<Term>) {
        if level == 0 {
            let path = self.names.text(path).to_owned();
            return self.outside(module, &path, out);
        }
        let here = &self.modules[module as usize];
        // `.` is the folder of the file, which for `__init__` is itself.
        let up = level as usize - usize::from(here.is_package);
        let mut parts: Vec<_> = here.parts[..here.parts.len().saturating_sub(up)].to_vec();
        let path = self.names.text(path);
        parts.extend(
            path.split('.')
                .filter(|part| !part.is_empty())
                .map(str::to_owned),
        );
        if let Some(found) = self.folders.get(&parts.join("/")) {
            return out.push(Term::File(*found));
        }
        // A folder without a file of its own, or something that isn't here.
        let path = format!("{}{path}", ".".repeat(level as usize));
        let path = self.names.of(&path);
        out.push(Term::Library { path, from: None });
    }

    /// Something by its whole path: of a file here, or of a library.
    fn outside(&mut self, module: u32, path: &str, out: &mut Vec<Term>) {
        let path = if let Some(rest) = path.strip_prefix('.') {
            // Goes on in a folder that has no file of its own.
            let level = path.len() - rest.trim_start_matches('.').len();
            let here = &self.modules[module as usize];
            let up = level - usize::from(here.is_package);
            let mut parts: Vec<_> = here.parts[..here.parts.len().saturating_sub(up)].to_vec();
            let inner = rest.trim_start_matches('.').split('.');
            parts.extend(inner.filter(|part| !part.is_empty()).map(str::to_owned));
            if let Some(found) = self.folders.get(&parts.join("/")) {
                return out.push(Term::File(*found));
            }
            self.names.of(path)
        } else {
            self.names.of(path)
        };
        let found = match self.imported.get(&(module, path)) {
            Some(known) => *known,
            None => {
                let found = self.find(module, path);
                self.imported.insert((module, path), found);
                found
            }
        };
        out.push(match found {
            Some(file) => Term::File(file),
            None => Term::Library { path, from: None },
        });
    }

    /// The file that an import with this path would run, among several with that
    /// name the one that is closest.
    fn find(&mut self, module: u32, path: Sym) -> Option<u32> {
        let parts: Vec<_> = self
            .names
            .text(path)
            .split('.')
            .map(str::to_owned)
            .collect();
        let here = &self.modules[module as usize];
        let is_library = libraries::is_known(&parts[0]);
        let last = parts.last()?.clone();
        let candidates: Vec<u32> = match parts.len() {
            1 => self.alone.get(&last).cloned().unwrap_or_default(),
            count => {
                let before = parts[count - 2].clone();
                self.index.get(&(last, before)).cloned().unwrap_or_default()
            }
        };
        self.steps = self.steps.saturating_sub(candidates.len() as u64);
        let mut best: Option<(usize, u32)> = None;
        for number in candidates {
            let there = &self.modules[number as usize];
            let Some(root) = there.parts.len().checked_sub(parts.len()) else {
                continue;
            };
            if there.parts[root..] != parts {
                continue;
            }
            let folder = &there.parts[..root];
            // A file of a package isn't found by its own name alone.
            if self.folders.contains_key(&folder.join("/")) {
                continue;
            }
            let shared = |other: &[String]| {
                let same = other.iter().zip(folder).take_while(|(a, b)| a == b);
                same.count()
            };
            let common = shared(&here.parts);
            if is_library {
                // The library itself is what is meant, unless the program has a
                // file of that name where Python looks first.
                let first = root + 1;
                let inside =
                    here.parts.len() >= first && here.parts[..first] == there.parts[..first];
                if common < root || there.installed && !inside {
                    continue;
                }
            }
            if best.is_none_or(|(known, _)| common > known) {
                best = Some((common, number));
            }
        }
        best.map(|(_, number)| number)
    }
}

/// Whether it could be written as a name in a program.
fn is_name(text: &str) -> bool {
    !text.starts_with(|c: char| c.is_ascii_digit())
        && !text.is_empty()
        && text.chars().all(|c| c == '_' || c.is_alphanumeric())
}
