//! Follows names through all files of a program: which function, class or text
//! can stand behind a name, also when it was imported from another file, given
//! to a function or kept in an object.
//!
//! The order in which things happen isn't followed, so a name can stand for
//! everything that it is ever set to. What can't be told is [`Term::Open`].

use super::{
    super::algorithms::GeneratorPart,
    changes::{owner, On, Whole},
    connections,
    folders::Folders,
    foreign, libraries,
    module::{Asks, At, How, Module, Node, ScopeKind},
    parser::{Pass, Take},
    Names, Sym,
};
use crate::turned;
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    rc::Rc,
};

/// One thing that a value can be.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(super) enum Term {
    Text(Sym),
    EnumText(Sym, bool),
    Bytes(u32, Sym),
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

pub(super) fn random_call(path: &str) -> bool {
    use crate::mark;
    const MODULE: [u8; 7] = turned(b"random.");
    const INSTANCE: [u8; 16] = turned(b"random.Random().");
    const METHODS: &[&[u8]] = &[
        &turned(b"randint"),
        &turned(b"random"),
        &turned(b"randrange"),
        &turned(b"getrandbits"),
        &turned(b"randbytes"),
        &turned(b"choice"),
        &turned(b"choices"),
        &turned(b"sample"),
    ];
    let path = path.as_bytes();
    let method = path
        .strip_prefix(&mark(&INSTANCE))
        .or_else(|| path.strip_prefix(&mark(&MODULE)));
    method.is_some_and(|name| {
        std::hint::black_box(METHODS)
            .iter()
            .any(|known| known.len() == name.len() && known.iter().zip(name).all(|(a, b)| *a == !b))
    })
}

/// Whether it takes something out of what it is given.
pub(super) fn picks(path: &str) -> bool {
    ends(
        path,
        &[&turned(b"choice"), &turned(b"choices"), &turned(b"sample")],
    )
}

/// Whether it gives a number between two others.
pub(super) fn takes_range(path: &str) -> bool {
    ends(path, &[&turned(b"randint"), &turned(b"randrange")])
}

fn ends(path: &str, names: &[&[u8]]) -> bool {
    let last = path.rsplit('.').next().unwrap_or(path).as_bytes();
    std::hint::black_box(names)
        .iter()
        .any(|known| known.len() == last.len() && known.iter().zip(last).all(|(a, b)| *a == !b))
}

/// More than one name ever stands for in a real program.
pub(super) const MAX_TERMS: usize = 64;
/// Parts of a name that are looked at for what it starts with.
const MAX_STARTS: usize = 64;
/// The longest path of calls on calls that is followed.
const MAX_PATH: usize = 300;
const MAX_DEPTH: u32 = 150;
/// How often the values of a circle are looked at.
const MAX_ROUNDS: u32 = 8;
/// How many values are looked at for one artifact.
const MAX_STEPS: u64 = 60_000_000;
/// How much of them is kept, in bytes.
const MAX_HELD: usize = 256 << 20;

/// What callers give to each parameter: its module, function and name.
type Given = HashMap<(u32, u32, Sym), Vec<(u32, At)>>;

/// What a library gives: its name, and the call that gave it.
type Gift = (Sym, Option<(u32, u32)>);

pub(super) struct Program<'p> {
    pub modules: &'p [Module],
    pub names: &'p mut Names,
    pub(super) folders: &'p Folders,
    /// The file or package of each folder, if it has one.
    pub(super) files: Vec<Option<u32>>,
    /// The first package around each folder that is itself in no package.
    pub(super) firsts: Vec<u32>,
    /// Files by the last name of their path and the one before it.
    pub(super) index: HashMap<(Sym, Sym), Rc<Vec<u32>>>,
    /// The same by the last name alone.
    pub(super) alone: HashMap<Sym, Rc<Vec<u32>>>,
    pub(super) imported: HashMap<(u32, Sym), Option<u32>>,
    pub(super) known: HashMap<(u32, At), Terms>,
    /// What is being looked up, and how deep each of it is.
    pub(super) open: HashMap<(u32, At), u32>,
    /// Answers that lack what a circle would add, until the circle is closed,
    /// with the depth at which that is. They are in the order they came.
    pub(super) partial: HashMap<(u32, At), (Terms, u32)>,
    pub(super) waiting: Vec<(u32, At)>,
    /// The first of what is open that was asked for again.
    pub(super) low: u32,
    pub(super) members: HashMap<(u32, u32, Sym, bool), Terms>,
    pub(super) variables: HashMap<(u32, u32, Sym), Terms>,
    /// What callers give to the parameters of functions.
    pub(super) given: Given,
    /// Names of functions that something can call that isn't known.
    pub(super) loose: HashSet<Sym>,
    /// Functions whose callers are all known.
    pub(super) called: HashSet<(u32, u32)>,
    /// How many folders are above the name of each first package.
    pub(super) tops: HashMap<u32, u32>,
    /// Values that are set on something from outside of it, by the name.
    pub(super) set: HashMap<(On, Sym), Vec<(u32, At)>>,
    pub(super) set_known: HashMap<(On, Sym), Terms>,
    /// Values that a class gets by a name that can't be told.
    pub(super) unnamed: HashMap<(u32, u32), Vec<(u32, At)>>,
    /// What else is put into a list or dictionary after it is made.
    pub(super) more: HashMap<(u32, At), Vec<(u32, At)>>,
    /// What is put into what a library gives, by the call that gave it, or into
    /// what it has, such as `os.environ`.
    pub(super) added: HashMap<Gift, Vec<(u32, At)>>,
    pub(super) wholes: HashMap<(u32, At), Rc<Whole>>,
    /// A dictionary already resolved to one literal setting per pair.
    pub(super) literal_settings: Option<(u32, At)>,
    /// Lists and dictionaries that code which isn't known can change.
    pub(super) changed: HashSet<(u32, At)>,
    /// Where names are made that can't be told, by file and line.
    pub made: BTreeSet<(u32, u32)>,
    /// Modules that a file asks for by a name that Python has too, where a file
    /// here could be meant as well.
    pub unclear: BTreeSet<(u32, Sym)>,
    enumerations: HashMap<(u32, u32), bool>,
    pub(super) children: HashMap<(u32, u32), Vec<(u32, u32)>>,
    pub(super) depth: u32,
    pub steps: u64,
    /// How much memory the answers take, in bytes.
    pub(super) held: usize,
    /// How large the names were before.
    pub(super) before: usize,
    pub(super) answers: HashSet<Terms>,
}

impl<'p> Program<'p> {
    pub(super) fn new(
        modules: &'p [Module],
        folders: &'p Folders,
        names: &'p mut Names,
        loose: HashSet<Sym>,
    ) -> Self {
        let mut index: HashMap<_, Rc<Vec<u32>>> = HashMap::new();
        let mut alone: HashMap<_, Rc<Vec<u32>>> = HashMap::new();
        let mut files = vec![None; folders.count() as usize];
        for (number, module) in modules.iter().enumerate() {
            let number = number as u32;
            let last = folders.name(module.place);
            let before = folders.name(folders.around(module.place));
            Rc::make_mut(alone.entry(last).or_default()).push(number);
            Rc::make_mut(index.entry((last, before)).or_default()).push(number);
            files[module.place as usize] = Some(number);
        }
        let mut firsts = vec![0; files.len()];
        for folder in 1..folders.count() {
            let around = folders.around(folder);
            let is_inside = files[around as usize]
                .is_some_and(|package: u32| modules[package as usize].is_package);
            firsts[folder as usize] = if is_inside {
                firsts[around as usize]
            } else {
                folder
            };
        }
        let before = names.size;
        let mut program = Self {
            modules,
            names,
            folders,
            files,
            firsts,
            index,
            alone,
            set: HashMap::new(),
            set_known: HashMap::new(),
            unnamed: HashMap::new(),
            more: HashMap::new(),
            added: HashMap::new(),
            wholes: HashMap::new(),
            literal_settings: None,
            changed: HashSet::new(),
            made: BTreeSet::new(),
            unclear: BTreeSet::new(),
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
            enumerations: HashMap::new(),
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
                let place = modules[file as usize].place;
                let above = self.folders.depth(place).saturating_sub(count as u32);
                let first = self.firsts[place as usize];
                let known = self.tops.entry(first).or_insert(above);
                *known = above.min(*known);
            }
        }
    }

    /// The name that others import a file by, such as `package.module`, from its
    /// last part on. It is the same wherever the package is put.
    pub(super) fn import_name(&self, module: u32) -> Vec<Sym> {
        let place = self.modules[module as usize].place;
        let first = self.firsts[place as usize];
        let least = self.folders.depth(first).saturating_sub(1);
        let above = self
            .tops
            .get(&first)
            .map_or(least, |above| least.min(*above));
        let count = self.folders.depth(place) - above;
        let mut folder = place;
        let names = (0..count).map(|_| {
            let name = self.folders.name(folder);
            folder = self.folders.around(folder);
            name
        });
        names.collect()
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
                let ScopeKind::Class { bases, .. } = &here.kind else {
                    continue;
                };
                let mut enumeration = false;
                let mut is_text = false;
                for base in bases {
                    let base = self.terms(number as u32, *base);
                    if let [Term::Library { path, from: None }] = base.as_slice() {
                        let name = self.names.text(*path);
                        enumeration |= matches!(name, "enum.Enum" | "enum.StrEnum");
                        is_text |= matches!(name, "builtins.str" | "enum.StrEnum");
                    }
                    for term in base.iter() {
                        if let Term::Class(of, class) = term {
                            let all = children.entry((*of, *class)).or_default();
                            all.push((number as u32, scope as u32));
                        }
                    }
                }
                if enumeration {
                    self.enumerations
                        .insert((number as u32, scope as u32), is_text);
                }
            }
        }
        self.children = children;
        self.forget();
    }

    /// The answers so far, which lack what was found since.
    fn forget(&mut self) {
        self.held = 0;
        self.answers.clear();
        self.known.clear();
        self.members.clear();
        self.set_known.clear();
        self.wholes.clear();
        self.literal_settings = None;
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
                        Node::Bytes(length, said) => seen.insert(Term::Bytes(length, said)),
                        Node::Bool(on) => seen.insert(Term::Bool(on)),
                        Node::Nothing => false,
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
            self.forget();
        }
        self.sets();
        self.changes();
        self.forget();
    }

    /// The positional and named parameters of a generated dataclass initializer.
    /// The builder accepts at most 64 fields. Treat omitted, repeated, or spread
    /// arguments as unknown even if a different caller provided a literal.
    fn give_fields(
        &mut self,
        (module, class): (u32, u32),
        fields: &[Sym],
        from: u32,
        call: &Asks,
        given: &mut Given,
    ) -> bool {
        self.steps = self
            .steps
            .saturating_sub((fields.len() * fields.len() + 1) as u64);
        if self.steps == 0 || fields.len() > 64 || fields.len() != call.args.len() {
            return false;
        }
        let mut seen = 0u64;
        let mut indexes = [0usize; 64];
        for (i, (pass, _)) in call.args.iter().enumerate() {
            let index = match pass {
                Pass::Place => Some(i),
                Pass::Name(name) => fields.iter().position(|field| field == name),
                _ => None,
            };
            let Some(index) = index.filter(|n| seen & (1_u64 << n) == 0) else {
                return false;
            };
            seen |= 1_u64 << index;
            if given
                .get(&(module, class, fields[index]))
                .is_some_and(|v| v.len() >= MAX_TERMS)
            {
                return false;
            }
            indexes[i] = index;
        }
        for (index, (_, value)) in indexes.iter().zip(&call.args) {
            given
                .entry((module, class, fields[*index]))
                .or_default()
                .push((from, *value));
        }
        true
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
                let here = &self.modules[module as usize].scopes[class as usize];
                if let ScopeKind::Class {
                    record: Some(record),
                    ..
                } = &here.kind
                {
                    let (decorator, fields) = record.as_ref();
                    if matches!(self.terms(module, *decorator).as_slice(), [Term::Library {path, from: None}] if self.names.text(*path) == "dataclasses.dataclass")
                    {
                        if self.give_fields((module, class), fields, from, call, given) {
                            called.insert((module, class));
                        } else {
                            self.loose.insert(here.name);
                        }
                        return;
                    }
                }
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
                    Pass::Spread | Pass::Keywords => {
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

    /// Keeps an answer, and each that is the same only once. When there are too
    /// many of them, nothing more is looked up, which is reported.
    pub(super) fn hold(&mut self, terms: Vec<Term>) -> Terms {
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

    /// Everything that the value can be.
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
        let out = self.looked((module, at), &[]);
        self.depth -= 1;
        self.open.remove(&(module, at));
        if self.low >= depth && self.waiting.len() == waiting {
            self.known.insert((module, at), out.clone());
            self.low = before;
            return out;
        }
        self.partial.insert((module, at), (out, self.low));
        self.waiting.push((module, at));
        if self.low >= depth {
            self.low = self.close(waiting, depth);
        }
        let out = match self.partial.get(&(module, at)) {
            Some((out, _)) => out.clone(),
            None => self.known[&(module, at)].clone(),
        };
        self.low = self.low.min(before);
        out
    }

    /// Looks at one value, which was these things before.
    fn looked(&mut self, value: (u32, At), before: &[Term]) -> Terms {
        let (module, at) = value;
        if let Node::Var(start, name) = self.modules[module as usize].nodes[at as usize] {
            if let Some(scope) = self.scope_of(module, start, name) {
                let out = self.defined(module, scope, name);
                if before.iter().all(|term| out.contains(term)) {
                    return out;
                }
            }
        }
        let mut out = Vec::new();
        self.look(module, at, &mut out);
        self.steps = self.steps.saturating_sub(out.len() as u64 / 4);
        out.splice(..0, before.iter().copied());
        let mut seen = HashSet::new();
        out.retain(|term| seen.insert(*term));
        self.reduce(&mut out);
        self.hold(out)
    }

    /// Whatever can be too many things can't be told. Only names stay of
    /// interest.
    fn reduce(&self, out: &mut Vec<Term>) {
        if out.len() <= MAX_TERMS {
            return;
        }
        out.retain(|term| match term {
            Term::Text(_) => true,
            Term::Library { path, .. } => libraries::is_known(self.names.text(*path)),
            _ => false,
        });
        out.truncate(MAX_TERMS);
        out.push(Term::Open);
    }

    /// Goes through the values of a circle until none of them gets more, which
    /// is mostly soon. It gives the lowest depth of what they still wait for.
    fn close(&mut self, from: usize, depth: u32) -> u32 {
        let mut low = u32::MAX;
        for key in &self.waiting[from..] {
            if let Some((_, low)) = self.partial.get_mut(key) {
                *low = depth;
            }
        }
        self.depth += 1;
        for round in 1..=MAX_ROUNDS {
            let mut is_done = true;
            let mut next = from;
            // Others can join while it goes on.
            while next < self.waiting.len() && self.steps > 0 {
                let key = self.waiting[next];
                next += 1;
                self.steps -= 1;
                let (before, _) = self.partial[&key].clone();
                self.low = u32::MAX;
                let mut out = self.looked(key, &before);
                low = low.min(self.low);
                if out.len() > before.len() {
                    is_done = false;
                    if round == MAX_ROUNDS && !out.contains(&Term::Open) {
                        let open = out.iter().copied().chain([Term::Open]).collect();
                        out = self.hold(open);
                    }
                    self.partial.insert(key, (out, depth));
                }
            }
            if is_done || low < depth || self.steps == 0 {
                break;
            }
        }
        self.depth -= 1;
        if low < depth {
            // It is a part of a larger one.
            for key in &self.waiting[from..] {
                if let Some((_, lowest)) = self.partial.get_mut(key) {
                    *lowest = low;
                }
            }
            return low;
        }
        for key in self.waiting.drain(from..) {
            if let Some((out, _)) = self.partial.remove(&key) {
                self.known.insert(key, out);
            }
        }
        u32::MAX
    }

    fn look(&mut self, module: u32, at: At, out: &mut Vec<Term>) {
        let here = &self.modules[module as usize];
        match here.nodes[at as usize] {
            // No name is that long, and this one can be used many times.
            Node::Text(text) if self.names.text(text).len() > MAX_PATH => out.push(Term::Open),
            Node::Text(text) => out.push(Term::Text(text)),
            Node::Bytes(length, said) => out.push(Term::Bytes(length, said)),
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
                let (at, names) = (name, self.terms(module, name));
                for term in self.terms(module, object).iter() {
                    for name in names.iter() {
                        match name {
                            Term::Text(name) if is_name(self.names.text(*name)) => {
                                self.attribute(module, *term, *name, out);
                            }
                            // One of its functions, but not which.
                            _ => match term {
                                Term::Library { path, from }
                                    if foreign::is_library(self.names.text(*path)) =>
                                {
                                    self.starts_with((*path, *from), (module, at), out);
                                }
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
                // The same answer is only kept once.
                let mut seen = HashSet::new();
                for one in here.part(from, count) {
                    let terms = self.terms(module, *one);
                    if seen.insert(Rc::as_ptr(&terms)) {
                        out.extend(terms.iter());
                        if self.is_full(out) {
                            break;
                        }
                    }
                }
            }
            Node::Join(from, count) => self.join(module, here.part(from, count), out),
            Node::Percent(template, value) => {
                let terms = self.terms(module, template);
                if let [Term::Text(text)] = terms.as_slice() {
                    let text = self.names.text(*text).replace("%%", "");
                    let fields = text.split('%').skip(1);
                    if fields.count() == 1
                        && text.split_once('%').is_some_and(|(_, field)| {
                            field
                                .trim_start_matches(|c: char| {
                                    c.is_ascii_digit() || matches!(c, '.' | '-' | '+' | ' ')
                                })
                                .starts_with(['s', 'r', 'd', 'i', 'x', 'X', 'o', 'f', 'e', 'g'])
                        })
                    {
                        if let Some(generator) = self.generator_parts(module, &[value]) {
                            return out.push(generator);
                        }
                    }
                }
                out.push(Term::Open);
            }
            Node::Each(of) => {
                for term in self.terms(module, of).iter() {
                    match term {
                        Term::Many(module, at) => self.items(*module, *at, None, out),
                        Term::Values(module, at) => self.values(*module, *at, out),
                        Term::Pairs(module, at) => {
                            let whole = self.whole(*module, *at);
                            for (module, at) in whole.parts.iter().copied() {
                                if let Node::Dict(_, count) =
                                    self.modules[module as usize].nodes[at as usize]
                                {
                                    let pairs = 0..(count / 2).min(1 + MAX_TERMS as u32);
                                    out.extend(pairs.map(|pair| Term::Pair(module, at, pair)));
                                }
                                if self.is_full(out) {
                                    break;
                                }
                            }
                            if !whole.is_all {
                                out.push(Term::Open);
                            }
                        }
                        Term::Pair(module, at, pair) => self.pair(*module, *at, *pair, None, out),
                        _ => out.push(Term::Open),
                    }
                }
            }
            Node::Index(of, index) => {
                let (at, index) = (index, self.terms(module, index));
                for term in self.terms(module, of).iter() {
                    match term {
                        Term::Many(module, at) => self.items(*module, *at, Some(&index), out),
                        Term::Values(module, at) => self.values(*module, *at, out),
                        Term::Pair(module, at, pair) => {
                            self.pair(*module, *at, *pair, Some(&index), out);
                        }
                        Term::Library { path, from }
                            if foreign::has_items(self.names.text(*path)) =>
                        {
                            self.of_foreign((*path, *from), (module, at), out);
                        }
                        Term::Library { path, from } => {
                            self.by_name(module, (*path, *from), &index, out);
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
                            if libraries::is_known(self.names.text(*path))
                                || connections::is_of(self.names.text(*path)) =>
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

    /// One of the functions of a library in C, or a library, by a name that is a
    /// value: `library["MD5"]`, `ctypes.cdll["libcrypto.so"]`.
    fn of_foreign(&mut self, of: (Sym, Option<(u32, u32)>), name: (u32, At), out: &mut Vec<Term>) {
        let (path, from) = of;
        for term in self.terms(name.0, name.1).iter() {
            self.steps = self.steps.saturating_sub(1);
            if self.is_full(out) {
                return;
            }
            let path = self.names.text(path);
            let name = match term {
                Term::Text(name) => self.names.text(*name),
                _ if !foreign::is_library(path) => "unknown",
                _ => {
                    self.starts_with(of, name, out);
                    continue;
                }
            };
            if path.len() + name.len() > MAX_PATH {
                out.push(Term::Open);
                continue;
            }
            // The name of a file has more in it than that of a function.
            let name = name.replace(['.', '(', '*'], "_");
            let path = self.names.of(&format!("{path}.{name}"));
            out.push(Term::Library { path, from });
        }
    }

    /// A function of a library in C of which only the start is known.
    fn starts_with(&mut self, of: (Sym, Option<(u32, u32)>), name: (u32, At), out: &mut Vec<Term>) {
        let start = self.start(name.0, name.1, 0, &mut { MAX_STARTS }).0;
        let path = format!("{}.{start}*", self.names.text(of.0));
        let path = self.names.of(&path);
        out.push(Term::Library { path, from: of.1 });
    }

    /// `ctypes.CFUNCTYPE(…)(("MD5", library))`
    fn prototype(&mut self, call: (u32, u32), out: &mut Vec<Term>) {
        let args = &self.modules[call.0 as usize].calls[call.1 as usize].args;
        let Some((_, first)) = args.first() else {
            return out.push(Term::Open);
        };
        for term in self.terms(call.0, *first).iter() {
            let Term::Many(module, at) = *term else {
                out.push(Term::Open);
                continue;
            };
            let Node::List(from, 2) = self.modules[module as usize].nodes[at as usize] else {
                out.push(Term::Open);
                continue;
            };
            let [name, library] = self.modules[module as usize].part(from, 2) else {
                continue;
            };
            for library in self.terms(module, *library).iter() {
                match library {
                    Term::Library { path, from } if foreign::is_library(self.names.text(*path)) => {
                        self.of_foreign((*path, *from), (module, *name), out);
                    }
                    _ => out.push(Term::Open),
                }
                if self.is_full(out) {
                    return;
                }
            }
        }
    }

    /// What a text starts with, and whether that is all of it.
    fn start(&mut self, module: u32, at: At, depth: usize, left: &mut usize) -> (String, bool) {
        if let [Term::Text(text)] = self.terms(module, at)[..] {
            return (self.names.text(text).to_owned(), true);
        }
        let mut out = String::new();
        let here = &self.modules[module as usize];
        if depth > 8 || *left == 0 {
            return (out, false);
        }
        *left -= 1;
        match here.nodes[at as usize] {
            Node::Join(from, count) => {
                for part in here.part(from, count) {
                    let (text, is_all) = self.start(module, *part, depth + 1, left);
                    out.push_str(&text);
                    if !is_all || out.len() > MAX_PATH {
                        break;
                    }
                }
            }
            Node::Var(start, name) => {
                let scope = self.scope_of(module, start, name);
                let all = scope.and_then(|scope| here.defs.get(&(scope, name)));
                if let Some([only]) = all.map(|all| &all[..]) {
                    return self.start(module, *only, depth + 1, left);
                }
            }
            _ => {}
        }
        // It becomes a part of a name.
        out.truncate(out.floor_char_boundary(MAX_PATH / 2));
        (out, false)
    }

    fn result(&mut self, function: Term, call: (u32, u32), out: &mut Vec<Term>) {
        match function {
            Term::Library { path, from } => {
                let text = self.names.text(path).to_owned();
                let text = text.as_str();
                if let Some(random) = text
                    .strip_suffix("().encode")
                    .filter(|path| random_call(path))
                {
                    let path = self.names.of(&format!("{random}()"));
                    return out.push(Term::Library { path, from });
                }
                if let Some(
                    "str" | "list" | "tuple" | "set" | "frozenset" | "sorted" | "reversed" | "iter",
                ) = text.strip_prefix("builtins.")
                {
                    return self.same(call, out);
                }
                // Only says what type a value has.
                if matches!(text, "typing.cast" | "typing_extensions.cast") {
                    let args = &self.modules[call.0 as usize].calls[call.1 as usize].args;
                    return match args[..] {
                        [_, (_, value)] => out.extend(self.terms(call.0, value).iter()),
                        _ => out.push(Term::Open),
                    };
                }
                // `object.__new__(cls)`
                if let (Some(_), Some((_, class))) = (
                    text.strip_suffix(".__new__"),
                    self.modules[call.0 as usize].calls[call.1 as usize]
                        .args
                        .first(),
                ) {
                    for class in self.terms(call.0, *class).iter() {
                        out.push(match class {
                            Term::Class(module, class) => Term::Made(*module, *class),
                            _ => Term::Open,
                        });
                    }
                    return;
                }
                if foreign::is_prototype(text) {
                    return self.prototype(call, out);
                }
                // What Python itself calls for `library.MD5` and `library["MD5"]`.
                let of = text
                    .strip_suffix(".__getattr__")
                    .or(text.strip_suffix(".__getitem__"));
                if let Some(of) = of.filter(|of| foreign::has_items(of)) {
                    let of = self.names.of(of);
                    let args = &self.modules[call.0 as usize].calls[call.1 as usize].args;
                    match args.first() {
                        Some((_, name)) => self.of_foreign((of, from), (call.0, *name), out),
                        None => out.push(Term::Open),
                    }
                    return;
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
                // `globals().get(name)`
                let of = text.strip_suffix(".get").or(text.strip_suffix(".pop"));
                if let Some(of) = of.filter(|of| is_table(of)) {
                    let of = self.names.of(of);
                    let args = &self.modules[call.0 as usize].calls[call.1 as usize].args;
                    let index = args.first().map(|(_, name)| self.terms(call.0, *name));
                    self.by_name(call.0, (of, from), &index.unwrap_or_default(), out);
                    if let Some((_, default)) = args.get(1) {
                        out.extend(self.terms(call.0, *default).iter());
                    }
                    return;
                }
                let from = if random_call(text) {
                    Some(call)
                } else {
                    from.or(Some(call))
                };
                let path = format!("{text}()");
                let path = self.names.of(&path);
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
                Term::Library { path, .. }
                    if self
                        .names
                        .text(*path)
                        .strip_suffix("()")
                        .is_some_and(random_call) =>
                {
                    *term
                }
                _ => Term::Open,
            });
        }
    }

    /// The methods of texts and dictionaries that hand on what is in them. It
    /// says whether the object is one of these and nothing else.
    fn built_in(&mut self, module: u32, of: At, name: Sym, call: u32, out: &mut Vec<Term>) -> bool {
        let name = self.names.text(name);
        if matches!(name, "join" | "format") {
            return self.string_generator(module, of, name == "join", call, out);
        }
        const NAMES: [&str; 8] = [
            "get", "values", "items", "keys", "copy", "lower", "upper", "strip",
        ];
        let Some(name) = NAMES.iter().copied().find(|known| *known == name) else {
            return false;
        };
        let objects = self.terms(module, of);
        let is_text = matches!(name, "lower" | "upper" | "strip");
        let fits = |term: &Term| match term {
            Term::Text(_) | Term::EnumText(_, true) => is_text,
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
                (Term::Text(text) | Term::EnumText(text, true), _) => {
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

    fn string_generator(
        &mut self,
        module: u32,
        of: At,
        is_join: bool,
        call: u32,
        out: &mut Vec<Term>,
    ) -> bool {
        let args = &self.modules[module as usize].calls[call as usize].args;
        let [(Pass::Place, argument)] = args[..] else {
            return false;
        };
        let receiver = self.terms(module, of);
        let [Term::Text(text)] = receiver.as_slice() else {
            return false;
        };
        let generator = if is_join {
            let terms = self.terms(module, argument);
            if let [Term::Many(file, at)] = terms.as_slice() {
                let here = &self.modules[*file as usize];
                match here.nodes[*at as usize] {
                    Node::List(from, count) => self.generator_parts(*file, here.part(from, count)),
                    _ => None,
                }
            } else {
                self.generator_part(&terms).source()
            }
        } else {
            let text = self.names.text(*text).replace("{{", "");
            let uses_argument = text
                .split('{')
                .skip(1)
                .filter_map(|part| part.split_once('}'))
                .any(|(field, _)| matches!(field.split([':', '!']).next(), Some("" | "0")));
            if uses_argument {
                self.generator_parts(module, &[argument])
            } else {
                None
            }
        };
        if let Some(generator) = generator {
            out.push(generator);
            return true;
        }
        false
    }

    fn values(&mut self, module: u32, at: At, out: &mut Vec<Term>) {
        let whole = self.whole(module, at);
        for (module, at) in whole.parts.iter().copied() {
            self.own_values(module, at, out);
            if self.is_full(out) {
                break;
            }
        }
        if !whole.is_all {
            out.push(Term::Open);
        }
    }

    fn own_values(&mut self, module: u32, at: At, out: &mut Vec<Term>) {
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

    /// Something of a module by its name, as in `globals()["name"]`.
    fn by_name(
        &mut self,
        module: u32,
        of: (Sym, Option<(u32, u32)>),
        index: &Terms,
        out: &mut Vec<Term>,
    ) {
        let (path, from) = of;
        let path = self.names.text(path).to_owned();
        let of = path.strip_suffix(".__dict__");
        if of.is_none() && path != "builtins" && !is_table(&path) {
            return out.push(Term::Open);
        }
        let args = from.map_or(&[][..], |(module, call)| {
            &self.modules[module as usize].calls[call as usize].args
        });
        for term in index.iter() {
            let name = match term {
                Term::Text(name) => *name,
                Term::Library { path: name, .. }
                    if path == "sys.modules" && self.names.text(*name) == "builtins.__name__" =>
                {
                    out.push(Term::File(module));
                    continue;
                }
                _ => {
                    out.push(match of {
                        Some(of) => {
                            let path = self.names.of(&format!("{of}.*"));
                            Term::Library { path, from: None }
                        }
                        None => Term::Open,
                    });
                    continue;
                }
            };
            if !self.names.text(name).split('.').all(is_name) {
                out.push(Term::Open);
                continue;
            }
            match (path.as_str(), from, args) {
                ("sys.modules", ..) => {
                    let path = self.names.text(name).to_owned();
                    self.outside(module, &path, out);
                }
                ("builtins.vars()", Some((module, _)), [(_, object), ..]) => {
                    for term in self.terms(module, *object).iter() {
                        self.attribute(module, *term, name, out);
                    }
                }
                ("builtins.globals()", Some((module, _)), _) => {
                    self.variable(module, 0, name, out);
                }
                (_, Some((module, call)), _) if of.is_none() => {
                    let scope = self.modules[module as usize].calls[call as usize].scope;
                    self.variable(module, scope, name, out);
                }
                _ => {
                    let path = self.names.of(of.unwrap_or("builtins"));
                    let object = Term::Library { path, from: None };
                    self.attribute(module, object, name, out);
                }
            }
        }
    }

    /// Counts one thing out of many, of which more than enough can be there.
    pub(super) fn is_full(&mut self, out: &mut Vec<Term>) -> bool {
        self.steps = self.steps.saturating_sub(1);
        let is_full = out.len() > 8 * MAX_TERMS || self.steps == 0;
        if is_full {
            out.push(Term::Open);
        }
        is_full
    }

    /// What is in a list or dictionary, or in the places that are asked for.
    fn items(&mut self, module: u32, at: At, index: Option<&Terms>, out: &mut Vec<Term>) {
        let whole = self.whole(module, at);
        for (module, at) in whole.parts.iter().copied() {
            self.own_items(module, at, index, out);
            if self.is_full(out) {
                break;
            }
        }
        if !whole.is_all {
            out.push(Term::Open);
        }
    }

    /// Those that it is made with.
    fn own_items(&mut self, module: u32, at: At, index: Option<&Terms>, out: &mut Vec<Term>) {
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
        if let Some(generator) = self.generator_parts(module, parts) {
            return out.push(generator);
        }
        let mut all = vec![String::new()];
        for part in parts {
            let terms = self.terms(module, *part);
            let mut next = Vec::new();
            for term in terms.iter() {
                let text = match term {
                    Term::Text(text) | Term::EnumText(text, true) => {
                        self.names.text(*text).to_owned()
                    }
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

    fn generator_part(&self, terms: &[Term]) -> GeneratorPart<Term> {
        match terms {
            [Term::Text(_) | Term::Bytes(..) | Term::Int(_) | Term::Bool(_) | Term::Nothing] => {
                GeneratorPart::Fixed
            }
            [term @ Term::Library {
                path,
                from: Some(_),
            }] if self
                .names
                .text(*path)
                .strip_suffix("()")
                .is_some_and(random_call) =>
            {
                GeneratorPart::From(*term)
            }
            _ => GeneratorPart::Open,
        }
    }

    fn generator_parts(&mut self, module: u32, parts: &[At]) -> Option<Term> {
        let mut generation = GeneratorPart::Fixed;
        for part in parts {
            self.steps = self.steps.checked_sub(1)?;
            let terms = self.terms(module, *part);
            generation = generation.with(self.generator_part(&terms));
            if generation == GeneratorPart::Open {
                return None;
            }
        }
        generation.source()
    }

    fn variable(&mut self, module: u32, start: u32, name: Sym, out: &mut Vec<Term>) {
        if let Some(scope) = self.scope_of(module, start, name) {
            return out.extend(self.defined(module, scope, name).iter());
        }
        self.through_stars(module, name, out);
        if out.is_empty() {
            let path = match self.names.text(name) {
                "__builtins__" => "builtins".to_owned(),
                name if name.len() > MAX_PATH => return out.push(Term::Open),
                name => format!("builtins.{name}"),
            };
            let path = self.names.of(&path);
            out.push(Term::Library { path, from: None });
        }
    }

    /// Where the name that is used in this scope is given something.
    pub(super) fn scope_of(&self, module: u32, start: u32, name: Sym) -> Option<u32> {
        let here = &self.modules[module as usize];
        let mut scope = start;
        loop {
            // The names of a class are not those of its methods.
            let is_class = matches!(here.scopes[scope as usize].kind, ScopeKind::Class { .. });
            if (scope == start || !is_class) && here.defs.contains_key(&(scope, name)) {
                return Some(scope);
            }
            if scope == 0 {
                return None;
            }
            scope = here.scopes[scope as usize].around;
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
        self.reduce(&mut out);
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
                            if libraries::is_listed(&path) || foreign::is_listed(&path) {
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
        self.own_attribute(module, of, name, out);
        if let Term::Library { path, .. } = of {
            if libraries::is_known(self.names.text(path)) {
                return;
            }
        }
        let first = self.firsts[self.modules[module as usize].place as usize];
        let on = match (of, owner(of, first)) {
            // Those of a class are looked up with what it is made from.
            (_, Some(On::Class(..))) => return,
            // It could be anything, so only what the same file does counts.
            (_, None) => return out.extend(self.set(On::Here(module), name).iter()),
            (Term::File(file), Some(on)) => (on, file),
            (_, Some(on)) => (on, module),
        };
        out.extend(self.set(on.0, name).iter());
        self.set_on_any(on.1, name, out);
    }

    /// What is set on something that isn't known, and could be this one.
    fn set_on_any(&mut self, module: u32, name: Sym, out: &mut Vec<Term>) {
        let first = self.firsts[self.modules[module as usize].place as usize];
        out.extend(self.set(On::Any(0), name).iter());
        out.extend(self.set(On::Any(first), name).iter());
    }

    fn own_attribute(&mut self, module: u32, of: Term, name: Sym, out: &mut Vec<Term>) {
        match of {
            Term::EnumText(text, _) if self.names.text(name) == "value" => {
                out.push(Term::Text(text))
            }
            Term::Library { path, from } => {
                let path = self.names.text(path);
                let is_there = libraries::can_have(path, self.names.text(name));
                if !is_there || path.len() + self.names.text(name).len() > MAX_PATH {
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
                let inner = self.folders.inner(there.place, name);
                match inner.and_then(|inner| self.files[inner as usize]) {
                    Some(inner) if there.is_package => out.push(Term::File(inner)),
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
        // In order, since not all of it may fit.
        let mut seen = BTreeSet::new();
        let mut open = false;
        let mut next = vec![(module, class, true)];
        while let Some((module, class, up)) = next.pop() {
            if !seen.insert((module, class)) || seen.len() > MAX_TERMS || self.steps == 0 {
                continue;
            }
            self.steps -= 1;
            let here = &self.modules[module as usize];
            if made && self.given.contains_key(&(module, class, name)) {
                out.extend(self.defined(module, class, name).iter());
            } else if let Some(values) = here.defs.get(&(class, name)) {
                let enumeration = self.enumerations.get(&(module, class)).copied();
                for value in values {
                    for term in self.terms(module, *value).iter() {
                        out.push(match term {
                            Term::Text(text) => match enumeration {
                                Some(is_text) => Term::EnumText(*text, is_text),
                                None => *term,
                            },
                            Term::Function { module, scope, .. } => {
                                let kind =
                                    &self.modules[*module as usize].scopes[*scope as usize].kind;
                                let bound = match kind {
                                    ScopeKind::Function {
                                        how: How::Static, ..
                                    } => false,
                                    ScopeKind::Function {
                                        how: How::Class, ..
                                    } => true,
                                    _ => made,
                                };
                                Term::Function {
                                    module: *module,
                                    scope: *scope,
                                    bound,
                                }
                            }
                            term => *term,
                        });
                    }
                }
            } else if up {
                let ScopeKind::Class { bases, .. } = &here.scopes[class as usize].kind else {
                    continue;
                };
                for base in bases {
                    for term in self.terms(module, *base).iter() {
                        match term {
                            Term::Class(module, class) => next.push((*module, *class, true)),
                            // `class Crypto(ctypes.CDLL)`
                            Term::Library { path, from: None } if made => {
                                let path = format!("{}()", self.names.text(*path));
                                let size = path.len() + self.names.text(name).len();
                                match foreign::is_library(&path) && size < MAX_PATH {
                                    true => {
                                        let path = format!("{path}.{}", self.names.text(name));
                                        let path = self.names.of(&path);
                                        out.push(Term::Library { path, from: None });
                                    }
                                    false => open = true,
                                }
                            }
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
        // Functions are mostly not what is set by a name that is made.
        if !out.iter().any(|term| matches!(term, Term::Function { .. })) {
            for class in &seen {
                for (module, value) in self.unnamed.get(class).cloned().unwrap_or_default() {
                    if self.is_full(&mut out) {
                        break;
                    }
                    out.extend(self.terms(module, value).iter());
                }
            }
        }
        for (module, class) in &seen {
            out.extend(self.set(On::Class(*module, *class), name).iter());
        }
        self.set_on_any(module, name, &mut out);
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
        let path = self.names.text(path).to_owned();
        if let Some(found) = self.near(module, level, &path) {
            return out.push(Term::File(found));
        }
        // A folder without a file of its own, or something that isn't here.
        if level as usize + path.len() > MAX_PATH {
            return out.push(Term::Open);
        }
        let path = format!("{}{path}", ".".repeat(level as usize));
        let path = self.names.of(&path);
        out.push(Term::Library { path, from: None });
    }

    /// The file by a path that begins at another one.
    fn near(&mut self, module: u32, level: u32, path: &str) -> Option<u32> {
        let here = &self.modules[module as usize];
        // `.` is the folder of the file, which for `__init__` is itself.
        let up = level as usize - usize::from(here.is_package);
        let depth = self.folders.depth(here.place) as usize;
        self.steps = self.steps.saturating_sub(up.min(depth) as u64);
        let mut folder = self.folders.up(here.place, up);
        for part in path.split('.').filter(|part| !part.is_empty()) {
            let part = self.names.of(part);
            folder = self.folders.inner(folder, part)?;
        }
        self.files[folder as usize]
    }

    /// Something by its whole path: of a file here, or of a library.
    fn outside(&mut self, module: u32, path: &str, out: &mut Vec<Term>) {
        if path.len() > MAX_PATH {
            return out.push(Term::Open);
        }
        if path.starts_with('.') {
            // Goes on in a folder that has no file of its own.
            let rest = path.trim_start_matches('.');
            let level = path.len() - rest.len();
            if let Some(found) = self.near(module, level as u32, rest) {
                return out.push(Term::File(found));
            }
        }
        let path = self.names.of(path);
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
        let path = self.names.text(path).to_owned();
        let is_of_python = libraries::is_of_python(&path);
        let is_library = libraries::is_known(&path) || libraries::is_basic(&path);
        let parts: Vec<_> = path.split('.').map(|part| self.names.of(part)).collect();
        let candidates = match parts[..] {
            [last] => self.alone.get(&last),
            [.., before, last] => self.index.get(&(last, before)),
            [] => None,
        };
        let candidates = candidates.cloned()?;
        let here = self.modules[module as usize].place;
        let folders = self.folders;
        let mut best: Option<(u32, u32, u32)> = None;
        for number in candidates.iter() {
            let there = &self.modules[*number as usize];
            let mut root = there.place;
            // The first folder of the path.
            let mut first = root;
            let is_same = folders.depth(root) as usize >= parts.len()
                && parts.iter().rev().all(|part| {
                    first = root;
                    root = folders.around(root);
                    folders.name(first) == *part
                });
            self.steps = self.steps.saturating_sub(parts.len() as u64);
            // A file of a package isn't found by its own name alone.
            if !is_same || self.files[root as usize].is_some() {
                continue;
            }
            let (common, steps) = folders.shared(here, root);
            self.steps = self.steps.saturating_sub(steps);
            if self.steps == 0 {
                break;
            }
            if is_of_python {
                if common < folders.depth(root) || !self.comes_first(here, *number, root, first) {
                    continue;
                }
            } else if is_library {
                // The library itself is what is meant, unless the program has a
                // file of that name where Python looks first.
                let is_inside = || {
                    let (common, _) = folders.shared(here, first);
                    common == folders.depth(first)
                };
                if common < folders.depth(root) || there.installed && !is_inside() {
                    continue;
                }
            }
            if best.is_none_or(|(known, ..)| common > known) {
                best = Some((common, *number, root));
            }
        }
        let (_, found, root) = best?;
        if is_of_python && !self.has_python(root) {
            self.unclear.insert((module, parts[0]));
        }
        Some(found)
    }

    /// Whether a file could be meant by a name that Python has a module for.
    /// Python looks in the folder of the program first, then in its own files,
    /// and last in what was installed.
    fn comes_first(&mut self, here: u32, number: u32, root: u32, first: u32) -> bool {
        let folders = self.folders;
        let name = self.names.text(folders.name(first)).to_owned();
        let name = name.as_str();
        // A folder without a file of its own comes last.
        if libraries::is_always_of_python(name) || self.files[first as usize].is_none() {
            return false;
        }
        if self.has_python(root) {
            // Of these, Python has a folder, and its files ask for each other.
            let (common, _) = folders.shared(here, first);
            return matches!(name, "asyncio" | "http" | "importlib" | "urllib" | "xmlrpc")
                && common == folders.depth(first);
        }
        !self.modules[number as usize].installed && !self.is_in_wheel(root)
    }

    /// Whether the folder has the files of Python itself. They never come in a
    /// package.
    fn has_python(&mut self, root: u32) -> bool {
        let folder = self.names.text(self.folders.name(root));
        if matches!(folder, "site-packages" | "dist-packages") || self.is_in_wheel(root) {
            return false;
        }
        ["os", "posixpath"].iter().all(|name| {
            let name = self.names.of(name);
            let file = self.folders.inner(root, name);
            file.is_some_and(|file| self.files[file as usize].is_some())
        })
    }

    /// Whether it is installed before it runs: a wheel is only a package.
    fn is_in_wheel(&mut self, mut folder: u32) -> bool {
        while folder != 0 {
            self.steps = self.steps.saturating_sub(1);
            let name = self.names.text(self.folders.name(folder));
            // The archive that it is in.
            if let Some(archive) = name.strip_suffix('!') {
                let kind = archive.rsplit_once('.').map(|(_, kind)| kind);
                return kind.is_some_and(|kind| kind.eq_ignore_ascii_case("whl"));
            }
            folder = self.folders.around(folder);
        }
        false
    }
}

/// Whether it has the names of files or modules, with what they stand for.
pub(super) fn is_table(path: &str) -> bool {
    matches!(
        path,
        "sys.modules" | "builtins.globals()" | "builtins.locals()" | "builtins.vars()"
    )
}

/// Whether it could be written as a name in a program.
fn is_name(text: &str) -> bool {
    !text.starts_with(|c: char| c.is_ascii_digit())
        && !text.is_empty()
        && text.chars().all(|c| c == '_' || c.is_alphanumeric())
}
