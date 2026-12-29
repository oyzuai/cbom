//! What a program changes where it isn't made: attributes that are set from
//! outside of a class, and lists and dictionaries that get something later on.

use super::{
    commands::{self, is_environment},
    flow::{Program, Term, Terms, MAX_TERMS},
    libraries,
    module::{Asks, At, Node},
    parser::Pass,
    Sym,
};
use std::{
    collections::{HashMap, HashSet},
    rc::Rc,
};

/// What a value is set on.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum On {
    /// A class or an object of it.
    Class(u32, u32),
    Function(u32, u32),
    File(u32),
    /// An object of a library, in the package of this folder.
    Library(Sym, u32),
    /// Something that isn't known: of the package in this folder, or of any.
    Any(u32),
    /// Anything, by the code of this file.
    Here(u32),
}

/// A list or dictionary with what is put into it after it is made.
pub(super) struct Whole {
    pub parts: Vec<(u32, At)>,
    pub is_all: bool,
}

impl Program<'_> {
    /// What is set on objects, by the name it gets.
    pub(super) fn sets(&mut self) {
        let modules = self.modules;
        let mut all: HashMap<_, Vec<_>> = HashMap::new();
        for (number, module) in modules.iter().enumerate() {
            let number = number as u32;
            // The program's own code can have an object of any class.
            let first = self.firsts[module.place as usize];
            let any = On::Any(if module.installed { first } else { 0 });
            for set in &module.sets {
                let Some(name) = set.name else {
                    continue;
                };
                let value = (number, set.value);
                all.entry((On::Here(number), name)).or_default().push(value);
                if set.own {
                    continue;
                }
                let objects = self.terms(number, set.object);
                let mut on: Vec<_> = objects
                    .iter()
                    .filter_map(|term| owner(*term, first))
                    .collect();
                if on.len() < objects.len() || on.is_empty() {
                    on.push(any);
                }
                for on in on {
                    all.entry((on, name)).or_default().push(value);
                }
                self.held += objects.len() * 8;
            }
        }
        self.set = all;
    }

    /// Everything that is set there by the name.
    pub(super) fn set(&mut self, on: On, name: Sym) -> Terms {
        let Some(values) = self.set.get(&(on, name)) else {
            return Rc::default();
        };
        if let Some(known) = self.set_known.get(&(on, name)) {
            return known.clone();
        }
        let before = std::mem::replace(&mut self.low, u32::MAX);
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for (module, value) in values.clone() {
            let terms = self.terms(module, value);
            out.extend(terms.iter().filter(|term| seen.insert(**term)));
            if out.len() > MAX_TERMS || self.is_full(&mut out) {
                out.push(Term::Open);
                break;
            }
        }
        let out = self.hold(out);
        if self.low == u32::MAX {
            self.set_known.insert((on, name), out.clone());
        }
        self.low = self.low.min(before);
        out
    }

    /// Finds who changes which list, dictionary or class where it isn't made.
    pub(super) fn changes(&mut self) {
        let modules = self.modules;
        let mut more: HashMap<_, Vec<_>> = HashMap::new();
        let mut added: HashMap<_, Vec<_>> = HashMap::new();
        let mut unnamed: HashMap<_, Vec<_>> = HashMap::new();
        let mut changed = Vec::new();
        for (number, module) in modules.iter().enumerate() {
            let number = number as u32;
            for set in module.sets.iter().filter(|set| set.name.is_none()) {
                for term in self.terms(number, set.object).iter() {
                    if let Term::Class(module, class) | Term::Made(module, class) = term {
                        let all = unnamed.entry((*module, *class)).or_default();
                        all.push((number, set.value));
                    }
                }
            }
            for put in &module.puts {
                for term in self.terms(number, put.into).iter() {
                    let into = match term {
                        Term::Many(module, at) => (*module, *at),
                        Term::Library { path, .. }
                            if matches!(
                                self.names.text(*path),
                                "sys.modules"
                                    | "builtins.globals()"
                                    | "builtins.locals()"
                                    | "builtins.vars()"
                            ) =>
                        {
                            self.made.insert((number, put.line));
                            continue;
                        }
                        Term::Library { path, from } if is_environment(self.names.text(*path)) => {
                            let all = added.entry((*path, *from)).or_default();
                            all.push((number, put.more));
                            self.held += 16;
                            continue;
                        }
                        _ => continue,
                    };
                    let values = self.terms(number, put.more);
                    if values.is_empty() {
                        changed.push(into);
                    }
                    for value in values.iter() {
                        match value {
                            Term::Many(module, at) if (*module, *at) != into => {
                                more.entry(into).or_default().push((*module, *at));
                            }
                            Term::Many(..) => {}
                            _ => changed.push(into),
                        }
                    }
                    self.steps = self.steps.saturating_sub(values.len() as u64 / 32);
                    self.held += values.len() * 8;
                }
            }
            for call in &module.calls {
                if call.args.is_empty() || self.is_harmless(number, call) {
                    continue;
                }
                for (pass, value) in &call.args {
                    if !matches!(pass, Pass::Spread | Pass::Keywords) {
                        changed.extend(self.lists(number, *value));
                    }
                }
            }
        }
        // What is in one of these can be changed too.
        let mut all = HashSet::new();
        while let Some((module, at)) = changed.pop() {
            if self.steps == 0 || !all.insert((module, at)) {
                continue;
            }
            let here = &modules[module as usize];
            if let Node::List(from, count) | Node::Dict(from, count) = here.nodes[at as usize] {
                for one in here.part(from, count) {
                    changed.extend(self.lists(module, *one));
                }
            }
        }
        (self.more, self.unnamed, self.changed) = (more, unnamed, all);
        self.added = added;
    }

    fn lists(&mut self, module: u32, at: At) -> Vec<(u32, At)> {
        self.steps = self.steps.saturating_sub(1);
        let node = self.modules[module as usize].nodes[at as usize];
        if matches!(
            node,
            Node::Text(_) | Node::Int(_) | Node::Bytes(..) | Node::Bool(_) | Node::Nothing
        ) {
            return Vec::new();
        }
        let terms = self.terms(module, at);
        let lists = terms.iter().filter_map(|term| match term {
            Term::Many(module, at) => Some((*module, *at)),
            _ => None,
        });
        lists.collect()
    }

    /// Whether what is called is known, or known not to change what it is given.
    fn is_harmless(&mut self, module: u32, call: &Asks) -> bool {
        const LIBRARIES: [&str; 19] = [
            "argparse",
            "collections",
            "copy",
            "dataclasses",
            "enum",
            "inspect",
            "itertools",
            "json",
            "logging",
            "operator",
            "pprint",
            "re",
            "shlex",
            "string",
            "struct",
            "textwrap",
            "types",
            "typing",
            "warnings",
        ];
        let functions = self.terms(module, call.function);
        let is_harmless = |term: &Term| match term {
            Term::Function { module, .. } | Term::Class(module, _) => {
                !self.modules[*module as usize].light
            }
            Term::Library { path, .. } => {
                let path = self.names.text(*path);
                let root = path.split(['.', '(']).next().unwrap_or(path);
                if root == "builtins" {
                    !path.contains("()")
                } else {
                    LIBRARIES.contains(&root)
                        || libraries::is_known(path)
                        || commands::starts(path).is_some()
                }
            }
            _ => false,
        };
        if !functions.is_empty() && functions.iter().all(is_harmless) {
            return true;
        }
        // `", ".join(names)`, or something of a list.
        let Node::Attr(object, _) = self.modules[module as usize].nodes[call.function as usize]
        else {
            return false;
        };
        let objects = self.terms(module, object);
        let is_plain =
            |term: &Term| matches!(term, Term::Text(_) | Term::Bytes(..) | Term::Many(..));
        !objects.is_empty() && objects.iter().all(is_plain)
    }

    /// The list or dictionary with everything that is put into it later, and
    /// whether that is all.
    pub(super) fn whole(&mut self, module: u32, at: At) -> Rc<Whole> {
        let key = (module, at);
        if let Some(known) = self.wholes.get(&key) {
            return known.clone();
        }
        let mut whole = Whole {
            parts: vec![key],
            is_all: !self.changed.contains(&key),
        };
        let mut seen = HashSet::from([key]);
        let mut next = 0;
        while next < whole.parts.len() {
            let part = whole.parts[next];
            next += 1;
            whole.is_all &= !self.changed.contains(&part);
            for one in self.more.get(&part).into_iter().flatten() {
                self.steps = self.steps.saturating_sub(1);
                if seen.insert(*one) {
                    whole.parts.push(*one);
                }
            }
            if whole.parts.len() > 8 * MAX_TERMS || self.steps == 0 {
                whole.is_all = false;
                whole.parts.truncate(8 * MAX_TERMS);
                break;
            }
        }
        self.held += 64 + whole.parts.len() * 8;
        let whole = Rc::new(whole);
        self.wholes.insert(key, whole.clone());
        whole
    }
}

/// What attributes can be set on, and None for what isn't known.
pub(super) fn owner(term: Term, first: u32) -> Option<On> {
    match term {
        Term::Class(module, class) | Term::Made(module, class) => Some(On::Class(module, class)),
        Term::File(file) => Some(On::File(file)),
        Term::Function { module, scope, .. } => Some(On::Function(module, scope)),
        Term::Library { path, .. } => Some(On::Library(path, first)),
        _ => None,
    }
}
