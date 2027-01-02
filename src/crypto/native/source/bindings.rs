//! The names visible at a use. A delimiter index lets declarations skip nested
//! initializers and lets a condition own its whole statement, including an else.
use super::{Budget, Kind, Kind::*, Token, MAX_SCOPES, STATEMENTS, STORAGE};
use std::collections::HashMap;

const OFF: u32 = 1 << 31;
const MAYBE: u32 = 1 << 30;
const INDEX: u32 = MAYBE - 1;
const CLIENTS: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Selector<'a> {
    Constant(&'a str),
    Literal(&'a str),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Value<'a> {
    Other,
    Unknown,
    Operation,
    Algorithm,
    Key,
    Provider,
    DefaultProvider,
    Selection(Selector<'a>, usize),
    Manager,
    ManagerPointer,
    UncertainManager,
}

#[derive(Clone, Copy)]
pub(super) struct Binding<'a> {
    pub(super) start: usize,
    pub(super) name: usize,
    pub(super) value: Value<'a>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Macro<'a> {
    CngConstant(&'a str),
    Undefined,
    Other,
}

struct Scope {
    end: usize,
    undo: usize,
    clients: usize,
    condition: Option<usize>,
    namespace: Option<usize>,
}

#[derive(Default)]
pub(super) struct Names<'a> {
    tokens: &'a [Token<'a>],
    // Both ends of a pair point at each other, plus one. The top two
    // bits distinguish inactive code and uncertain preprocessing.
    pairs: Vec<u32>,
    scopes: Vec<Scope>,
    current: HashMap<&'a str, Binding<'a>>,
    undo: Vec<(&'a str, Option<Binding<'a>>)>,
    macros: HashMap<&'a str, Macro<'a>>,
    pending: HashMap<usize, Binding<'a>>,
    head: bool,
    pub(super) clients: usize,
    pub(super) limited: bool,
    // Zero identifies the file. A reopened namespace has the same
    // parent and name, even after its first brace scope has expired.
    namespaces: HashMap<(usize, &'a str), usize>,
    botan: HashMap<usize, Binding<'a>>,
    pub(super) psa: bool,
    pub(super) bcrypt: bool,
    pub(super) ncrypt: bool,
    pub(super) qt: bool,
    pub(super) possible_psa: bool,
    pub(super) possible_cng: bool,
    possible_qt: bool,
}

impl<'a> Names<'a> {
    pub(super) fn new(tokens: &'a [Token<'a>], source: &str, budget: &Budget) -> Option<Self> {
        let needed = [
            "psa_key_derivation_setup",
            "BCryptOpenAlgorithmProvider",
            "NCryptCreatePersistedKey",
            "QNetworkAccessManager",
            "Botan",
        ]
        .iter()
        .any(|name| source.contains(name))
            || source.contains("EVP_") && source.contains("define");
        if !needed {
            return Some(Self::default());
        }
        budget.spend(tokens.len() * 4)?;
        let mut names = Self {
            tokens,
            head: true,
            pairs: vec![0; tokens.len()],
            ..Self::default()
        };
        let mut opens = Vec::new();
        let mut branches = Vec::new();
        let mut state = 0;
        let mut directive = false;
        for (i, token) in tokens.iter().enumerate() {
            names.pairs[i] = state;
            match token.kind {
                Directive(word) => {
                    directive = true;
                    // Keep track of whether any earlier arm already won.
                    // A skipped elif after a true if cannot enable its else.
                    let test = match (word, names.kind(i + 1), names.kind(i + 2)) {
                        ("if" | "elif", Number(0), End) => OFF,
                        ("if" | "elif", Number(1), End) | ("else", _, _) => 0,
                        _ => MAYBE,
                    };
                    let remaining = match test {
                        OFF => 0,
                        0 => OFF,
                        _ => MAYBE,
                    };
                    match word {
                        "if" | "ifdef" | "ifndef" => {
                            if branches.len() == MAX_SCOPES {
                                names.limited = true;
                                break;
                            }
                            branches.push((state, remaining));
                            state |= test;
                        }
                        "else" | "elif" | "elifdef" | "elifndef" => {
                            if let Some((outer, left)) = branches.last_mut() {
                                state = *outer | *left | test;
                                *left |= remaining;
                            }
                        }
                        "endif" => state = branches.pop().map_or(MAYBE, |(outer, _)| outer),
                        _ => {}
                    }
                }
                End => directive = false,
                _ if directive || state & OFF != 0 => {}
                Sign(open @ (b'(' | b'[' | b'{')) => {
                    if opens.len() == MAX_SCOPES {
                        names.limited = true;
                        break;
                    }
                    opens.push((i, open));
                }
                Sign(close @ (b')' | b']' | b'}')) => {
                    if let Some((start, open)) = opens.pop() {
                        if matches!((open, close), (b'(', b')') | (b'[', b']') | (b'{', b'}')) {
                            names.pairs[start] |= (i + 1) as u32;
                            names.pairs[i] |= (start + 1) as u32;
                        }
                    }
                }
                _ => {}
            }
        }
        Some(names)
    }

    fn kind(&self, at: usize) -> &'a Kind<'a> {
        self.tokens.get(at).map_or(&End, |t| &t.kind)
    }

    pub(super) fn pair(&self, at: usize) -> Option<usize> {
        ((self.pairs.get(at)? & INDEX) as usize).checked_sub(1)
    }

    pub(super) fn inactive(&self, at: usize) -> bool {
        self.pairs.get(at).is_some_and(|v| v & OFF != 0)
    }

    pub(super) fn uncertain(&self, at: usize) -> bool {
        self.limited || self.pairs.get(at).is_some_and(|v| v & MAYBE != 0)
    }

    pub(super) fn get(&self, name: &str) -> Option<Binding<'a>> {
        self.current.get(name).copied()
    }

    pub(super) fn replaced(&self, name: &str) -> bool {
        self.macros.contains_key(name)
    }

    // Only an exact object-like definition can supply an existing
    // standard selector. Check the replacement at the use, not the define.
    pub(super) fn cng_alias(&self, name: &str) -> Option<&'a str> {
        let Macro::CngConstant(target) = *self.macros.get(name)? else {
            return None;
        };
        (!self.current.contains_key(name) && !self.hidden(target)).then_some(target)
    }

    fn definition(&self, at: usize, name: &str, directive: &str) -> Macro<'a> {
        if self.uncertain(at) {
            return Macro::Other;
        }
        if directive == "undef" {
            return Macro::Undefined;
        }
        let (Word(target), End) = (self.kind(at + 2), self.kind(at + 3)) else {
            return Macro::Other;
        };
        if target.len() > 64
            || !target.starts_with("BCRYPT_")
            || !target.ends_with("_ALGORITHM")
            || matches!(*target, "BCRYPT_MLDSA_ALGORITHM" | "BCRYPT_MLKEM_ALGORITHM")
        {
            return Macro::Other;
        }
        let alias = Macro::CngConstant(target);
        match self.macros.get(name) {
            None | Some(Macro::Undefined) => alias,
            Some(old) if *old == alias => alias,
            _ => Macro::Other,
        }
    }

    pub(super) fn hidden(&self, name: &str) -> bool {
        self.replaced(name) || self.current.contains_key(name)
    }

    pub(super) fn include(&mut self, at: usize, path: &str) {
        if self.inactive(at) {
            return;
        }
        let mut clients = super::clients::Headers::default();
        clients.include(path);
        let qt = clients.qt;
        let psa = path == "psa/crypto.h";
        let bcrypt = path.eq_ignore_ascii_case("bcrypt.h");
        let ncrypt = path.eq_ignore_ascii_case("ncrypt.h");
        if self.uncertain(at) {
            self.possible_psa |= psa;
            self.possible_cng |= bcrypt || ncrypt;
            self.possible_qt |= qt;
        } else {
            self.psa |= psa;
            self.bcrypt |= bcrypt;
            self.ncrypt |= ncrypt;
            self.qt |= qt;
        }
    }

    fn push(&mut self, end: usize, condition: Option<usize>) {
        if self.scopes.len() == MAX_SCOPES {
            self.limited = true;
            return;
        }
        self.scopes.push(Scope {
            end: self.scopes.last().map_or(end, |outer| end.min(outer.end)),
            undo: self.undo.len(),
            clients: self.clients,
            condition,
            namespace: None,
        });
    }

    fn namespace(&self) -> Option<usize> {
        self.scopes.last().map_or(Some(0), |scope| scope.namespace)
    }

    pub(super) fn root_botan(&self) -> Option<Value<'a>> {
        self.botan.get(&0).map(|b| b.value)
    }

    fn open_brace(&mut self, at: usize, other_clients: usize, budget: &Budget) -> Option<()> {
        let parent = self.namespace();
        self.push(self.pair(at).unwrap_or(self.tokens.len()), None);
        if self.limited || at < 2 || self.kind(at - 2) != &Word("namespace") {
            return Some(());
        }
        let (Some(parent), &Word(name)) = (parent, self.kind(at - 1)) else {
            return Some(());
        };
        budget.spend(name.len() + 4)?;
        let next = self.namespaces.len() + 1;
        if next > MAX_SCOPES && !self.namespaces.contains_key(&(parent, name)) {
            self.limited = true;
            return Some(());
        }
        let id = *self.namespaces.entry((parent, name)).or_insert(next);
        self.scopes.last_mut()?.namespace = Some(id);
        if let Some(owner) = self.botan.get(&id).copied() {
            self.bind(owner, other_clients);
        }
        Some(())
    }

    // A name declared by an unbraced body dies before the alternate
    // branch or the condition of a do/while. A condition's own names stay.
    fn body(&mut self, start: usize, budget: &Budget) {
        self.head = true;
        if matches!(self.kind(start), Word(name) if !STATEMENTS.contains(name)) {
            if let Some(end) = self.after_statement(start, 0, budget) {
                self.push(end, None);
            }
        }
    }

    fn restore(&mut self, at: usize) {
        while self.scopes.last().is_some_and(|s| s.end <= at) {
            let scope = self.scopes.pop().unwrap();
            self.clients = scope.clients;
            for (name, old) in self.undo.drain(scope.undo..).rev() {
                if let Some(old) = old {
                    self.current.insert(name, old);
                } else {
                    self.current.remove(name);
                }
            }
        }
    }

    // An unbraced body may itself be an if/else, do/while or try/catch.
    fn after_statement(&self, mut at: usize, depth: usize, budget: &Budget) -> Option<usize> {
        budget.spend(4)?;
        if depth > 64 {
            return None;
        }
        match *self.kind(at) {
            Sign(b'{') => return Some(self.pair(at)? + 1),
            Word("if" | "for" | "while" | "switch" | "catch")
                if self.kind(at + 1) == &Sign(b'(') =>
            {
                let end = self.after_statement(self.pair(at + 1)? + 1, depth + 1, budget)?;
                return if self.kind(at) == &Word("if") && self.kind(end) == &Word("else") {
                    self.after_statement(end + 1, depth + 1, budget)
                } else {
                    Some(end)
                };
            }
            Word("do") => {
                let end = self.after_statement(at + 1, depth + 1, budget)?;
                return Some(self.pair(end + 1)? + 2);
            }
            Word("try") => {
                at = self.after_statement(at + 1, depth + 1, budget)?;
                while self.kind(at) == &Word("catch") {
                    at = self.after_statement(at, depth + 1, budget)?;
                }
                return Some(at);
            }
            _ => {}
        }
        while at < self.tokens.len() {
            budget.spend(1)?;
            match self.kind(at) {
                Sign(b';') => return Some(at + 1),
                Sign(b'(' | b'[' | b'{') => at = self.pair(at)?,
                Sign(b'}') => return None,
                _ => {}
            }
            at += 1;
        }
        None
    }

    // One forward cursor. A declaration takes effect at the declared name,
    // except for a range variable, which is hidden until after the range.
    pub(super) fn step(
        &mut self,
        at: usize,
        local: bool,
        other_clients: usize,
        budget: &Budget,
    ) -> Option<()> {
        if self.tokens.is_empty() || self.inactive(at) || self.limited {
            return Some(());
        }
        self.restore(at);
        let token = &self.tokens[at].kind;
        let start = self.head;
        self.head = false;
        match *token {
            Directive(word) => {
                self.head = start;
                if matches!(word, "define" | "undef") {
                    if let Word(name) = *self.kind(at + 1) {
                        budget.spend(name.len())?;
                        if self.macros.len() == MAX_SCOPES {
                            self.limited = true;
                        } else {
                            let definition = self.definition(at, name, word);
                            self.macros.insert(name, definition);
                        }
                    }
                }
            }
            Sign(b'{') => {
                self.open_brace(at, other_clients, budget)?;
                self.head = true;
            }
            Sign(b'}' | b';') => self.head = true,
            Word("else" | "do") => self.body(at + 1, budget),
            Sign(b':')
                if self.kind(at.wrapping_sub(1)) != &Sign(b':')
                    && self.kind(at + 1) != &Sign(b':') =>
            {
                self.head = true
            }
            Sign(b'(')
                if matches!(
                    self.kind(at.wrapping_sub(1)),
                    Word("if" | "for" | "while" | "switch" | "catch")
                ) =>
            {
                if let Some(close) = self.pair(at) {
                    let end = self.after_statement(at - 1, 0, budget);
                    match end {
                        Some(end) => self.push(end, Some(close)),
                        None => self.limited = true,
                    }
                    self.head = true;
                }
            }
            Sign(b')') if self.scopes.last().is_some_and(|s| s.condition == Some(at)) => {
                self.body(at + 1, budget)
            }
            Word(name) => {
                budget.spend(4 + name.len())?;
                if start && !STATEMENTS.contains(&name) {
                    self.declaration(at, self.tokens.len(), local, false, budget)?;
                }
                if !self.pending.contains_key(&at)
                    && self.current.contains_key(name)
                    && self.mutated(at, budget)?
                {
                    let opened = self.opened_provider(at, name, budget)?;
                    if let Some(binding) = self.current.get_mut(name) {
                        if !matches!(
                            binding.value,
                            Value::Manager | Value::ManagerPointer | Value::UncertainManager
                        ) {
                            binding.value = if opened {
                                Value::DefaultProvider
                            } else {
                                Value::Other
                            };
                        }
                    }
                }
            }
            _ => {}
        }
        if let Some(binding) = self.pending.remove(&at) {
            self.bind(binding, other_clients);
        }
        Some(())
    }

    fn bind(&mut self, mut binding: Binding<'a>, other_clients: usize) {
        if self.undo.len() == MAX_SCOPES {
            self.limited = true;
            return;
        }
        let Word(name) = self.tokens[binding.name].kind else {
            return;
        };
        // Copy a simple selector only once the preceding declarators have
        // taken effect. A later assignment cannot change this saved value.
        if let Value::Selection(Selector::Constant(choice), 0) = binding.value {
            binding.value = if choice == name || self.replaced(choice) {
                Value::Other
            } else if let Some(old) = self.get(choice) {
                binding.start = old.start;
                match old.value {
                    Value::Selection(value, depth) if depth < super::MAX_DEPTH => {
                        Value::Selection(value, depth + 1)
                    }
                    _ => Value::Other,
                }
            } else if choice.starts_with("BCRYPT_") && choice.ends_with("_ALGORITHM") {
                Value::Selection(Selector::Constant(choice), 1)
            } else {
                Value::Other
            };
        }
        if self.uncertain(binding.name) {
            binding.value = Value::Unknown;
        }
        if matches!(binding.value, Value::Manager | Value::ManagerPointer) {
            if self.clients + other_clients >= CLIENTS {
                binding.value = Value::UncertainManager;
            } else {
                self.clients += 1;
            }
        }
        if name == "Botan" {
            if let Some(namespace) = self.namespace() {
                self.botan.insert(namespace, binding);
            }
        }
        self.undo.push((name, self.current.insert(name, binding)));
    }

    // The provider passed to NCryptCreatePersistedKey has its own setup.
    // Only a direct, unconditional open with the default provider counts.
    fn opened_provider(&self, at: usize, name: &str, budget: &Budget) -> Option<bool> {
        if at < 3 || self.kind(at - 3) != &Word("NCryptOpenStorageProvider") {
            return Some(false);
        }
        budget.spend(self.scopes.len() + 12)?;
        Some(
            self.ncrypt
                && !self.uncertain(at)
                && !self.hidden("NCryptOpenStorageProvider")
                && !self.scopes.iter().any(|s| s.condition.is_some())
                && matches!(self.kind(at.wrapping_sub(4)), Sign(b';' | b'{'))
                && self.get(name).is_some_and(|b| b.value == Value::Provider)
                && self.kind(at - 2) == &Sign(b'(')
                && self.kind(at - 1) == &Sign(b'&')
                && self.kind(at + 1) == &Sign(b',')
                && (self.kind(at + 2) == &Number(0)
                    || matches!(self.kind(at+2), Word(null @ ("NULL" | "nullptr")) if !self.hidden(null)))
                && self.kind(at + 3) == &Sign(b',')
                && self.kind(at + 4) == &Number(0)
                && self.kind(at + 5) == &Sign(b')'),
        )
    }

    fn mutated(&self, at: usize, budget: &Budget) -> Option<bool> {
        if self.kind(at.wrapping_sub(1)) == &Sign(b'.')
            || matches!(
                (self.kind(at.wrapping_sub(2)), self.kind(at.wrapping_sub(1))),
                (Sign(b'-'), Sign(b'>')) | (Sign(b':'), Sign(b':'))
            )
        {
            return Some(false);
        }
        let mut start = at;
        let mut end = at + 1;
        while start > 0 && self.kind(start - 1) == &Sign(b'(') && self.pair(start - 1) == Some(end)
        {
            budget.spend(2)?;
            start -= 1;
            end += 1;
        }
        let before = |n| self.kind(start.wrapping_sub(n));
        if before(1) == &Sign(b'&') && before(2) != &Sign(b'&')
            || matches!(before(1), Sign(b'+' | b'-')) && before(1) == before(2)
        {
            return Some(true);
        }
        while self.kind(end) == &Sign(b'.') && matches!(self.kind(end + 1), Word(_)) {
            budget.spend(2)?;
            end += 2;
        }
        Some(match self.kind(end) {
            Sign(b'=') => self.kind(end + 1) != &Sign(b'='),
            Sign(b'+' | b'-') if self.kind(end) == self.kind(end + 1) => true,
            Sign(b'+' | b'-' | b'*' | b'/' | b'%' | b'|' | b'&' | b'^') => {
                self.kind(end + 1) == &Sign(b'=')
            }
            Sign(b'<' | b'>') => {
                self.kind(end + 1) == self.kind(end) && self.kind(end + 2) == &Sign(b'=')
            }
            _ => false,
        })
    }

    // Commas inside calls, initializers and array bounds do not declare a name.
    fn separator(&self, mut at: usize, end: usize, budget: &Budget) -> Option<usize> {
        while at < end {
            budget.spend(1)?;
            match self.kind(at) {
                Sign(b',' | b';' | b'}' | b')') | Directive(_) => break,
                Sign(b':') if self.kind(at + 1) != &Sign(b':') => break,
                Sign(b':') => at += 1,
                Sign(b'(' | b'[' | b'{') => at = self.pair(at).unwrap_or(end),
                _ => {}
            }
            at += 1;
        }
        Some(at.min(end))
    }

    pub(super) fn parameters(
        &mut self,
        head: usize,
        body: usize,
        other_clients: usize,
        budget: &Budget,
    ) -> Option<()> {
        if self.tokens.is_empty() || self.inactive(body) || self.limited {
            return Some(());
        }
        budget.spend(body - head)?;
        let Some(close) = (head..body).rev().find(|i| self.kind(*i) == &Sign(b')')) else {
            return Some(());
        };
        let Some(open) = self.pair(close) else {
            return Some(());
        };
        let mut at = open + 1;
        while at < close {
            let end = self.separator(at, close, budget)?;
            self.declaration(at, end, true, true, budget)?;
            for i in at..end {
                if let Some(binding) = self.pending.remove(&i) {
                    self.bind(binding, other_clients);
                }
            }
            at = end + 1;
        }
        Some(())
    }

    fn declaration(
        &mut self,
        start: usize,
        end: usize,
        local: bool,
        parameter: bool,
        budget: &Budget,
    ) -> Option<()> {
        let mut at = start;
        while matches!(self.kind(at), Word(name) if STORAGE.contains(name) || matches!(*name, "volatile" | "register" | "signed" | "unsigned"))
        {
            at += 1;
        }
        let Word(ty) = *self.kind(at) else {
            return Some(());
        };
        if ty == "using" && self.kind(at + 2) != &Sign(b'=') {
            let mut owner = at + 1;
            while matches!(self.kind(owner), Word(_))
                && self.kind(owner + 1) == &Sign(b':')
                && self.kind(owner + 2) == &Sign(b':')
            {
                budget.spend(3)?;
                owner += 3;
            }
            if owner > at + 1
                && self.kind(owner) == &Word("QNetworkAccessManager")
                && self.kind(owner + 1) == &Sign(b';')
            {
                self.pending.insert(
                    owner,
                    Binding {
                        start,
                        name: owner,
                        value: Value::Other,
                    },
                );
            }
            return Some(());
        }
        let origin = at;
        at += 1;
        if matches!(ty, "struct" | "union" | "enum" | "class" | "namespace") {
            // A C tag is in a different name space. A C++ class or namespace
            // can, however, hide the library's owner.
            if matches!(self.kind(at), Word("Botan" | "QNetworkAccessManager"))
                && matches!(self.kind(at + 1), Sign(b'{' | b'=' | b';' | b':'))
            {
                self.pending.insert(
                    at,
                    Binding {
                        start,
                        name: at,
                        value: Value::Other,
                    },
                );
            }
            if ty == "namespace" || !matches!(self.kind(at), Word(_)) {
                return Some(());
            }
            at += 1;
        }
        while self.kind(at) == &Sign(b':')
            && self.kind(at + 1) == &Sign(b':')
            && matches!(self.kind(at + 2), Word(_))
        {
            at += 3;
        }
        let own_type = at == origin + 1 && !self.hidden(ty) && self.kind(start) != &Word("typedef");
        while at < end {
            budget.spend(8)?;
            let grouped = self.kind(at) == &Sign(b'(');
            at += usize::from(grouped);
            let mut pointers = 0;
            while let Sign(b'*' | b'&') | Word("const" | "volatile" | "restrict") = self.kind(at) {
                pointers += usize::from(self.kind(at) == &Sign(b'*'));
                at += 1;
            }
            let Word(name) = *self.kind(at) else { break };
            let id = at;
            at += 1;
            if grouped {
                if pointers == 0
                    && self.kind(at + 1) == &Sign(b';')
                    && !matches!(
                        name,
                        "psa_key_derivation_setup"
                            | "BCryptOpenAlgorithmProvider"
                            | "NCryptCreatePersistedKey"
                            | "EVP_get_digestbyname"
                            | "EVP_get_cipherbyname"
                            | "EVP_MD_fetch"
                            | "EVP_CIPHER_fetch"
                    )
                {
                    break;
                }
                if self.kind(at) != &Sign(b')')
                    || pointers == 0
                        && !matches!(self.kind(at + 1), Sign(b'=' | b';' | b'(' | b','))
                {
                    break;
                }
                at += 1;
            }
            if !matches!(
                self.kind(at),
                Sign(b';' | b',' | b'=' | b'(' | b'{' | b'[' | b')' | b':')
            ) {
                break;
            }
            // A function declaration or definition has no following
            // declarator in its body. Parameters are installed at its brace.
            let function = self.kind(at) == &Sign(b'(') && !parameter && !local;
            let stop = if function {
                at
            } else {
                self.separator(at, end, budget)?
            };
            let init = (stop == at + 2 && self.kind(at) == &Sign(b'=')).then(|| self.kind(at + 1));
            let bare = local && !parameter && own_type && pointers == 0 && !grouped;
            let zero = stop == at || matches!(init, Some(Number(0) | Word("NULL" | "nullptr")));
            let value = match ty {
                "psa_key_derivation_operation_t"
                    if bare
                        && !self.hidden("PSA_KEY_DERIVATION_OPERATION_INIT")
                        && init == Some(&Word("PSA_KEY_DERIVATION_OPERATION_INIT")) =>
                {
                    Value::Operation
                }
                "BCRYPT_ALG_HANDLE" if bare && zero => Value::Algorithm,
                "NCRYPT_KEY_HANDLE" if bare && zero => Value::Key,
                "NCRYPT_PROV_HANDLE" if bare && zero => Value::Provider,
                "QNetworkAccessManager" if own_type && (self.qt || self.possible_qt) => {
                    if !local || !self.qt || self.kind(at) == &Sign(b'[') || pointers > 1 {
                        Value::UncertainManager
                    } else if pointers == 1 {
                        Value::ManagerPointer
                    } else {
                        Value::Manager
                    }
                }
                _ if local && !parameter => match init {
                    Some(Word(choice)) => Value::Selection(Selector::Constant(choice), 0),
                    Some(Text(choice)) if choice.len() <= 64 => {
                        Value::Selection(Selector::Literal(choice), 1)
                    }
                    _ => Value::Other,
                },
                _ => Value::Other,
            };
            let visible = if self.kind(stop) == &Sign(b':') {
                self.scopes.last().and_then(|s| s.condition).unwrap_or(id)
            } else {
                id
            };
            if self.pending.len() == MAX_SCOPES {
                self.limited = true;
                break;
            }
            self.pending.insert(
                visible,
                Binding {
                    start,
                    name: id,
                    value,
                },
            );
            if stop >= end || function || self.kind(stop) != &Sign(b',') {
                break;
            }
            at = stop + 1;
        }
        Some(())
    }
}
