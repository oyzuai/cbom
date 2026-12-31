//! What a file of Dart or Swift declares, and what the names in it stand for.
//! A name has every value that the file gives it somewhere, and is *open* when
//! it can have another one.

use super::{
    code::{Code, Kind, Token},
    Language,
};
use crate::Budget;
use std::collections::{BTreeSet, HashMap, HashSet};

pub(super) const NONE: u32 = u32::MAX;
/// How far names that stand for others are followed.
const MAX_DEPTH: usize = 20;
/// Of values that one name can have.
const MAX_VALUES: usize = 64;
/// No name of an algorithm is longer.
const MAX_TEXT: usize = 128;
/// Of the words between `<` and `>`.
const MAX_TYPES: u32 = 64;

/// A class or function, and the tokens it is made of.
struct Scope<'a> {
    name: &'a str,
    is_class: bool,
    /// What it takes, between the brackets.
    takes: (u32, u32),
    start: u32,
    body: (u32, u32),
    /// The body is only what it gives back.
    is_value: bool,
    is_private: bool,
    /// More of a class that has its name elsewhere.
    is_more: bool,
    /// Between `#if` and `#endif` of Swift.
    is_conditional: bool,
    parent: u32,
}

#[derive(Clone, Copy)]
enum Source {
    Value(u32, u32),
    /// Which function, and which of what that takes.
    Given(u32, u32),
    Open,
}

/// Where the values of an expression are written.
#[derive(Default)]
pub(super) struct Values {
    pub places: Vec<(u32, u32)>,
    pub open: bool,
    /// Expressions that were followed, which can lead back to themselves.
    seen: HashSet<(u32, u32)>,
}

#[derive(Default)]
pub(super) struct Texts {
    pub known: BTreeSet<String>,
    /// Constants that this file has from another.
    pub others: BTreeSet<String>,
    pub open: bool,
}

/// One part of `AES.GCM.seal(text)`.
#[derive(Clone)]
pub(super) struct Link<'a> {
    pub name: &'a str,
    /// Between `<` and `>`.
    pub types: Option<(u32, u32)>,
    /// The bracket before what it is given.
    pub given: Option<u32>,
}

pub(super) struct Outline<'a> {
    text: &'a str,
    code: &'a Code,
    pub language: Language,
    pub budget: &'a Budget,
    scopes: Vec<Scope<'a>>,
    /// The innermost one of each token.
    scope_of: Vec<u32>,
    names: HashMap<(u32, &'a str), Vec<Source>>,
    /// What is set on something: `this.name = "MD5"`.
    members: HashMap<&'a str, Vec<Source>>,
    calls: HashMap<&'a str, Vec<u32>>,
    /// What is called on each name.
    methods: HashMap<&'a str, BTreeSet<&'a str>>,
    /// How many things have the same name.
    counts: HashMap<&'a str, u32>,
    /// Where a variable of a block can be used, by the function that it is in.
    blocks: HashMap<(u32, &'a str), Vec<(u32, u32)>>,
    /// What is declared in a scope besides variables, and whether it surely takes
    /// the place of what a library calls so.
    kinds: HashMap<(u32, &'a str), bool>,
    /// Variables that all files of a module of Swift have.
    shared: HashSet<&'a str>,
    /// Where the types are written that have another name here.
    aliases: HashMap<&'a str, Vec<u32>>,
    /// Other files are one with this one, in Dart.
    has_parts: bool,
}

/// Words before a bracket that are no function.
pub(super) const CONTROL: &[&str] = &[
    "assert", "await", "case", "catch", "do", "else", "for", "guard", "if", "in", "is", "return",
    "switch", "throw", "try", "when", "where", "while", "yield",
];

/// The same for the same word. Others can have it too, but few do.
pub(super) fn number_of_word(word: &str) -> u32 {
    let add = |number: u32, byte: u8| (number ^ u32::from(byte)).wrapping_mul(0x0100_0193);
    word.bytes().fold(0x811c_9dc5, add)
}

/// How many files have each word.
pub(super) fn count_words<'a>(files: impl Iterator<Item = &'a Vec<u32>>) -> HashMap<u32, u32> {
    let mut all = HashMap::new();
    for word in files.flatten() {
        *all.entry(*word).or_default() += 1;
    }
    all
}

impl<'a> Outline<'a> {
    /// `None` when that takes too much work.
    pub fn new(
        text: &'a str,
        code: &'a Code,
        language: Language,
        budget: &'a Budget,
    ) -> Option<Self> {
        let mut outline = Self {
            text,
            code,
            language,
            budget,
            scopes: Vec::new(),
            scope_of: Vec::new(),
            names: HashMap::new(),
            members: HashMap::new(),
            calls: HashMap::new(),
            methods: HashMap::new(),
            counts: HashMap::new(),
            blocks: HashMap::new(),
            kinds: HashMap::new(),
            shared: HashSet::new(),
            aliases: HashMap::new(),
            has_parts: false,
        };
        let mut conditions = 0_usize;
        for index in 0..outline.count() {
            budget.spend(4)?;
            if outline.kind(index) == Some(Kind::Word) {
                match outline.word(index) {
                    "#if" => conditions += 1,
                    "#endif" => conditions = conditions.saturating_sub(1),
                    _ => {}
                }
                if let Some(name) = outline.alias_of(index)? {
                    budget.spend(name.len() / 8)?;
                    outline.aliases.entry(name).or_default().push(index);
                }
                let mut scope = match language {
                    Language::Dart => outline.dart_scope(index)?,
                    Language::Swift => outline.swift_scope(index)?,
                };
                if let Some(scope) = &mut scope {
                    scope.is_conditional = conditions > 0;
                }
                outline.scopes.extend(scope);
                if outline.is(index + 1, "(") {
                    let name = outline.word(index);
                    outline.calls.entry(name).or_default().push(index);
                }
                let mut at = index + 1;
                while matches!(outline.word(at), "!" | "?") && at < index + 3 {
                    at += 1;
                }
                if matches!(outline.word(at), "." | "?." | "..") && outline.is_word(at + 1) {
                    let (name, method) = (outline.word(index), outline.word(at + 1));
                    budget.spend(name.len() / 8)?;
                    outline.methods.entry(name).or_default().insert(method);
                }
            }
        }
        outline.nest();
        for scope in 0..outline.scopes.len() as u32 {
            outline.takes(scope)?;
        }
        let first = outline.first()?;
        budget.spend(first as usize)?;
        outline.has_parts =
            language == Language::Dart && (0..first).any(|at| outline.is(at, "part"));
        let mut blocks: Vec<u32> = Vec::new();
        for index in first..outline.count() {
            budget.spend(4)?;
            while blocks
                .last()
                .is_some_and(|open| outline.other(*open) <= index)
            {
                blocks.pop();
            }
            if outline.is_open(index) && outline.word(index) == "{" {
                blocks.push(index);
            }
            outline.set(index, blocks.last().copied())?;
        }
        let names: Vec<_> = outline.names.keys().map(|(_, name)| *name).collect();
        for name in names {
            *outline.counts.entry(name).or_default() += 1;
        }
        Some(outline)
    }

    /// Where the imports of Dart end, which can only be at the top.
    pub fn first(&self) -> Option<u32> {
        let mut at = 0;
        if self.language == Language::Swift {
            return Some(at);
        }
        loop {
            self.budget.spend(8)?;
            if self.is(at, "@") {
                // `@TestOn('vm') library;`
                at = self.chain(at + 1)?.1.max(at + 1);
            }
            if !matches!(self.word(at), "import" | "export" | "part" | "library") {
                break;
            }
            while at < self.count() && !self.is(at, ";") {
                self.budget.spend(4)?;
                at += 1;
            }
            at += 1;
        }
        Some(at)
    }

    pub fn count(&self) -> u32 {
        self.code.tokens.len() as u32
    }

    fn token(&self, index: u32) -> Option<&Token> {
        self.code.tokens.get(index as usize)
    }

    pub fn kind(&self, index: u32) -> Option<Kind> {
        self.token(index).map(|token| token.kind)
    }

    pub fn line(&self, index: u32) -> u32 {
        self.token(index).map_or(0, |token| token.line)
    }

    /// What is written there; nothing outside of the file.
    pub fn word(&self, index: u32) -> &'a str {
        let range = |token: &Token| self.text.get(token.start as usize..token.end as usize);
        self.token(index).and_then(range).unwrap_or("")
    }

    /// The word or sign that is there, or nothing if it is a text, the name of a
    /// member, or a name between backticks.
    pub fn keyword(&self, index: u32) -> &'a str {
        let Some(token) = self.token(index).filter(|it| it.kind != Kind::Text) else {
            return "";
        };
        let start = token.start as usize;
        let is_quoted = start > 0 && self.text.as_bytes()[start - 1] == b'`';
        match is_quoted || self.before(index) == "." && token.kind == Kind::Word {
            true => "",
            false => self.word(index),
        }
    }

    /// Whether this sign or word is there, and not a text that says the same.
    pub fn is(&self, index: u32, word: &str) -> bool {
        self.word(index) == word && self.kind(index) != Some(Kind::Text)
    }

    fn before(&self, index: u32) -> &'a str {
        index.checked_sub(1).map_or("", |index| self.word(index))
    }

    fn is_word(&self, index: u32) -> bool {
        self.kind(index) == Some(Kind::Word)
    }

    fn is_open(&self, index: u32) -> bool {
        matches!(
            self.kind(index),
            Some(Kind::Open | Kind::Pieces | Kind::Hole)
        ) && self.other(index) > index
    }

    fn is_close(&self, index: u32) -> bool {
        matches!(
            self.kind(index),
            Some(Kind::Close | Kind::Pieces | Kind::Hole)
        ) && self.other(index) < index
    }

    pub fn other(&self, index: u32) -> u32 {
        self.token(index).map_or(NONE, |token| token.other)
    }

    /// Where the next thing beside this one is.
    pub fn next(&self, index: u32) -> u32 {
        match self.is_open(index) {
            true => self.other(index) + 1,
            false => index + 1,
        }
    }

    /// Whether nothing is between this and what is before it: `CFError?`.
    pub fn is_joined(&self, index: u32) -> bool {
        let before = index.checked_sub(1).and_then(|index| self.token(index));
        before.is_some_and(|before| self.token(index).is_some_and(|it| it.start == before.end))
    }

    fn is_new_line(&self, index: u32) -> bool {
        index > 0 && self.line(index) > self.line(index - 1)
    }

    /// Whether this is a name by itself, and not a part of something.
    pub fn is_free(&self, index: u32) -> bool {
        self.is_word(index) && !matches!(self.before(index), "." | "?." | "..")
    }

    /// The first of these signs beside this place, before a `;` or the end of
    /// what is around.
    fn find(&self, mut index: u32, signs: &[&str]) -> Option<u32> {
        while index < self.count() && !self.is_close(index) {
            self.budget.spend(2)?;
            let word = self.word(index);
            if self.kind(index) != Some(Kind::Text) {
                if signs.contains(&word) {
                    return Some(index);
                }
                if word == ";" {
                    return None;
                }
            }
            index = self.next(index);
        }
        None
    }

    fn dart_scope(&self, index: u32) -> Option<Option<Scope<'a>>> {
        let word = self.word(index);
        let scope = |name, is_class, takes, body, is_value| Scope {
            name,
            is_class,
            takes,
            start: index,
            body,
            is_value,
            is_private: str::starts_with(name, '_'),
            is_more: word == "extension",
            is_conditional: false,
            parent: NONE,
        };
        let before = self.before(index);
        if matches!(word, "class" | "mixin" | "enum" | "extension")
            && before != "."
            && self.is_word(index + 1)
        {
            let mut name = index + 1;
            while matches!(self.word(name), "class" | "type" | "const") {
                name += 1;
            }
            let open = self.find(name, &["{"]);
            self.budget.spend(1)?;
            // Without a name it is called by what it extends.
            let name = match self.word(name) {
                "on" => self.word(name + 1),
                name => name,
            };
            return Some(open.map(|open| scope(name, true, (0, 0), self.inside(open), false)));
        }
        if CONTROL.contains(&word)
            || matches!(before, "?." | ".." | "new" | "const" | "=" | "return")
        {
            return Some(None);
        }
        let takes = match self.is(index + 1, "(") {
            true => Some(self.inside(index + 1)),
            // `String get name => "MD5";`
            false if before == "get" => None,
            false => return Some(None),
        };
        let mut at = takes.map_or(index + 1, |(_, end)| end + 1);
        if matches!(self.word(at), "async" | "sync") {
            at += 1;
            if self.is(at, "*") {
                at += 1;
            }
        }
        // `Auth(this.name) : super() {`
        let is_making = self.is(at, ":") && takes.is_some() && self.is_statement(index);
        if is_making {
            match self.find(at, &["{", ";"]) {
                Some(open) => at = open,
                None => {
                    self.budget.spend(1)?;
                    // It has no code, and still takes something.
                    return Some(takes.map(|takes| scope(word, false, takes, takes, false)));
                }
            }
        }
        let takes = takes.unwrap_or((at, at));
        if self.is(at, "{") {
            return Some(Some(scope(word, false, takes, self.inside(at), false)));
        }
        if self.is(at, "=>") {
            let body = (at + 1, self.value_end(at + 1)?);
            return Some(Some(scope(word, false, takes, body, true)));
        }
        // `const Auth({this.name = "MD5"});`
        let is_making =
            self.is(at, ";") && (takes.0..takes.1).take(200).any(|at| self.is(at, "this"));
        Some(is_making.then(|| scope(word, false, takes, takes, false)))
    }

    /// Whether a name stands where a class declares its things.
    fn is_statement(&self, index: u32) -> bool {
        let mut at = index;
        // `const Auth.empty()`
        while at > 0 && (self.is_word(at - 1) || self.is(at - 1, ".")) && index - at < 8 {
            at -= 1;
        }
        at == 0 || matches!(self.before(at), "{" | "}" | ";")
    }

    fn swift_scope(&self, index: u32) -> Option<Option<Scope<'a>>> {
        let word = self.word(index);
        let before = self.before(index);
        // `import struct CryptoKit.SHA256` declares nothing.
        if matches!(before, "." | "import") {
            return Some(None);
        }
        let is_private = (index.saturating_sub(4)..index).any(|at| {
            matches!(self.word(at), "private" | "fileprivate") && !self.is_after(at, index)
        });
        let scope = |name, is_class, takes, body, is_value| Scope {
            name,
            is_class,
            takes,
            start: index,
            body,
            is_value,
            is_private,
            is_more: word == "extension",
            is_conditional: false,
            parent: NONE,
        };
        match word {
            "class" | "struct" | "enum" | "actor" | "protocol" | "extension"
                if self.is_word(index + 1)
                    && !matches!(self.word(index + 1), "func" | "var" | "let" | "subscript") =>
            {
                let open = self.find(index + 1, &["{"]);
                self.budget.spend(1)?;
                let mut name = index + 1;
                // `extension Shop.Auth`
                while self.is(name + 1, ".") && self.is_word(name + 2) {
                    self.budget.spend(1)?;
                    name += 2;
                }
                let name = self.word(name);
                Some(open.map(|open| scope(name, true, (0, 0), self.inside(open), false)))
            }
            "func" | "init" | "subscript" | "deinit" => {
                let (name, mut at) = match word {
                    "func" => (self.word(index + 1), index + 2),
                    _ => (word, index + 1),
                };
                // `init?`, `func seal<Text: Data>`
                if matches!(self.word(at), "?" | "!") {
                    at += 1;
                }
                if self.is(at, "<") {
                    at = self.types_end(at)?.unwrap_or(at);
                }
                let takes = match self.is(at, "(") {
                    true => self.inside(at),
                    false if word == "deinit" => (at, at),
                    false => return Some(None),
                };
                at = if word == "deinit" { at } else { takes.1 + 1 };
                // Up to the body, if it has one.
                while at < self.count() && !self.is(at, "{") {
                    self.budget.spend(1)?;
                    let is_next = self.is_close(at)
                        || matches!(
                            self.word(at),
                            ";" | "func" | "var" | "let" | "init" | "case" | "@" | "static"
                        );
                    if is_next {
                        return Some(Some(scope(name, false, takes, takes, false)));
                    }
                    at = self.next(at);
                }
                let body = if at < self.count() {
                    self.inside(at)
                } else {
                    takes
                };
                Some(Some(scope(name, false, takes, body, false)))
            }
            // `var name: String { "MD5" }`
            "var" if self.is_word(index + 1) && self.is(index + 2, ":") => {
                let mut at = index + 3;
                while at < self.count() && !self.is(at, "{") {
                    self.budget.spend(1)?;
                    if self.is_close(at)
                        || self.is_new_line(at)
                        || matches!(self.word(at), "=" | ";")
                    {
                        return Some(None);
                    }
                    at = self.next(at);
                }
                if at >= self.count() || self.is_new_line(at) {
                    return Some(None);
                }
                let name = self.word(index + 1);
                Some(Some(scope(name, false, (at, at), self.inside(at), false)))
            }
            _ => Some(None),
        }
    }

    /// Whether something ends between these two.
    fn is_after(&self, from: u32, to: u32) -> bool {
        (from..to).any(|at| matches!(self.word(at), "{" | "}" | ";"))
    }

    fn inside(&self, open: u32) -> (u32, u32) {
        (open + 1, self.other(open))
    }

    /// Which scope is in which.
    fn nest(&mut self) {
        let mut order = std::mem::take(&mut self.scopes);
        order.sort_by_key(|scope| (scope.start, std::cmp::Reverse(scope.body.1)));
        let mut around: Vec<(u32, u32)> = Vec::new();
        self.scope_of = vec![NONE; self.code.tokens.len()];
        let mut next = 0;
        for index in 0..self.code.tokens.len() as u32 {
            while around.last().is_some_and(|(_, end)| *end <= index) {
                around.pop();
            }
            while let Some(scope) = order.get_mut(next).filter(|scope| scope.start == index) {
                scope.parent = around.last().map_or(NONE, |(of, _)| *of);
                let end = scope.body.1.max(scope.takes.1);
                around.push((next as u32, end));
                next += 1;
            }
            self.scope_of[index as usize] = around.last().map_or(NONE, |(of, _)| *of);
        }
        self.scopes = order;
    }

    /// `Shop.Auth.seal`: what is around a place.
    pub fn caller(&self, index: u32) -> Option<String> {
        let mut names = Vec::new();
        let mut at = *self.scope_of.get(index as usize)?;
        while let Some(scope) = self.scopes.get(at as usize) {
            self.budget.spend(1 + scope.name.len())?;
            // What is inside of a function has its name in the program.
            if self.language == Language::Swift && !scope.is_class {
                names.clear();
            }
            let is_nameless = matches!(scope.name, "init" | "deinit") && !scope.is_class;
            if self.language == Language::Dart || !is_nameless {
                names.push(scope.name);
            }
            at = scope.parent;
        }
        names.reverse();
        let known = names.join(".");
        (!known.is_empty() && known.len() <= 1_000).then_some(known)
    }

    /// Whether a name is something of this file at this place.
    pub fn is_own(&self, index: u32) -> bool {
        self.own(index).is_some()
    }

    /// The same, and whether that is certain. A function of Swift doesn't hide
    /// one with the same name that takes something else.
    pub fn own(&self, index: u32) -> Option<bool> {
        let mut scope = *self.scope_of.get(index as usize)?;
        let name = self.word(index);
        loop {
            self.budget.spend(4 + name.len() / 8)?;
            let key = (scope, name);
            if let Some(is_certain) = self.kinds.get(&key) {
                return Some(*is_certain);
            }
            if self.names.contains_key(&key) {
                let Some(blocks) = self.blocks.get(&key) else {
                    return Some(true);
                };
                self.budget.spend(blocks.len())?;
                let mut blocks = blocks.iter();
                if blocks.any(|(from, to)| (*from..*to).contains(&index)) {
                    return Some(true);
                }
            }
            scope = self.scopes.get(scope as usize)?.parent;
        }
    }

    /// Whether a name with `:` behind it says what is given: `(mode: x)`.
    pub fn is_label(&self, index: u32) -> bool {
        matches!(self.before(index), "(" | "," | "{" | "[")
    }

    /// Whether this is only a name, such as `AESMode.cbc`.
    pub fn is_name(&self, from: u32, to: u32) -> bool {
        self.is_word(to - 1) && (from..to).all(|at| self.is_word(at) || self.is(at, "."))
    }

    /// Whether it is behind a point: `.sha256`, `text.sha256()`.
    pub fn is_member(&self, index: u32) -> bool {
        self.is_word(index) && !self.is_free(index)
    }

    /// The name that a type gets where it is written here: `typealias Digest =
    /// SHA256`, or `typedef` in Dart.
    fn alias_of(&self, index: u32) -> Option<Option<&'a str>> {
        let name = self.alias_at(index)?;
        Some(name.map(|name| self.word(name)))
    }

    fn alias_at(&self, index: u32) -> Option<Option<u32>> {
        let word = match self.language {
            Language::Dart => "typedef",
            Language::Swift => "typealias",
        };
        if self.before(index) != "=" || index < 3 {
            return Some(None);
        }
        let mut name = index - 2;
        // `typealias Code<Hash> = HMAC<Hash>`
        if self.is(name, ">") {
            while name > 0 && !matches!(self.word(name), "<" | "=" | ";" | "{" | "}") {
                self.budget.spend(1)?;
                name -= 1;
            }
            name = name.saturating_sub(1);
        }
        Some((self.before(name) == word).then_some(name))
    }

    /// The name that the type here gets.
    pub fn alias_name(&self, index: u32) -> Option<&'a str> {
        self.alias_of(index)?
    }

    /// All words of the file, each as a number that says if two are the same.
    pub fn words(&self) -> Option<Vec<u32>> {
        let mut all = Vec::new();
        for at in (0..self.count()).filter(|at| self.is_word(*at)) {
            let word = self.word(at);
            self.budget.spend(1 + word.len() / 8)?;
            all.push(number_of_word(word));
        }
        all.sort_unstable();
        all.dedup();
        Some(all)
    }

    /// Whether no other file can use the name that the type here gets.
    pub fn is_private_alias(&self, index: u32) -> Option<bool> {
        let Some(name) = self.alias_at(index)? else {
            return Some(true);
        };
        Some(match self.language {
            Language::Dart => self.word(name).starts_with('_') && !self.has_parts,
            Language::Swift => {
                let before = name.saturating_sub(4)..name;
                let is_private = before.into_iter().any(|at| {
                    matches!(self.word(at), "private" | "fileprivate") && !self.is_after(at, name)
                });
                let scope = self.scopes.get(self.scope_of[index as usize] as usize);
                is_private || scope.is_some_and(|scope| !scope.is_class)
            }
        })
    }

    /// Where the types are that this is another name for.
    pub fn aliases(&self, name: &str) -> &[u32] {
        self.aliases.get(name).map_or(&[], Vec::as_slice)
    }

    /// Where any type is written that gets another name, in order.
    pub fn renamed(&self) -> Vec<u32> {
        let mut all: Vec<_> = self.aliases.values().flatten().copied().collect();
        all.sort_unstable();
        all
    }

    /// The names of everything outside of classes and functions.
    pub fn declared(&self) -> impl Iterator<Item = &'a str> + '_ {
        let is_everywhere = |key: &&(u32, &str)| {
            let blocks = self.blocks.get(*key);
            self.kinds.contains_key(*key)
                || blocks.is_none_or(|all| all.contains(&(0, self.count())))
        };
        let all = self.names.keys().filter(|(scope, _)| *scope == NONE);
        all.filter(is_everywhere).map(|(_, name)| *name)
    }

    /// The same for what other files of a module of Swift have, and whether each
    /// surely takes the place of what a library calls so. That is only so for
    /// types: a function doesn't hide one that takes something else.
    pub fn shared(&self) -> HashMap<&'a str, bool> {
        let mut all: HashMap<&str, bool> = self.shared.iter().map(|it| (*it, false)).collect();
        for scope in &self.scopes {
            if scope.parent == NONE && !scope.is_private && !scope.is_more {
                *all.entry(scope.name).or_default() |= scope.is_class && !scope.is_conditional;
            }
        }
        all
    }

    /// Methods here that take nothing.
    pub fn methods_for_nothing(&self) -> impl Iterator<Item = &'a str> + '_ {
        let all = self.scopes.iter().filter(|scope| {
            let is_method = !scope.is_class && scope.parent != NONE;
            is_method && scope.takes.0 == scope.takes.1 && self.is(scope.start, "func")
        });
        all.map(|scope| scope.name)
    }

    /// What is called on the variable that a value goes into.
    pub fn called_on_value(&self, mut start: u32) -> Vec<&'a str> {
        while matches!(self.before(start), "const" | "new" | "await" | "try" | ".") && start > 1 {
            start -= 1;
            if self.is(start, ".") {
                start -= 1;
            }
        }
        if self.before(start) != "=" || start < 2 {
            return Vec::new();
        }
        let mut name = start - 2;
        // `let cipher: AES = …` of Swift
        if self.language == Language::Swift && self.is(name.wrapping_sub(1), ":") {
            name = name.saturating_sub(2);
        }
        let name = self.word(name);
        if self.counts.get(name) != Some(&1) {
            return Vec::new();
        }
        let methods = self.methods.get(name).into_iter().flatten();
        methods.copied().take(64).collect()
    }

    /// The names that a function takes, which can have a value of their own.
    fn takes(&mut self, number: u32) -> Option<()> {
        let scope = &self.scopes[number as usize];
        let (name, parent, (mut at, end)) = (scope.name, scope.parent, scope.takes);
        let is_private = scope.is_private;
        let is_class = scope.is_class;
        // What has a name of the file is not what a library calls so.
        if !scope.is_more {
            self.names.entry((parent, name)).or_default();
            let is_certain = match self.language {
                Language::Dart => true,
                Language::Swift => {
                    !scope.is_conditional && (is_class || !self.is(scope.start, "func"))
                }
            };
            *self.kinds.entry((parent, name)).or_default() |= is_certain;
        }
        if is_class {
            return Some(());
        }
        let mut index = 0;
        while at < end {
            // What can be left out is in brackets of its own.
            if self.language == Language::Dart && matches!(self.word(at), "{" | "[") {
                at += 1;
                continue;
            }
            let to = self.part_end(at, end)?;
            let equals = (at..to).find(|at| self.is(*at, "="));
            self.budget.spend(4 * (to - at) as usize)?;
            let name = match self.language {
                // `required this.name`, `final String name`
                Language::Dart => {
                    let last = equals.unwrap_or(to).checked_sub(1)?;
                    last.max(at)
                }
                // `with name: String`
                Language::Swift => {
                    let colon = (at..to).find(|at| self.is(*at, ":"));
                    colon.unwrap_or(to).checked_sub(1)?.max(at)
                }
            };
            if self.is_word(name) {
                let mut sources = vec![Source::Given(number, index)];
                sources.extend(equals.map(|equals| Source::Value(equals + 1, to)));
                if !is_private {
                    sources.push(Source::Open);
                }
                let is_field = self.is(name.saturating_sub(1), ".");
                let name = self.word(name);
                self.names.insert((number, name), sources.clone());
                if is_field {
                    self.members.entry(name).or_default().extend(sources);
                }
            }
            index += 1;
            at = to + 1;
        }
        Some(())
    }

    /// The end of one of several things with commas in between.
    fn part_end(&self, mut at: u32, end: u32) -> Option<u32> {
        while at < end && !self.is(at, ",") && !self.is_close(at) {
            self.budget.spend(1)?;
            at = self.next(at);
        }
        Some(at.min(end))
    }

    /// Remembers what a name is given here.
    fn set(&mut self, index: u32, block: Option<u32>) -> Option<()> {
        if !self.is_word(index) {
            return Some(());
        }
        let before = self.before(index);
        let scope = self.scope_of[index as usize];
        let is_in_takes = |at: u32| {
            let of = self.scopes.get(scope as usize);
            of.is_some_and(|of| (of.takes.0..of.takes.1).contains(&at))
        };
        let mut equals = index + 1;
        let (is_declared, is_constant) = match self.language {
            Language::Swift => {
                let is_declared = matches!(before, "let" | "var");
                if is_declared && self.is(equals, ":") {
                    // `let name: String = "MD5"`
                    while equals < self.count()
                        && !self.is(equals, "=")
                        && !self.is_close(equals)
                        && !matches!(self.word(equals), "{" | ",")
                        && !self.is_new_line(equals)
                    {
                        self.budget.spend(1)?;
                        equals = self.next(equals);
                    }
                }
                let private = index.saturating_sub(4)..index;
                let is_private = private
                    .into_iter()
                    .any(|at| matches!(self.word(at), "private" | "fileprivate"));
                (is_declared, before == "let" || is_private)
            }
            Language::Dart => {
                let is_type = index > 0
                    && (self.is_word(index - 1) && !CONTROL.contains(&before)
                        || matches!(before, ">" | "?"));
                let mut at = index;
                let mut is_constant = self.word(index).starts_with('_');
                while at > 0 && index - at < 12 && !matches!(self.before(at), ";" | "{" | "}") {
                    at -= 1;
                    is_constant |= matches!(self.word(at), "final" | "const");
                }
                (is_type, is_constant)
            }
        };
        let has_value = self.is(equals, "=");
        let is_bare = is_declared && !has_value;
        if is_bare && self.language == Language::Dart && !matches!(self.word(equals), ";" | ",")
            || is_in_takes(index)
            || !is_declared && !has_value
        {
            return Some(());
        }
        let source = match has_value {
            true => Source::Value(equals + 1, self.value_end(equals + 1)?),
            false => Source::Open,
        };
        let name = self.word(index);
        if before == "." || before == ".." {
            self.members.entry(name).or_default().push(source);
            return Some(());
        }
        let is_local = self
            .scopes
            .get(scope as usize)
            .is_some_and(|of| !of.is_class);
        if is_declared {
            if scope == NONE || is_local {
                let within = block.map_or((0, self.count()), |open| (index, self.other(open)));
                let key = (scope, name);
                // What a function takes is known in all of it.
                if self.blocks.contains_key(&key) || !self.names.contains_key(&key) {
                    self.blocks.entry(key).or_default().push(within);
                }
                let private = index.saturating_sub(4)..index;
                let is_private = private.into_iter().any(|at| {
                    matches!(self.word(at), "private" | "fileprivate") && !self.is_after(at, index)
                });
                if scope == NONE && block.is_none() && !is_private {
                    self.shared.insert(name);
                }
            }
            let all = self.names.entry((scope, name)).or_default();
            if has_value {
                all.push(source);
            }
            if !is_local && !(is_constant && has_value) {
                all.push(Source::Open);
            }
            return Some(());
        }
        // The nearest one around that has the name, which can come later.
        let mut at = scope;
        loop {
            self.budget.spend(2)?;
            if at == NONE || self.names.contains_key(&(at, name)) {
                break;
            }
            at = self.scopes[at as usize].parent;
        }
        let owner = if at == NONE { None } else { Some(at) };
        match owner {
            Some(at) => self.names.entry((at, name)).or_default().push(source),
            None => self.members.entry(name).or_default().push(source),
        }
        Some(())
    }

    /// The brackets of all calls of this name.
    pub fn calls_of(&self, name: &str) -> impl Iterator<Item = u32> + '_ {
        let calls = self.calls.get(name).into_iter().flatten();
        calls.map(|call| call + 1)
    }

    /// The whole text that is here.
    pub fn text(&self, index: u32) -> Option<&'a str> {
        let is_text = self.kind(index) == Some(Kind::Text);
        let text = self.code.texts.get(self.other(index) as usize);
        is_text.then(|| text.map(String::as_str)).flatten()
    }

    /// The end of the value that begins here.
    pub fn value_end(&self, start: u32) -> Option<u32> {
        let mut at = start;
        while at < self.count() && !self.is_close(at) {
            self.budget.spend(1)?;
            let word = self.word(at);
            if matches!(word, "," | ";") && self.kind(at) == Some(Kind::Sign) {
                break;
            }
            if self.language == Language::Swift && at > start {
                // `if let key = key {`
                if self.is(at, "{") || self.is(at, "else") {
                    break;
                }
                let goes_on = |word: &str| {
                    matches!(
                        word,
                        "." | "?." | "?" | ":" | "+" | "??" | "&&" | "||" | "==" | "|" | "="
                    )
                };
                if self.is_new_line(at) && !goes_on(word) && !goes_on(self.before(at)) {
                    break;
                }
            }
            at = self.next(at);
        }
        Some(at)
    }

    /// The things that a call is given, each with its name if it has one.
    pub fn given(&self, open: u32) -> Vec<(Option<&'a str>, (u32, u32))> {
        let (mut at, end) = self.inside(open);
        let mut all = Vec::new();
        while at < end && all.len() < 1_000 {
            let Some(to) = self.part_end(at, end) else {
                break;
            };
            let label = (self.is_word(at) && self.is(at + 1, ":")).then(|| self.word(at));
            let from = if label.is_some() { at + 2 } else { at };
            all.push((label, (from, to)));
            at = to + 1;
        }
        all
    }

    /// Behind the `>` that belongs to this `<`, if these are types.
    fn types_end(&self, open: u32) -> Option<Option<u32>> {
        let mut depth = 0;
        for at in open..open + MAX_TYPES {
            self.budget.spend(1)?;
            match self.word(at) {
                "<" => depth += 1,
                ">" => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(Some(at + 1));
                    }
                }
                "." | "," | "?" | ":" | "&" | "[" | "]" | "(" | ")" => {}
                _ if self.is_word(at) => {}
                _ => return Some(None),
            }
        }
        Some(None)
    }

    /// `AES.GCM.seal(text, using: key)`, from its first name.
    pub fn chain(&self, start: u32) -> Option<(Vec<Link<'a>>, u32)> {
        self.chain_in((start, NONE))
    }

    /// The same, of an expression that can be the first part of a longer one.
    pub fn chain_in(&self, (start, end): (u32, u32)) -> Option<(Vec<Link<'a>>, u32)> {
        let mut links = Vec::new();
        let mut at = start;
        while self.is_word(at) {
            self.budget.spend(4)?;
            let name = self.word(at);
            at += 1;
            let mut types = None;
            if self.is(at, "<") {
                if let Some(end) = self.types_end(at)? {
                    types = Some((at + 1, end - 1));
                    at = end;
                }
            }
            let mut given = None;
            if self.is(at, "(") && !(self.language == Language::Swift && self.is_new_line(at)) {
                given = Some(at);
                at = self.next(at);
            }
            links.push(Link { name, types, given });
            if at >= end {
                break;
            }
            while matches!(self.word(at), "!" | "?") && matches!(self.word(at + 1), "." | "?.") {
                at += 1;
            }
            if !matches!(self.word(at), "." | "?.") || !self.is_word(at + 1) {
                break;
            }
            at += 1;
        }
        Some((links, at))
    }

    /// Where the value of an expression is written, once names and choices are
    /// followed.
    pub fn values(&self, (from, to): (u32, u32)) -> Values {
        let mut values = Values::default();
        if self.follow((from, to), MAX_DEPTH, &mut values).is_none() {
            values.open = true;
        }
        values
    }

    fn follow(&self, (mut from, mut to): (u32, u32), depth: usize, out: &mut Values) -> Option<()> {
        self.budget.spend(16)?;
        let depth = depth.checked_sub(1)?;
        while from < to
            && matches!(
                self.word(from),
                "const" | "new" | "await" | "try" | "return" | "?" | "!"
            )
        {
            from += 1;
        }
        while to > from && self.is(to - 1, "!") {
            to -= 1;
        }
        if from >= to || out.places.len() >= MAX_VALUES {
            out.open = true;
            return Some(());
        }
        if !out.seen.insert((from, to)) {
            return Some(());
        }
        if self.is(from, "(") && self.other(from) + 1 == to {
            return self.follow((from + 1, to - 1), depth, out);
        }
        let mut choice = None;
        let mut at = from;
        while at < to {
            self.budget.spend(1)?;
            if self.kind(at) == Some(Kind::Sign) {
                match (self.word(at), choice) {
                    ("??", None) => {
                        self.follow((from, at), depth, out)?;
                        return self.follow((at + 1, to), depth, out);
                    }
                    ("?", None) => choice = Some(at),
                    (":", Some(choice)) => {
                        self.follow((choice + 1, at), depth, out)?;
                        return self.follow((at + 1, to), depth, out);
                    }
                    _ => {}
                }
            }
            at = self.next(at);
        }
        if !self.is_word(from) {
            out.places.push((from, to));
            return Some(());
        }
        let (links, end) = self.chain_in((from, to))?;
        if end != to {
            out.places.push((from, to));
            return Some(());
        }
        let place = self.scope_of[from as usize];
        let found = match &links[..] {
            [one] => self.lookup(place, one.name).map(|found| (found, one.given)),
            [this, one] if matches!(this.name, "this" | "self" | "Self" | "widget") => {
                self.member(place, one.name).map(|found| (found, one.given))
            }
            [class, one] if class.given.is_none() => {
                let class = self
                    .scopes
                    .iter()
                    .position(|scope| scope.is_class && scope.name == class.name);
                self.budget.spend(self.scopes.len())?;
                class.and_then(|class| {
                    let found = self.names.get(&(class as u32, one.name))?;
                    Some(((class as u32, found.as_slice()), one.given))
                })
            }
            _ => None,
        };
        let Some(((owner, sources), given)) = found else {
            out.places.push((from, to));
            return Some(());
        };
        let name = links.last()?.name;
        if given.is_some() || sources.is_empty() {
            let mut has_result = false;
            for (number, scope) in (0..).zip(&self.scopes) {
                self.budget.spend(1)?;
                if scope.name == name && scope.parent == owner && !scope.is_class {
                    has_result = true;
                    self.result(number, depth, out)?;
                }
            }
            if !has_result {
                out.places.push((from, to));
            }
            return Some(());
        }
        for source in sources {
            match *source {
                Source::Value(from, to) => self.follow((from, to), depth, out)?,
                Source::Given(function, index) => self.handed(function, index, depth, out)?,
                Source::Open => out.open = true,
            }
        }
        // Without a value it gets one that isn't seen here.
        Some(())
    }

    /// What a function gives back.
    fn result(&self, number: u32, depth: usize, out: &mut Values) -> Option<()> {
        let scope = &self.scopes[number as usize];
        let (from, to) = scope.body;
        if scope.is_value {
            return self.follow((from, to), depth, out);
        }
        let mut has_any = false;
        for at in from..to {
            self.budget.spend(1)?;
            if self.is(at, "return") && self.scope_of[at as usize] == number {
                has_any = true;
                self.follow((at + 1, self.value_end(at + 1)?), depth, out)?;
            }
        }
        if !has_any {
            match self.language == Language::Swift && self.value_end(from)? == to {
                true => self.follow((from, to), depth, out)?,
                false => out.open = true,
            }
        }
        Some(())
    }

    /// What all calls in the file give a function.
    fn handed(&self, number: u32, index: u32, depth: usize, out: &mut Values) -> Option<()> {
        let scope = &self.scopes[number as usize];
        let name = match (scope.name, self.scopes.get(scope.parent as usize)) {
            ("init", Some(class)) => class.name,
            (name, _) => name,
        };
        // The one that is declared here is no call.
        let takes = scope.takes.0.wrapping_sub(1);
        let own = (scope.takes.0..scope.takes.1).filter(|at| self.is_word(*at));
        let wanted: Vec<&str> = own.take(256).map(|at| self.word(at)).collect();
        for call in self.calls.get(name).into_iter().flatten() {
            self.budget.spend(16)?;
            let open = call + 1;
            if open == takes {
                continue;
            }
            let given = self.given(open);
            self.budget.spend(8 * given.len())?;
            // A name says which it is, and its place does otherwise.
            for (at, (label, range)) in (0..).zip(given) {
                let is_it = match (label, self.language) {
                    (Some(label), Language::Dart) => {
                        self.label(number, index).is_some_and(|own| own == label)
                    }
                    (Some(label), _) => at == index && wanted.contains(&label),
                    (None, _) => at == index,
                };
                if is_it {
                    self.follow(range, depth, out)?;
                }
            }
        }
        Some(())
    }

    /// What Dart calls one of the things that a function takes.
    fn label(&self, number: u32, index: u32) -> Option<&'a str> {
        let mut names = self.names.iter().filter(|((scope, _), sources)| {
            let is_it = |source: &Source| matches!(source, Source::Given(_, at) if *at == index);
            *scope == number && sources.iter().any(is_it)
        });
        self.budget.spend(self.names.len())?;
        names.next().map(|((_, name), _)| *name)
    }

    /// What a name is at some place, and the scope that has it.
    fn lookup(&self, mut scope: u32, name: &'a str) -> Option<(u32, &[Source])> {
        loop {
            self.budget.spend(4)?;
            if let Some(found) = self.names.get(&(scope, name)) {
                if !found.is_empty() || !self.members.contains_key(name) {
                    return Some((scope, found));
                }
                return Some((scope, &self.members[name]));
            }
            scope = self.scopes.get(scope as usize)?.parent;
        }
    }

    /// The same for `this.name`.
    fn member(&self, mut scope: u32, name: &'a str) -> Option<(u32, &[Source])> {
        while self
            .scopes
            .get(scope as usize)?
            .is_class
            .then_some(())
            .is_none()
        {
            self.budget.spend(1)?;
            scope = self.scopes[scope as usize].parent;
        }
        self.lookup(scope, name)
    }

    pub fn number(&self, index: u32) -> Option<i64> {
        if self.kind(index) != Some(Kind::Number) {
            return None;
        }
        let text = self.word(index).replace('_', "");
        match text.strip_prefix("0x") {
            Some(text) => i64::from_str_radix(text, 16).ok(),
            None => text.parse().ok(),
        }
    }

    /// The one number that an expression is, also as `256 ~/ 8`.
    pub fn number_of(&self, range: (u32, u32)) -> Option<i64> {
        let values = self.values(range);
        let [(from, to)] = values.places[..] else {
            return None;
        };
        if values.open {
            return None;
        }
        let first = self.number(from)?;
        if to == from + 1 {
            return Some(first);
        }
        let last = self.number(to - 1)?;
        let sign: String = (from + 1..to - 1).take(3).map(|at| self.word(at)).collect();
        match &*sign {
            "*" => first.checked_mul(last),
            "/" | "~/" => first.checked_div(last),
            "+" => first.checked_add(last),
            _ => None,
        }
    }

    /// The texts that an expression can be.
    pub fn texts(&self, range: (u32, u32)) -> Texts {
        let mut out = Texts::default();
        if self.add_texts(range, MAX_DEPTH, &mut out).is_none() {
            out.open = true;
        }
        out
    }

    fn add_texts(&self, range: (u32, u32), depth: usize, out: &mut Texts) -> Option<()> {
        let depth = depth.checked_sub(1)?;
        let values = self.values(range);
        out.open |= values.open || values.places.is_empty();
        for (from, to) in values.places {
            let mut all = vec![String::new()];
            let mut at = from;
            let mut is_known = true;
            while at < to {
                self.budget.spend(4)?;
                let next = match self.kind(at) {
                    Some(Kind::Text) => {
                        let text = &self.code.texts[self.other(at) as usize];
                        Some(BTreeSet::from([&**text].map(str::to_owned)))
                    }
                    // The pieces and holes are each looked at by themselves.
                    Some(Kind::Pieces) => {
                        at += 1;
                        continue;
                    }
                    Some(Kind::Hole) => {
                        let mut inner = Texts::default();
                        self.add_texts(self.inside(at), depth, &mut inner)?;
                        let is_whole = !inner.open && inner.others.is_empty();
                        is_whole.then_some(inner.known)
                    }
                    Some(Kind::Number) if from + 1 == to => {
                        Some(BTreeSet::from([self.word(at).to_owned()]))
                    }
                    Some(Kind::Sign) if self.word(at) == "+" => {
                        at += 1;
                        continue;
                    }
                    Some(Kind::Word) if from == at => {
                        let (links, end) = self.chain(from)?;
                        let is_name = end == to && links.iter().all(|link| link.given.is_none());
                        if is_name {
                            out.others.insert(links.last()?.name.to_owned());
                            is_known = false;
                            break;
                        }
                        None
                    }
                    _ => None,
                };
                let Some(next) = next.filter(|next| next.len() * all.len() <= MAX_VALUES) else {
                    out.open = true;
                    is_known = false;
                    break;
                };
                let next: Vec<String> = next.into_iter().collect();
                self.budget.spend(MAX_TEXT * all.len() * next.len() / 8)?;
                let joined = all
                    .iter()
                    .flat_map(|start| next.iter().map(move |end| format!("{start}{end}")));
                all = joined.filter(|text| text.len() <= MAX_TEXT).collect();
                is_known = !all.is_empty();
                if !is_known {
                    out.open = true;
                    break;
                }
                at = self.next(at);
            }
            if is_known {
                out.known.extend(all);
            }
        }
        Some(())
    }

    /// Constants that other files can ask for, with their texts.
    pub fn constants(&self) -> Vec<(&'a str, Texts)> {
        let is_outside = |scope: u32| {
            let of = self.scopes.get(scope as usize);
            of.is_none_or(|of| of.is_class)
        };
        let mut all: Vec<_> = self.names.iter().collect();
        all.sort_by_key(|(key, _)| **key);
        let mut out = Vec::new();
        for ((scope, name), sources) in all {
            if self.budget.spend(4).is_none() {
                break;
            }
            let [Source::Value(from, to)] = sources[..] else {
                continue;
            };
            let is_text = matches!(self.kind(from), Some(Kind::Text | Kind::Pieces));
            if is_outside(*scope) && is_text {
                out.push((*name, self.texts((from, to))));
            }
        }
        out
    }
}
