//! Follow the value of a hash factory back from a known Go library call.

mod scopes;
pub(super) mod settings;

use super::{File, Known, Row, Source};
use scopes::{Scopes, Span, Syntax, Value, Work};
use std::collections::{BTreeSet, HashMap};

const MAX_STEPS: usize = 64;
const MAX_ENTRIES: usize = 128 << 10;
pub(super) const CHOSEN: &str = "a digest is chosen when it runs";
pub(super) const NOT_FOLLOWED: &str = "Go digest arguments were not all followed";

pub(super) fn digest_argument(symbol: &str) -> Option<usize> {
    match symbol {
        "crypto/hmac.New"
        | "crypto/hkdf.Key"
        | "crypto/hkdf.Extract"
        | "crypto/hkdf.Expand"
        | "crypto/pbkdf2.Key"
        | "golang.org/x/crypto/hkdf.New"
        | "golang.org/x/crypto/hkdf.Expand"
        | "golang.org/x/crypto/hkdf.Extract" => Some(0),
        "golang.org/x/crypto/pbkdf2.Key" => Some(4),
        _ => None,
    }
}

#[derive(Default)]
struct Function {
    calls: Vec<usize>,
    open: bool,
}

#[derive(Clone, Default)]
pub(super) struct Digests {
    pub(super) known: BTreeSet<&'static str>,
    pub(super) open: bool,
    pub(super) forwarded: bool,
}

impl Digests {
    fn add(&mut self, other: &Self) {
        self.open |= other.open;
        self.forwarded |= other.forwarded;
        self.known.extend(other.known.iter().copied());
    }
}

enum Memo {
    Reading,
    Ready(Digests),
}

pub(super) struct Flow<'s, 'a> {
    syntax: Syntax<'s, 'a>,
    scopes: Scopes<'a>,
    functions: HashMap<usize, Function>,
    work: Work<'s>,
    memo: HashMap<(usize, usize, bool), Memo>,
}

impl<'s, 'a> Flow<'s, 'a> {
    pub(super) fn read(source: &'s Source<'a>, file: &'s File<'_>) -> Option<Self> {
        let work = Work::new(file.budget);
        let syntax = Syntax::read(source, &work)?;
        let scopes = Scopes::read(&syntax, &work)?;
        let mut functions = HashMap::new();
        let mut names = HashMap::new();
        for &at in &scopes.functions {
            work.spend(1)?;
            let name = syntax.name(at)?;
            names.insert(name, at);
            functions.insert(
                at,
                Function {
                    open: name.starts_with(char::is_uppercase),
                    calls: Vec::new(),
                },
            );
        }
        let mut calls = 0;
        for at in 0..source.tokens.len() {
            work.spend(1)?;
            let Some(name) = syntax.name(at) else {
                continue;
            };
            work.spend(1 + name.len() / 16)?;
            let Some(&id) = names.get(name) else { continue };
            if scopes.declares(at)
                || at > 0 && source.is(at - 1, b'.')
                || scopes.local(at, name, &work)?.is_some()
            {
                continue;
            }
            let function = functions.get_mut(&id)?;
            if let Some(open) = syntax.call_at(at + 1) {
                calls += 1;
                if calls > MAX_ENTRIES {
                    return None;
                }
                function.calls.push(open);
            } else {
                function.open = true;
            }
        }
        Some(Self {
            syntax,
            scopes,
            functions,
            work,
            memo: HashMap::new(),
        })
    }

    pub(super) fn imported(&self, at: usize) -> Option<bool> {
        let name = self.syntax.name(at)?;
        Some(self.scopes.local(at, name, &self.work)?.is_none())
    }

    /// The parameter's declared type identifies the receiver.
    pub(super) fn hash_new(&mut self, at: usize) -> Option<Option<Digests>> {
        let source = self.syntax.source;
        if at > 0 && source.is(at - 1, b'.')
            || !source.is(at + 1, b'.')
            || self.syntax.name(at + 2) != Some("New")
            || !source.is(at + 3, b'(')
        {
            return Some(None);
        }
        let Some(name) = self.syntax.name(at) else {
            return Some(None);
        };
        if !self
            .scopes
            .local(at, name, &self.work)?
            .is_some_and(|local| local.hash)
        {
            return Some(None);
        }
        let mut answer = Digests::default();
        self.follow((at, at + 1), true, 0, &mut answer)?;
        Some(Some(answer))
    }

    pub(super) fn digests(&mut self, after_name: usize, index: usize) -> Option<Digests> {
        let mut answer = Digests::default();
        if let Some(span) = self.argument(after_name, index)? {
            self.follow(span, false, 0, &mut answer)?;
        } else {
            answer.open = true;
        }
        Some(answer)
    }

    fn argument(&self, after_name: usize, index: usize) -> Option<Option<Span>> {
        let Some(open) = self.syntax.call_at(after_name) else {
            return Some(None);
        };
        let Some(close) = self.syntax.mate(open) else {
            return Some(None);
        };
        Some(
            self.syntax
                .split((open + 1, close), &self.work)?
                .get(index)
                .copied(),
        )
    }

    fn follow(
        &mut self,
        span: Span,
        number: bool,
        depth: usize,
        answer: &mut Digests,
    ) -> Option<()> {
        self.work.spend(1)?;
        if depth == MAX_STEPS {
            answer.open = true;
            return Some(());
        }
        let (from, to) = self.syntax.bare(span, &self.work)?;
        let source = self.syntax.source;
        if from < to {
            self.work.spend(source.price(from))?;
            if let Some(reference) = source
                .reference(from)
                .filter(|reference| reference.behind == to)
            {
                if let Known::Row(row) = reference.what {
                    if let Some(digest) = digest(row, number) {
                        if self.imported(from)? {
                            answer.known.insert(digest);
                            return Some(());
                        }
                    }
                }
            }
        }
        if !number
            && to >= from + 3
            && source.is(to - 2, b'.')
            && self.syntax.name(to - 1) == Some("New")
        {
            return self.follow((from, to - 2), true, depth + 1, answer);
        }
        if to == from + 1 {
            if let Some(name) = self.syntax.name(from) {
                if let Some(local) = self.scopes.local(from, name, &self.work)? {
                    match local.value {
                        Value::Alias(span) => return self.follow(span, number, depth + 1, answer),
                        Value::Parameter { function, index } => {
                            return self.given(function, index, number, depth + 1, answer);
                        }
                        Value::Open | Value::Type | Value::NamedType | Value::PackageVar(_) => {}
                    }
                }
            }
        }
        if !number && self.syntax.name(from) == Some("func") {
            if let Some(signature) = self.syntax.signature(from, false, &self.work)? {
                let body = signature.body;
                if self.syntax.mate(body) == to.checked_sub(1)
                    && self.syntax.name(body + 1) == Some("return")
                {
                    let end = self.syntax.statement(body + 2, to - 1, &self.work)?;
                    if end == to - 1 || end == to - 2 && source.is(end, b';') {
                        if let Some(reference) = source.reference(body + 2) {
                            if self
                                .syntax
                                .call_at(reference.behind)
                                .and_then(|open| self.syntax.mate(open))
                                == end.checked_sub(1)
                            {
                                return self.follow(
                                    (body + 2, reference.behind),
                                    false,
                                    depth + 1,
                                    answer,
                                );
                            }
                        }
                    }
                }
            }
        }
        if let Some(name) = self.syntax.name(from) {
            if let Some(open) = self.syntax.call_at(from + 1) {
                if self.syntax.mate(open) == to.checked_sub(1)
                    && self
                        .scopes
                        .local(from, name, &self.work)?
                        .is_some_and(|local| local.value == Value::Type)
                {
                    if let Some(value) = self.argument(open, 0)? {
                        return self.follow(value, number, depth + 1, answer);
                    }
                }
            }
        }
        if source.is(from, b'(') {
            if let Some(close) = self.syntax.mate(from) {
                let open = close + 1;
                if source.is(open, b'(')
                    && self.syntax.mate(open) == to.checked_sub(1)
                    && self.syntax.factory_type((from + 1, close))
                {
                    if let Some(value) = self.argument(open, 0)? {
                        return self.follow(value, number, depth + 1, answer);
                    }
                }
            }
        }
        answer.open = true;
        Some(())
    }

    fn given(
        &mut self,
        function: usize,
        index: usize,
        number: bool,
        depth: usize,
        answer: &mut Digests,
    ) -> Option<()> {
        self.work.spend(1)?;
        let key = (function, index, number);
        if let Some(memo) = self.memo.get(&key) {
            match memo {
                Memo::Reading => {
                    answer.open = true;
                    answer.forwarded = true;
                }
                Memo::Ready(digests) => answer.add(digests),
            }
            return Some(());
        }
        if self.memo.len() == MAX_ENTRIES {
            return None;
        }
        self.memo.insert(key, Memo::Reading);
        let entry = self.functions.get(&function)?;
        let mut result = Digests {
            open: entry.open || entry.calls.is_empty(),
            forwarded: true,
            ..Digests::default()
        };
        for call in 0..entry.calls.len() {
            self.work.spend(1)?;
            let open = self.functions[&function].calls[call];
            if let Some(span) = self.argument(open, index)? {
                self.follow(span, number, depth, &mut result)?;
            } else {
                result.open = true;
            }
        }
        answer.add(&result);
        self.memo.insert(key, Memo::Ready(result));
        Some(())
    }
}

fn digest(row: &Row, number: bool) -> Option<&'static str> {
    let (algorithm, _) = row.function?;
    if number {
        return row.is_number.then_some(algorithm);
    }
    let (_, name) = row.symbol.rsplit_once('.')?;
    let constructor = name.starts_with("New")
        && !matches!(
            name,
            "NewServer" | "NewSHAKE128" | "NewSHAKE256" | "NewCSHAKE128" | "NewCSHAKE256"
        );
    (constructor && super::hash(algorithm).is_some()).then_some(algorithm)
}
