//! Follow the value of a hash factory back from a known Go library call.

use super::{File, Known, Row, Source, What, SPENT};
use crate::crypto::go::table::REGISTERED;
use std::collections::{BTreeMap, BTreeSet, HashMap};

const MAX_STEPS: usize = 64;
const MAX_ENTRIES: usize = 128 << 10;
pub(super) const CHOSEN: &str = "a digest is chosen when it runs";

type Span = (usize, usize);

pub(super) fn digest_argument(symbol: &str) -> Option<usize> {
    match symbol {
        "crypto/hmac.New"
        | "crypto/hkdf.Key"
        | "crypto/hkdf.Extract"
        | "crypto/hkdf.Expand"
        | "crypto/pbkdf2.Key"
        | "golang.org/x/crypto/hkdf.New"
        | "golang.org/x/crypto/hkdf.Expand" => Some(0),
        "golang.org/x/crypto/pbkdf2.Key" => Some(4),
        _ => None,
    }
}

#[derive(Clone, Copy)]
struct Call {
    at: usize,
    open: usize,
    scope: usize,
}

struct Function<'a> {
    parameters: HashMap<&'a str, Parameter>,
    receiver: Option<&'a str>,
    after_parameters: usize,
    end: usize,
    calls: Vec<Call>,
    open: bool,
}

#[derive(Clone, Copy)]
struct Parameter {
    index: usize,
    hash: bool,
}

#[derive(PartialEq, Eq)]
pub(super) enum Library {
    Imported,
    Shadowed,
    Unclear,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Binding {
    Alias(Span),
    Parameter(usize),
    Open,
    Outside,
}

#[derive(Default)]
pub(super) struct Digests {
    pub(super) known: BTreeSet<&'static str>,
    pub(super) open: bool,
    pub(super) forwarded: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Question {
    span: Span,
    scope: usize,
    /// A method value `h.New` needs a hash number as its receiver.
    number: bool,
}

pub(super) struct Flow<'s, 'a> {
    source: &'s Source<'a>,
    file: &'s File<'s>,
    functions: BTreeMap<usize, Function<'a>>,
    constants: HashMap<&'a str, Span>,
    bindings: HashMap<(usize, &'a str), Binding>,
}

impl<'s, 'a> Flow<'s, 'a> {
    pub(super) fn read(source: &'s Source<'a>, file: &'s File<'s>) -> Result<Self, &'static str> {
        let mut flow = Self {
            source,
            file,
            functions: BTreeMap::new(),
            constants: HashMap::new(),
            bindings: HashMap::new(),
        };
        flow.index().ok_or(SPENT)?;
        Ok(flow)
    }

    fn name(&self, at: usize) -> Option<&'a str> {
        match self.source.what(at)? {
            What::Name(name) if name.len() <= crate::crypto::MAX_NAME => Some(name),
            _ => None,
        }
    }

    fn call_at(&self, after_name: usize) -> Option<Option<usize>> {
        let source = self.source;
        let mut open = after_name;
        if source.is(open, b'[') {
            let mut depth = 1_usize;
            open += 1;
            while open < source.tokens.len() {
                self.file.budget.spend(1)?;
                depth += usize::from(source.is(open, b'['));
                depth -= usize::from(source.is(open, b']'));
                open += 1;
                if depth == 0 {
                    break;
                }
            }
        }
        Some(source.is(open, b'(').then_some(open))
    }

    fn index(&mut self) -> Option<()> {
        let source = self.source;
        let mut names = HashMap::new();
        let mut depth = 0_usize;
        let mut last = None;
        let mut entries = 0;
        let mut const_group = false;
        for at in 0..source.tokens.len() {
            self.file.budget.spend(source.price(at))?;
            if depth == 0 && matches!(self.name(at), Some("const" | "var" | "type")) {
                if let Some(previous) = last.take() {
                    self.functions.get_mut(&previous)?.end = at;
                }
            }
            if depth == 0 && self.name(at) == Some("func") {
                let mut named_at = at + 1;
                let method = source.is(named_at, b'(');
                let mut receiver_name = None;
                if method {
                    let receiver = source.arguments(named_at, self.file)?;
                    if let Some(&(from, end)) = receiver.last() {
                        if end > from + 1 {
                            receiver_name = self.name(from);
                        }
                        named_at = end + 1;
                    }
                }
                if let Some(name) = self.name(named_at) {
                    if let Some(open) = self.call_at(named_at + 1)? {
                        let args = source.arguments(open, self.file)?;
                        if let Some((_, end)) = args.last().filter(|(_, end)| source.is(*end, b')'))
                        {
                            entries += 1 + args.len();
                            if entries > MAX_ENTRIES {
                                return None;
                            }
                            let (mut named, mut hash) = (false, false);
                            let parameters = args
                                .iter()
                                .enumerate()
                                .rev()
                                .filter_map(|(index, &(from, to))| {
                                    let name = self.name(from)?;
                                    if to > from + 1 {
                                        named = !matches!(
                                            name,
                                            "func" | "map" | "chan" | "interface" | "struct"
                                        ) && !source.is(from + 1, b'.');
                                        hash = named && self.hash_type(from + 1, to);
                                    }
                                    named.then_some((name, Parameter { index, hash }))
                                })
                                .collect();
                            self.functions.insert(
                                at,
                                Function {
                                    parameters,
                                    receiver: receiver_name,
                                    after_parameters: end + 1,
                                    end: source.tokens.len(),
                                    calls: Vec::new(),
                                    open: method || name.starts_with(char::is_uppercase),
                                },
                            );
                            if let Some(previous) = last.replace(at) {
                                self.functions.get_mut(&previous)?.end = at;
                            }
                            if !method {
                                names.insert(name, (at, named_at));
                            }
                        }
                    }
                }
            }
            const_group |= depth == 0 && self.name(at) == Some("const") && source.is(at + 1, b'(');
            let is_const = depth == 0 && at > 0 && self.name(at - 1) == Some("const");
            let group_entry = const_group && depth == 1 && self.starts_line(at);
            if let Some(name) = self.name(at).filter(|_| is_const || group_entry) {
                if let Some(span) = self.definition(at + 1)? {
                    entries += 1;
                    if entries > MAX_ENTRIES {
                        return None;
                    }
                    self.constants.insert(name, span);
                }
            }
            match source.what(at)? {
                What::Sign(b'(' | b'[' | b'{') => depth += 1,
                What::Sign(b')' | b']' | b'}') => depth = depth.saturating_sub(1),
                _ => {}
            }
            const_group &= depth > 0 || source.is(at + 1, b'(');
        }
        let mut scope = 0;
        for at in 0..source.tokens.len() {
            self.file.budget.spend(source.price(at))?;
            if self.functions.contains_key(&at) {
                scope = at;
            } else if self
                .functions
                .get(&scope)
                .is_some_and(|body| at >= body.end)
            {
                scope = 0;
            }
            let Some(&(target, declaration)) = self.name(at).and_then(|name| names.get(name))
            else {
                continue;
            };
            if at == declaration || at > 0 && source.is(at - 1, b'.') {
                continue;
            }
            let open = self.call_at(at + 1)?;
            let body = self.functions.get_mut(&target)?;
            if let Some(open) = open {
                entries += 1;
                if entries > MAX_ENTRIES {
                    return None;
                }
                body.calls.push(Call { at, open, scope });
            } else {
                body.open = true;
            }
        }
        Some(())
    }

    fn starts_line(&self, at: usize) -> bool {
        at == 0 || self.source.tokens[at - 1].line != self.source.tokens[at].line
    }

    fn hash_type(&self, at: usize, end: usize) -> bool {
        let source = self.source;
        if end == at + 1 && self.name(at) == Some("Hash") {
            return source.open.iter().any(|import| import.path == "crypto");
        }
        end == at + 3
            && source.is(at + 1, b'.')
            && self.name(at + 2) == Some("Hash")
            && self
                .name(at)
                .and_then(|name| source.imports.get(name))
                .is_some_and(|import| import.path == "crypto")
    }

    /// A simple declaration, with an optional plain or qualified type.
    fn definition(&self, after_name: usize) -> Option<Option<Span>> {
        let source = self.source;
        let mut equal = after_name;
        if self.name(equal).is_some() {
            equal += if source.is(equal + 1, b'.') { 3 } else { 1 };
        } else if source.is(equal, b':') {
            equal += 1;
        }
        if !source.is(equal, b'=') || source.is(equal + 1, b'=') || equal + 1 >= source.tokens.len()
        {
            return Some(None);
        }
        let from = equal + 1;
        let mut to = from;
        while to < source.tokens.len() {
            self.file.budget.spend(1)?;
            if to > from && self.starts_line(to)
                || matches!(source.what(to), Some(What::Sign(b';' | b'}' | b')')))
            {
                break;
            }
            to += 1;
        }
        Some(Some((from, to)))
    }

    fn binding(&mut self, scope: usize, name: &'a str) -> Option<Binding> {
        if let Some(&binding) = self.bindings.get(&(scope, name)) {
            return Some(binding);
        }
        let binding = self.local(scope, name)?;
        if self.bindings.len() == MAX_ENTRIES {
            return None;
        }
        self.bindings.insert((scope, name), binding);
        Some(binding)
    }

    fn local(&self, scope: usize, name: &str) -> Option<Binding> {
        let Some(body) = self.functions.get(&scope) else {
            return Some(Binding::Outside);
        };
        if body.receiver == Some(name) {
            return Some(Binding::Open);
        }
        let source = self.source;
        let mut binding = body
            .parameters
            .get(name)
            .map_or(Binding::Outside, |parameter| {
                Binding::Parameter(parameter.index)
            });
        let (mut depth, mut brackets) = (0_usize, 0_usize);
        for at in body.after_parameters..body.end {
            self.file.budget.spend(1)?;
            match source.what(at)? {
                What::Sign(b'{') => depth += 1,
                What::Sign(b'}') => depth = depth.saturating_sub(1),
                What::Sign(b'(' | b'[') => brackets += 1,
                What::Sign(b')' | b']') => brackets = brackets.saturating_sub(1),
                What::Name(word) if word == name => {
                    if source.is(at - 1, b'.') {
                        continue;
                    }
                    let declaration = matches!(self.name(at - 1), Some("var" | "const" | "type"));
                    let typed = self.name(at + 1).is_some() && !self.starts_line(at + 1);
                    let short = source.is(at + 1, b':') && source.is(at + 2, b'=');
                    let statement =
                        self.starts_line(at) || source.is(at - 1, b';') || source.is(at - 1, b'{');
                    let begins = statement && short || declaration;
                    if begins && depth == 1 && brackets == 0 && binding == Binding::Outside {
                        binding = self
                            .definition(at + 1)?
                            .map_or(Binding::Open, Binding::Alias);
                    } else if begins || typed || self.may_write(at)? {
                        return Some(Binding::Open);
                    }
                }
                _ => {}
            }
        }
        Some(binding)
    }

    fn may_write(&self, at: usize) -> Option<bool> {
        let source = self.source;
        let mut end = at + 1;
        while source.is(end, b',') && self.name(end + 1).is_some() {
            self.file.budget.spend(1)?;
            end += 2;
        }
        let equal = source.is(end, b'=') && !source.is(end + 1, b'=');
        let assign = matches!(
            source.what(end),
            Some(What::Sign(
                b':' | b'+' | b'-' | b'*' | b'/' | b'%' | b'&' | b'|' | b'^' | b'<' | b'>'
            ))
        ) && (source.is(end + 1, b'=') || source.is(end + 2, b'='));
        Some(equal || assign || source.is(at - 1, b'&'))
    }

    /// A receiver that shadows an import is not that library.
    pub(super) fn library(&mut self, at: usize, scope: usize) -> Option<Library> {
        let Some(name) = self.name(at) else {
            return Some(Library::Unclear);
        };
        if self
            .functions
            .get(&scope)
            .is_some_and(|body| body.receiver == Some(name) || body.parameters.contains_key(name))
        {
            return Some(Library::Shadowed);
        }
        Some(match self.binding(scope, name)? {
            Binding::Outside => Library::Imported,
            Binding::Alias((_, end)) if end > at => Library::Imported,
            Binding::Alias(_) | Binding::Parameter(_) => Library::Shadowed,
            Binding::Open => Library::Unclear,
        })
    }

    /// The method is only a library call when its receiver is a `crypto.Hash`.
    pub(super) fn hash_new(&mut self, at: usize, scope: usize) -> Option<Option<Digests>> {
        let source = self.source;
        if at > 0 && source.is(at - 1, b'.')
            || !source.is(at + 1, b'.')
            || self.name(at + 2) != Some("New")
            || !source.is(at + 3, b'(')
        {
            return Some(None);
        }
        let Some(parameter) = self
            .name(at)
            .and_then(|name| self.functions.get(&scope)?.parameters.get(name))
        else {
            return Some(None);
        };
        if !parameter.hash {
            return Some(None);
        }
        let mut answer = Digests::default();
        let question = Question {
            span: (at, at + 1),
            scope,
            number: true,
        };
        self.follow(question, 0, &mut HashMap::new(), &mut answer)?;
        Some(Some(answer))
    }

    pub(super) fn digests(
        &mut self,
        after_name: usize,
        scope: usize,
        index: usize,
    ) -> Option<Digests> {
        let mut answer = Digests::default();
        let Some(open) = self.call_at(after_name)? else {
            answer.open = true;
            return Some(answer);
        };
        let args = self.source.arguments(open, self.file)?;
        if let Some(&span) = args.get(index) {
            let question = Question {
                span,
                scope,
                number: false,
            };
            self.follow(question, 0, &mut HashMap::new(), &mut answer)?;
        } else {
            answer.open = true;
        }
        Some(answer)
    }

    fn follow(
        &mut self,
        question: Question,
        depth: usize,
        seen: &mut HashMap<Question, bool>,
        answer: &mut Digests,
    ) -> Option<()> {
        self.file.budget.spend(1)?;
        if let Some(&active) = seen.get(&question) {
            answer.open |= active;
            return Some(());
        }
        if depth == MAX_STEPS || seen.len() == MAX_ENTRIES {
            answer.open = true;
            return Some(());
        }
        seen.insert(question, true);
        self.step(question, depth + 1, seen, answer)?;
        seen.insert(question, false);
        Some(())
    }

    fn step(
        &mut self,
        question: Question,
        depth: usize,
        seen: &mut HashMap<Question, bool>,
        answer: &mut Digests,
    ) -> Option<()> {
        let source = self.source;
        let Question {
            span: (from, to),
            scope,
            number,
        } = question;
        self.file.budget.spend(1 + to.saturating_sub(from))?;
        if from < to {
            self.file.budget.spend(source.price(from))?;
            if let Some(reference) = source
                .reference(from)
                .filter(|reference| reference.behind == to)
            {
                if let Known::Row(row) = reference.what {
                    if let Some(name) =
                        digest(row, number).filter(|_| from == 0 || !source.is(from - 1, b'.'))
                    {
                        if self.library(from, scope)? == Library::Imported {
                            answer.known.insert(name);
                            return Some(());
                        }
                    }
                }
            }
        }
        if !number && to >= from + 3 && source.is(to - 2, b'.') && self.name(to - 1) == Some("New")
        {
            let receiver = Question {
                span: (from, to - 2),
                number: true,
                ..question
            };
            return self.follow(receiver, depth, seen, answer);
        }
        if to == from + 1 {
            if let Some(name) = self.name(from) {
                let binding = self.binding(scope, name)?;
                match binding {
                    Binding::Alias(span) if span.0 < from => {
                        return self.follow(Question { span, ..question }, depth, seen, answer);
                    }
                    Binding::Outside => {
                        if let Some(&span) = self.constants.get(name) {
                            return self.follow(
                                Question {
                                    span,
                                    scope: 0,
                                    ..question
                                },
                                depth,
                                seen,
                                answer,
                            );
                        }
                    }
                    Binding::Parameter(index) => {
                        return self.given(question, index, depth, seen, answer);
                    }
                    _ => {}
                }
            }
        }
        answer.open = true;
        Some(())
    }

    fn given(
        &mut self,
        question: Question,
        index: usize,
        depth: usize,
        seen: &mut HashMap<Question, bool>,
        answer: &mut Digests,
    ) -> Option<()> {
        let body = self.functions.get(&question.scope)?;
        answer.forwarded = true;
        answer.open |= body.open || body.calls.is_empty();
        for call in 0..body.calls.len() {
            self.file.budget.spend(1)?;
            let Call { at, open, scope } = self.functions[&question.scope].calls[call];
            if self.library(at, scope)? != Library::Imported {
                answer.open = true;
                continue;
            }
            let arguments = self.source.arguments(open, self.file)?;
            if let Some(&span) = arguments.get(index) {
                self.follow(
                    Question {
                        span,
                        scope,
                        ..question
                    },
                    depth,
                    seen,
                    answer,
                )?;
            } else {
                answer.open = true;
            }
        }
        Some(())
    }
}

fn digest(row: &Row, number: bool) -> Option<&'static str> {
    let known = if number {
        row.is_number
    } else {
        REGISTERED.contains(&row.symbol)
    };
    known.then_some(row.function?.0)
}
