//! Blocks and declarations in Go source.

use super::super::{Source, What};
use crate::Budget;
use std::{
    cell::Cell,
    collections::{HashMap, HashSet},
};

pub(super) type Span = (usize, usize);
const MAX_ENTRIES: usize = 128 << 10;

pub(super) struct Work<'a> {
    file: &'a Budget,
    left: Cell<usize>,
}

impl<'a> Work<'a> {
    pub(super) fn new(file: &'a Budget) -> Self {
        Self {
            file,
            left: Cell::new(file.of_file() / 4),
        }
    }

    pub(super) fn spend(&self, count: usize) -> Option<()> {
        let left = self.left.get().checked_sub(count)?;
        if self.file.of_file() <= count {
            return None;
        }
        self.left.set(left);
        self.file.spend(count)
    }
}

pub(super) struct Syntax<'s, 'a> {
    pub source: &'s Source<'a>,
    mates: Vec<u32>,
}

impl<'s, 'a> Syntax<'s, 'a> {
    pub(super) fn read(source: &'s Source<'a>, work: &Work<'_>) -> Option<Self> {
        let mut mates = vec![u32::MAX; source.tokens.len()];
        let mut stack = Vec::new();
        for (at, token) in source.tokens.iter().enumerate() {
            work.spend(1)?;
            match token.what {
                What::Sign(b'(' | b'[' | b'{') => stack.push(at),
                What::Sign(close @ (b')' | b']' | b'}')) => {
                    let open = match close {
                        b')' => b'(',
                        b']' => b'[',
                        _ => b'{',
                    };
                    if let Some(before) = stack.pop().filter(|before| source.is(*before, open)) {
                        mates[at] = before as u32;
                        mates[before] = at as u32;
                    }
                }
                _ => {}
            }
        }
        Some(Self { source, mates })
    }

    pub(super) fn name(&self, at: usize) -> Option<&'a str> {
        match self.source.what(at)? {
            What::Name(name) if name.len() <= crate::crypto::MAX_NAME => Some(name),
            _ => None,
        }
    }

    pub(super) fn mate(&self, at: usize) -> Option<usize> {
        let mate = *self.mates.get(at)?;
        (mate != u32::MAX).then_some(mate as usize)
    }

    pub(super) fn next(&self, at: usize) -> usize {
        self.mate(at).filter(|&mate| mate > at).unwrap_or(at) + 1
    }

    pub(super) fn call_at(&self, mut at: usize) -> Option<usize> {
        if self.source.is(at, b'[') {
            at = self.mate(at)? + 1;
        }
        self.source.is(at, b'(').then_some(at)
    }

    pub(super) fn split(&self, (from, to): Span, work: &Work<'_>) -> Option<Vec<Span>> {
        let (mut at, mut start) = (from, from);
        let mut out = Vec::new();
        while at < to {
            work.spend(1)?;
            if self.source.is(at, b',') {
                out.push((start, at));
                start = at + 1;
            }
            at = self.next(at);
        }
        if start < to {
            out.push((start, to));
        }
        Some(out)
    }

    pub(super) fn bare(&self, (mut from, mut to): Span, work: &Work<'_>) -> Option<Span> {
        while to > from + 2 && self.source.is(from, b'(') && self.mate(from) == Some(to - 1) {
            work.spend(1)?;
            from += 1;
            to -= 1;
        }
        Some((from, to))
    }

    pub(super) fn line_break(&self, at: usize) -> bool {
        if at == 0 || at >= self.source.tokens.len() {
            return true;
        }
        self.source.tokens[at].line > self.source.tokens[at - 1].end_line
            && match self.source.what(at - 1) {
                Some(What::Name(name)) => !matches!(
                    name,
                    "case"
                        | "chan"
                        | "const"
                        | "default"
                        | "defer"
                        | "else"
                        | "for"
                        | "func"
                        | "go"
                        | "if"
                        | "import"
                        | "interface"
                        | "map"
                        | "package"
                        | "range"
                        | "select"
                        | "struct"
                        | "switch"
                        | "type"
                        | "var"
                ),
                Some(What::Text(_) | What::Number(_) | What::Sign(b')' | b']' | b'}')) => true,
                Some(What::Sign(sign @ (b'+' | b'-'))) => at >= 2 && self.source.is(at - 2, sign),
                _ => false,
            }
    }

    pub(super) fn statement(&self, mut at: usize, end: usize, work: &Work<'_>) -> Option<usize> {
        let start = at;
        while at < end {
            work.spend(1)?;
            if at > start && self.line_break(at)
                || matches!(self.source.what(at), Some(What::Sign(b';' | b')' | b'}')))
                || self.source.is(at, b':') && !self.source.is(at + 1, b'=')
            {
                break;
            }
            at = self.next(at);
        }
        Some(at.min(end))
    }

    pub(super) fn left(&self, mut at: usize, work: &Work<'_>) -> Option<usize> {
        while at > 0 && !self.line_break(at) {
            work.spend(1)?;
            let before = at - 1;
            if matches!(
                self.source.what(before),
                Some(
                    What::Name("case" | "if" | "for" | "switch")
                        | What::Sign(b';' | b'{' | b':' | b'=')
                )
            ) {
                break;
            }
            if matches!(self.source.what(before), Some(What::Sign(b'(' | b'['))) {
                break;
            }
            at = self
                .mate(before)
                .filter(|&open| open < before)
                .unwrap_or(before);
        }
        Some(at)
    }

    fn body(&self, mut at: usize, work: &Work<'_>) -> Option<Option<usize>> {
        let start = at;
        while at < self.source.tokens.len() {
            work.spend(1)?;
            match self.source.what(at) {
                Some(What::Sign(b'{')) => return Some(Some(at)),
                Some(What::Sign(b'}' | b')' | b']')) => break,
                _ => {}
            }
            // The Go spec gives an unparenthesized literal with a type name
            // the same opening brace as the statement's block.
            let literal = matches!(self.name(at), Some("map" | "struct" | "interface" | "func"))
                || self.source.is(at, b'[')
                    && (at == start || self.line_break(at) || !self.ends_operand(at - 1));
            if literal {
                if let Some(end) = self.type_end(at, work)? {
                    at = if self.source.is(end, b'{') {
                        self.next(end)
                    } else {
                        end
                    };
                    continue;
                }
            }
            at = self.next(at);
        }
        Some(None)
    }

    fn ends_operand(&self, at: usize) -> bool {
        match self.source.what(at) {
            Some(What::Name(name)) => !matches!(name, "if" | "for" | "switch" | "range" | "chan"),
            Some(What::Text(_) | What::Number(_) | What::Sign(b')' | b']' | b'}')) => true,
            _ => false,
        }
    }

    /// The token after a type. Prefixes each lead to one element or result type.
    pub(super) fn type_end(&self, mut at: usize, work: &Work<'_>) -> Option<Option<usize>> {
        let source = self.source;
        loop {
            work.spend(1)?;
            match source.what(at) {
                Some(What::Sign(b'[') | What::Name("map")) => {
                    if source.what(at) == Some(What::Name("map")) {
                        at += 1;
                    }
                    let Some(end) = self.group_end(at, b'[') else {
                        return Some(None);
                    };
                    at = end;
                }
                Some(What::Name("struct" | "interface")) => {
                    return Some(self.group_end(at + 1, b'{'));
                }
                Some(What::Name("func")) => {
                    let Some(end) = self.group_end(at + 1, b'(') else {
                        return Some(None);
                    };
                    if self.line_break(end)
                        || matches!(
                            source.what(end),
                            None | Some(What::Sign(b'{' | b'}' | b';' | b',' | b')' | b']'))
                        )
                    {
                        return Some(Some(end));
                    }
                    at = end;
                }
                Some(What::Sign(b'*')) => at += 1,
                Some(What::Name("chan")) => {
                    at += 1;
                    if source.is(at, b'<') && source.is(at + 1, b'-') {
                        at += 2;
                    }
                }
                Some(What::Sign(b'<'))
                    if source.is(at + 1, b'-') && self.name(at + 2) == Some("chan") =>
                {
                    at += 3
                }
                Some(What::Sign(b'(')) => return Some(self.group_end(at, b'(')),
                Some(What::Name(_)) => {
                    at += 1;
                    if source.is(at, b'.') && matches!(source.what(at + 1), Some(What::Name(_))) {
                        at += 2;
                    }
                    return Some(if source.is(at, b'[') {
                        self.group_end(at, b'[')
                    } else {
                        Some(at)
                    });
                }
                _ => return Some(None),
            }
        }
    }

    fn group_end(&self, at: usize, open: u8) -> Option<usize> {
        if !self.source.is(at, open) {
            return None;
        }
        self.mate(at).map(|end| end + 1)
    }

    fn hash_type(&self, (from, to): Span) -> bool {
        if to == from + 1 && self.name(from) == Some("Hash") {
            return self
                .source
                .open
                .iter()
                .any(|import| import.path == "crypto");
        }
        to == from + 3
            && self.source.is(from + 1, b'.')
            && self.name(from + 2) == Some("Hash")
            && self
                .name(from)
                .and_then(|name| self.source.imports.get(name))
                .is_some_and(|import| import.path == "crypto")
    }

    fn named(&self, parts: &[Span]) -> Vec<(usize, usize, Option<Span>)> {
        let (mut named, mut ty) = (false, None);
        parts
            .iter()
            .enumerate()
            .rev()
            .filter_map(|(index, &(from, to))| {
                let name = self.name(from)?;
                if to > from + 1 {
                    named = !matches!(name, "func" | "struct" | "interface" | "chan" | "map")
                        && !self.source.is(from + 1, b'.');
                    ty = named.then_some((from + 1, to));
                }
                named.then_some((from, index, ty))
            })
            .collect()
    }

    pub(super) fn signature(
        &self,
        at: usize,
        root: bool,
        work: &Work<'_>,
    ) -> Option<Option<Signature>> {
        let mut head = at + 1;
        let mut declaration = None;
        let mut receiver = None;
        let mut type_params = Vec::new();
        if root {
            if self.name(head).is_some() {
                declaration = Some(head);
                head += 1;
                if self.source.is(head, b'[') {
                    let end = self.mate(head)?;
                    type_params.extend(
                        self.named(&self.split((head + 1, end), work)?)
                            .into_iter()
                            .map(|(name, _, _)| name),
                    );
                    head = end + 1;
                }
            } else if self.source.is(head, b'(') {
                if let Some(end) = self.mate(head) {
                    if self.name(end + 1).is_some() && self.source.is(end + 2, b'(') {
                        let start = head + 1;
                        receiver = (self.name(start).is_some()
                            && (self.name(start + 1).is_some() || self.source.is(start + 1, b'*')))
                        .then_some((start, end));
                        let ty = start + usize::from(receiver.is_some());
                        let bracket = ty + usize::from(self.source.is(ty, b'*')) + 1;
                        if self.source.is(bracket, b'[') {
                            let close = self.mate(bracket)?;
                            type_params.extend(
                                self.split((bracket + 1, close), work)?
                                    .into_iter()
                                    .map(|(name, _)| name),
                            );
                        }
                        head = end + 2;
                    }
                }
            }
        }
        let Some(open) = self.call_at(head) else {
            return Some(None);
        };
        let Some(close) = self.mate(open) else {
            return Some(None);
        };
        let result = close + 1;
        let result_list = self
            .source
            .is(result, b'(')
            .then(|| self.mate(result))
            .flatten();
        if self.line_break(result) {
            return Some(None);
        }
        let body = if let Some(end) = result_list {
            end + 1
        } else if self.source.is(result, b'{') {
            result
        } else if let Some(end) = self.type_end(result, work)? {
            end
        } else {
            return Some(None);
        };
        if !self.source.is(body, b'{') || self.line_break(body) {
            return Some(None);
        }
        let params = self.named(&self.split((open + 1, close), work)?);
        let results = match result_list {
            Some(end) => self.named(&self.split((result + 1, end), work)?),
            None => Vec::new(),
        };
        Some(Some(Signature {
            body,
            result: (result, body),
            declaration,
            receiver,
            type_params,
            type_params_start: declaration.map_or(open, |name| name + 1),
            params,
            results,
        }))
    }

    pub(super) fn factory_type(&self, (from, to): Span) -> bool {
        self.name(from) == Some("func")
            && self.source.is(from + 1, b'(')
            && self.mate(from + 1) == Some(from + 2)
            && from + 3 < to
    }
}

pub(super) struct Signature {
    pub body: usize,
    pub result: Span,
    pub declaration: Option<usize>,
    receiver: Option<Span>,
    type_params: Vec<usize>,
    type_params_start: usize,
    params: Vec<(usize, usize, Option<Span>)>,
    results: Vec<(usize, usize, Option<Span>)>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Value {
    Alias(Span),
    PackageVar(Span),
    Parameter { function: usize, index: usize },
    Type,
    NamedType,
    Open,
}

#[derive(Clone, Copy)]
pub(super) struct Local {
    pub declaration: usize,
    start: usize,
    pub value: Value,
    pub hash: bool,
    pub ty: Option<Span>,
    pub initial: Option<Span>,
}

#[derive(Default)]
struct Block<'a> {
    parent: usize,
    end: usize,
    head: Option<usize>,
    switch_name: Option<usize>,
    function: usize,
    looped: bool,
    names: HashMap<&'a str, Vec<usize>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum WriteOrder {
    Unordered,
    Earlier,
    SameBlock,
    Later,
}

struct Rebinding {
    at: usize,
    after: usize,
    value: Option<Span>,
}

pub(super) struct Scopes<'a> {
    blocks: Vec<Block<'a>>,
    at: Vec<u32>,
    locals: Vec<Local>,
    rebindings: HashMap<usize, Vec<Rebinding>>,
    has_goto: bool,
    pub(super) limited_writes: Option<usize>,
    declarations: HashSet<usize>,
    pub(super) functions: Vec<usize>,
}

impl<'a> Scopes<'a> {
    pub(super) fn read(syntax: &Syntax<'_, 'a>, work: &Work<'_>) -> Option<Self> {
        Self::with_rebindings(syntax, work, false)
    }

    pub(super) fn for_settings(syntax: &Syntax<'_, 'a>, work: &Work<'_>) -> Option<Self> {
        Self::with_rebindings(syntax, work, true)
    }

    fn with_rebindings(syntax: &Syntax<'_, 'a>, work: &Work<'_>, track: bool) -> Option<Self> {
        let source = syntax.source;
        let end = source.tokens.len();
        let mut scopes = Self {
            blocks: vec![Block {
                end,
                ..Block::default()
            }],
            at: vec![0; end],
            locals: Vec::new(),
            rebindings: HashMap::new(),
            has_goto: false,
            limited_writes: None,
            declarations: HashSet::new(),
            functions: Vec::new(),
        };
        let mut stack = vec![0];
        let mut signatures = HashMap::new();
        let mut switches = HashMap::new();
        let mut writes = Vec::new();
        let mut definition_equals = HashSet::new();
        for at in 0..end {
            work.spend(1)?;
            scopes.has_goto |= track && syntax.name(at) == Some("goto");
            while stack.len() > 1 && at >= scopes.blocks[*stack.last()?].end {
                stack.pop();
            }
            let mut block = *stack.last()?;
            if syntax.name(at) == Some("func") {
                if let Some(signature) = syntax.signature(at, block == 0, work)? {
                    if let Some(declaration) = signature.declaration {
                        scopes.functions.push(declaration);
                        scopes.declarations.insert(declaration);
                    }
                    if !signature.type_params.is_empty() {
                        let end = syntax.mate(signature.body)?;
                        block = scopes.block(&mut stack, end, None)?;
                        for &name in &signature.type_params {
                            scopes.declare(
                                syntax,
                                block,
                                name,
                                signature.type_params_start,
                                Value::NamedType,
                                None,
                            )?;
                        }
                    }
                    signatures.entry(signature.body).or_insert(signature);
                }
            }
            if matches!(syntax.name(at), Some("if" | "for" | "switch")) && block != 0 {
                if let Some(body) = syntax.body(at + 1, work)? {
                    if let Some(close) = syntax.mate(body) {
                        let mut end = close + 1;
                        while syntax.name(end) == Some("else") {
                            work.spend(1)?;
                            let Some(next) = syntax.body(end + 1, work)? else {
                                break;
                            };
                            let Some(close) = syntax.mate(next) else {
                                break;
                            };
                            end = close + 1;
                        }
                        block = scopes.block(&mut stack, end, Some(body))?;
                        scopes.blocks[block].looped |= syntax.name(at) == Some("for");
                    }
                }
            }
            if matches!(syntax.name(at), Some("case" | "default")) && block != 0 {
                let outer_end = scopes.blocks[block].end;
                let colon = syntax.statement(at + 1, outer_end, work)?;
                if source.is(colon, b':') {
                    let mut end = colon + 1;
                    while end < outer_end {
                        work.spend(1)?;
                        if matches!(syntax.name(end), Some("case" | "default")) {
                            break;
                        }
                        end = syntax.next(end);
                    }
                    let parent = block;
                    block = scopes.block(&mut stack, end, Some(colon))?;
                    if let Some(name_at) = scopes.blocks[parent].switch_name {
                        let ty = Some((at + 1, colon));
                        scopes.declare(syntax, block, name_at, colon + 1, Value::Open, ty)?;
                    }
                }
            }
            if source.is(at, b'{') {
                if let Some(close) = syntax.mate(at) {
                    block = scopes.block(&mut stack, close, None)?;
                    scopes.blocks[block].switch_name = switches.remove(&at);
                    if let Some(signature) = signatures.remove(&at) {
                        scopes.blocks[block].function = block;
                        scopes.blocks[block].looped = false;
                        for (name, index, ty) in signature.params {
                            let value = signature.declaration.map_or(Value::Open, |function| {
                                Value::Parameter { function, index }
                            });
                            scopes.declare(syntax, block, name, at + 1, value, ty)?;
                        }
                        for (name, _, ty) in signature.results {
                            scopes.declare(syntax, block, name, at + 1, Value::Open, ty)?;
                        }
                        if let Some((name, end)) = signature.receiver {
                            scopes.declare(
                                syntax,
                                block,
                                name,
                                at + 1,
                                Value::Open,
                                Some((name + 1, end)),
                            )?;
                        }
                    }
                }
            }
            scopes.at[at] = block as u32;
            if let Some(kind @ ("var" | "const" | "type")) = syntax.name(at) {
                if at > 0 && source.is(at - 1, b'(') && kind == "type" && source.is(at + 1, b')') {
                    continue;
                }
                let (mut first, end) = if source.is(at + 1, b'(') {
                    (at + 2, syntax.mate(at + 1).unwrap_or(at + 2))
                } else {
                    (
                        at + 1,
                        syntax.statement(at + 1, scopes.end(block, at), work)?,
                    )
                };
                while first < end {
                    let last = syntax.statement(first, end, work)?;
                    scopes.definition(
                        syntax,
                        block,
                        kind,
                        (first, last),
                        &mut definition_equals,
                        work,
                    )?;
                    first = last + usize::from(source.is(last, b';') || last == first);
                }
            }
            if source.is(at, b'=')
                && !source.is(at + 1, b'=')
                && !definition_equals.contains(&at)
                && at > 0
            {
                let previous = source.what(at - 1);
                let short = previous == Some(What::Sign(b':'));
                if matches!(previous, Some(What::Sign(b'=' | b'!')))
                    || (!short && scopes.limited_writes.is_some())
                {
                    continue;
                }
                let compound = matches!(
                    previous,
                    Some(What::Sign(
                        b'+' | b'-' | b'*' | b'/' | b'%' | b'&' | b'|' | b'^' | b'<' | b'>'
                    ))
                );
                let mut operator = at - usize::from(short || compound);
                if compound
                    && operator > 0
                    && matches!(source.what(operator), Some(What::Sign(b'<' | b'>' | b'^')))
                    && matches!(
                        source.what(operator - 1),
                        Some(What::Sign(b'<' | b'>' | b'&'))
                    )
                {
                    operator -= 1;
                }
                if compound
                    && matches!(previous, Some(What::Sign(b'<' | b'>')))
                    && operator == at - 1
                {
                    continue;
                }
                let first = syntax.left(operator, work)?;
                let parts = syntax.split((first, operator), work)?;
                if short {
                    let end = syntax.statement(at + 1, scopes.end(block, at), work)?;
                    if end >= at + 5
                        && syntax.name(end - 2) == Some("type")
                        && source.is(end - 3, b'(')
                        && source.is(end - 1, b')')
                    {
                        if let Some(body) = scopes.blocks[block].head.filter(|&body| body == end) {
                            if let Some(&(name, _)) = parts.first() {
                                switches.insert(body, name);
                            }
                        }
                        continue;
                    }
                    let values = syntax.split((at + 1, end), work)?;
                    for (index, &(name, after)) in parts.iter().enumerate() {
                        if after != name + 1 {
                            continue;
                        }
                        if let Some(binding) = syntax
                            .name(name)
                            .and_then(|word| scopes.in_block(block, word, at))
                        {
                            if scopes.limited_writes.is_some() {
                                continue;
                            }
                            let value = (values.len() == parts.len()
                                && syntax.name(at + 1) != Some("range"))
                            .then(|| values[index]);
                            let write = track.then_some(Rebinding {
                                at: name,
                                after: end,
                                value,
                            });
                            writes.push((name, Some(binding), write));
                        } else {
                            let value = if values.len() == parts.len()
                                && syntax.name(at + 1) != Some("range")
                            {
                                Value::Alias(values[index])
                            } else {
                                Value::Open
                            };
                            scopes.declare(syntax, block, name, end, value, None)?;
                        }
                    }
                } else {
                    let assigned = if track && !compound {
                        let after = syntax.statement(at + 1, scopes.end(block, at), work)?;
                        let values = syntax.split((at + 1, after), work)?;
                        (values.len() == parts.len()).then_some((after, values))
                    } else {
                        None
                    };
                    for (index, part) in parts.into_iter().enumerate() {
                        let (name, mut after) = syntax.bare(part, work)?;
                        let direct = after == name + 1;
                        while after > name && source.is(after - 1, b']') {
                            work.spend(1)?;
                            let Some(open) = syntax.mate(after - 1).filter(|&open| open >= name)
                            else {
                                break;
                            };
                            after = open;
                        }
                        if after == name + 1 && syntax.name(name).is_some() {
                            let write = (track && direct).then(|| {
                                let (after, value) =
                                    assigned.as_ref().map_or((at + 1, None), |(after, values)| {
                                        (*after, Some(values[index]))
                                    });
                                Rebinding {
                                    at: name,
                                    after,
                                    value,
                                }
                            });
                            writes.push((name, None, write));
                        }
                    }
                }
            }
            if scopes.limited_writes.is_some() {
                continue;
            }
            if source.is(at, b'&') && !source.is(at + 1, b'&') {
                let from = at + 1;
                let to = if source.is(from, b'(') {
                    syntax.next(from)
                } else {
                    from + 1
                };
                let (name, after) = syntax.bare((from, to), work)?;
                if after == name + 1 && syntax.name(name).is_some() {
                    let write = track.then_some(Rebinding {
                        at: name,
                        after,
                        value: None,
                    });
                    writes.push((name, None, write));
                }
            }
            if let Some(What::Sign(sign @ (b'+' | b'-'))) = source.what(at) {
                if at > 0
                    && source.is(at + 1, sign)
                    && syntax.name(at - 1).is_some()
                    && (at < 2 || !source.is(at - 2, b'.'))
                {
                    let write = track.then_some(Rebinding {
                        at: at - 1,
                        after: at + 2,
                        value: None,
                    });
                    writes.push((at - 1, None, write));
                }
            }
            if writes.len() > MAX_ENTRIES {
                if !track {
                    return None;
                }
                scopes.limited_writes.get_or_insert(at);
                writes.clear();
            }
        }
        if scopes.limited_writes.is_some() {
            return Some(scopes);
        }
        for (at, binding, write) in writes {
            work.spend(1)?;
            let binding = match (binding, syntax.name(at)) {
                (None, Some(name)) => scopes.find(at, name, work)?,
                _ => binding,
            };
            if let Some(id) = binding {
                let local = &mut scopes.locals[id];
                local.value = Value::Open;
                if let Some(write) = write {
                    scopes
                        .rebindings
                        .entry(local.declaration)
                        .or_default()
                        .push(write);
                }
            }
        }
        for writes in scopes.rebindings.values_mut() {
            writes.sort_unstable_by_key(|write| (write.after, write.at));
        }
        Some(scopes)
    }

    fn block(&mut self, stack: &mut Vec<usize>, end: usize, head: Option<usize>) -> Option<usize> {
        let id = self.blocks.len();
        if id == MAX_ENTRIES {
            return None;
        }
        let parent = *stack.last()?;
        self.blocks.push(Block {
            parent,
            end,
            head,
            function: self.blocks[parent].function,
            looped: self.blocks[parent].looped,
            ..Block::default()
        });
        stack.push(id);
        Some(id)
    }

    fn end(&self, block: usize, at: usize) -> usize {
        let current = &self.blocks[block];
        current
            .head
            .filter(|&head| at < head)
            .unwrap_or(current.end)
    }

    fn declare(
        &mut self,
        syntax: &Syntax<'_, 'a>,
        block: usize,
        at: usize,
        start: usize,
        value: Value,
        ty: Option<Span>,
    ) -> Option<()> {
        let Some(name) = syntax.name(at).filter(|&name| name != "_") else {
            return Some(());
        };
        if self.locals.len() == MAX_ENTRIES {
            return None;
        }
        self.declarations.insert(at);
        self.blocks[block]
            .names
            .entry(name)
            .or_default()
            .push(self.locals.len());
        let start = if block == 0 { 0 } else { start };
        let initial = match value {
            Value::Alias(span) | Value::PackageVar(span) => Some(span),
            _ => None,
        };
        self.locals.push(Local {
            declaration: at,
            start,
            value,
            hash: !matches!(value, Value::Type | Value::NamedType)
                && ty.is_some_and(|span| syntax.hash_type(span)),
            ty,
            initial,
        });
        Some(())
    }

    fn definition(
        &mut self,
        syntax: &Syntax<'_, 'a>,
        block: usize,
        kind: &str,
        (first, last): Span,
        equals: &mut HashSet<usize>,
        work: &Work<'_>,
    ) -> Option<()> {
        let source = syntax.source;
        if kind == "type" {
            let mut value_at = first + 1;
            value_at += usize::from(source.is(value_at, b'='));
            let value = if syntax.factory_type((value_at, last)) {
                Value::Type
            } else {
                Value::NamedType
            };
            return self.declare(
                syntax,
                block,
                first,
                first + 1,
                value,
                Some((value_at, last)),
            );
        }
        let mut equal = first;
        while equal < last && !source.is(equal, b'=') {
            work.spend(1)?;
            equal = syntax.next(equal);
        }
        let names = syntax.split((first, equal.min(last)), work)?;
        let values = if equal < last {
            equals.insert(equal);
            syntax.split((equal + 1, last), work)?
        } else {
            Vec::new()
        };
        let ty = names
            .last()
            .and_then(|&(from, to)| (to > from + 1).then_some((from + 1, to)));
        for (index, &(name, _)) in names.iter().enumerate() {
            let value = if values.len() == names.len() {
                if block == 0 && kind == "var" {
                    Value::PackageVar(values[index])
                } else {
                    Value::Alias(values[index])
                }
            } else {
                Value::Open
            };
            self.declare(syntax, block, name, last, value, ty)?;
        }
        Some(())
    }

    fn in_block(&self, block: usize, name: &str, at: usize) -> Option<usize> {
        let ids = self.blocks[block].names.get(name)?;
        let before = ids.partition_point(|&id| self.locals[id].start <= at);
        before.checked_sub(1).map(|before| ids[before])
    }

    fn find(&self, at: usize, name: &str, work: &Work<'_>) -> Option<Option<usize>> {
        let mut block = self.at.get(at).copied().unwrap_or(0) as usize;
        loop {
            work.spend(1 + name.len() / 16)?;
            if let Some(id) = self.in_block(block, name, at) {
                return Some(Some(id));
            }
            if block == 0 {
                return Some(None);
            }
            block = self.blocks[block].parent;
        }
    }

    pub(super) fn package_declares(&self, name: &str) -> bool {
        self.blocks[0].names.contains_key(name)
    }

    pub(super) fn local(&self, at: usize, name: &str, work: &Work<'_>) -> Option<Option<Local>> {
        Some(self.find(at, name, work)?.map(|id| {
            let mut local = self.locals[id];
            if self.limited_writes.is_some()
                && matches!(local.value, Value::Alias(_) | Value::PackageVar(_))
            {
                local.value = Value::Open;
            }
            local
        }))
    }

    /// Follows assignments in the same lexical block. Other reaching writes are open.
    pub(super) fn reaching(&self, local: Local, at: usize) -> Option<Span> {
        let Some(writes) = self.rebindings.get(&local.declaration) else {
            return local.initial;
        };
        if self.has_goto {
            return None;
        }
        let before = writes.partition_point(|write| write.after <= at);
        match writes[..before].last() {
            Some(write) if self.at[write.at] == self.at[at] => write.value,
            None if self.at[local.declaration] == self.at[at] => local.initial,
            _ => None,
        }
    }

    pub(super) fn write_order(&self, at: usize, after: usize, read: usize) -> WriteOrder {
        let write_block = self.at[at] as usize;
        let read_block = self.at[read] as usize;
        let function = self.blocks[read_block].function;
        if self.has_goto
            || function == 0
            || function != self.blocks[write_block].function
            || self.blocks[read_block].looped
        {
            WriteOrder::Unordered
        } else if after > read {
            WriteOrder::Later
        } else if write_block == read_block {
            WriteOrder::SameBlock
        } else {
            WriteOrder::Earlier
        }
    }

    pub(super) fn possible_values(
        &self,
        local: Local,
        at: usize,
        work: &Work<'_>,
    ) -> Option<impl Iterator<Item = Span> + '_> {
        let writes = self
            .rebindings
            .get(&local.declaration)
            .map_or(&[][..], Vec::as_slice);
        let before = writes.partition_point(|write| write.after <= at);
        work.spend(before + usize::from(local.initial.is_some()))?;
        Some(
            local
                .initial
                .into_iter()
                .chain(writes[..before].iter().filter_map(|write| write.value)),
        )
    }

    pub(super) fn declares(&self, at: usize) -> bool {
        self.declarations.contains(&at)
    }
}
