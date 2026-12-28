//! Type information that is written in the same source file.

use super::{library_path, target, Kind, Source, Target, MAX_INSIDE, SPENT};
use std::{
    collections::{BTreeSet, HashMap},
    ops::Range,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Ty<'a> {
    Library(Target),
    Local(&'a str),
}

pub(super) type Names<'a> = HashMap<&'a str, Option<Ty<'a>>>;

pub(super) struct Types<'a> {
    pub(super) braces: Vec<usize>,
    pub(super) bodies: HashMap<usize, Names<'a>>,
    fields: HashMap<(&'a str, &'a str), Option<Ty<'a>>>,
    returns: HashMap<(Option<&'a str>, &'a str), Option<Ty<'a>>>,
    locals: HashMap<&'a str, Vec<Range<usize>>>,
    generated: BTreeSet<&'a str>,
}

/// Rust items may be used anywhere in their enclosing block.
impl<'a> Types<'a> {
    pub(super) fn new(source: &Source<'a>) -> Result<Self, &'static str> {
        source
            .budget
            .spend(source.tokens.len() * (size_of::<usize>() + 3))
            .ok_or(SPENT)?;
        let mut types = Self {
            braces: source.pairs(),
            bodies: HashMap::new(),
            fields: HashMap::new(),
            returns: HashMap::new(),
            locals: HashMap::new(),
            generated: BTreeSet::new(),
        };
        let mut modules = Vec::new();
        let mut blocks: Vec<_> = std::iter::once(0..source.tokens.len()).collect();
        for at in 0..source.tokens.len() {
            while modules.last().is_some_and(|&(end, _)| end <= at) {
                modules.pop();
            }
            while blocks.len() > 1 && blocks.last().is_some_and(|block| block.end <= at) {
                blocks.pop();
            }
            match source.next(at) {
                (
                    Some(Kind::Word("struct" | "enum" | "union" | "trait")),
                    Some(Kind::Word(word)),
                    _,
                ) => {
                    let block = blocks.last().expect("file scope");
                    types.locals.entry(word).or_default().push(block.clone());
                }
                (Some(Kind::Word("mod")), Some(Kind::Word(module)), Some(Kind::Sign(b'{'))) => {
                    modules.push((types.braces[at + 2], module))
                }
                (Some(Kind::Word(word)), Some(Kind::Sign(b'!')), _)
                    if is!(word.as_bytes(), b"include_proto") =>
                {
                    let direct = at >= 2
                        && source.kind(at - 1) == Some(Kind::Path)
                        && matches!(source.kind(at - 2), Some(Kind::Word(word)) if is!(word.as_bytes(), b"tonic"));
                    let imported = library_path(source, at)?
                        .is_some_and(|(path, _)| is!(path.as_bytes(), b"tonic::include_proto"));
                    if direct || imported {
                        if let Some(&(_, module)) = modules.last() {
                            types.generated.insert(module);
                        }
                    }
                }
                _ => {}
            }
            if source.kind(at) == Some(Kind::Sign(b'{')) {
                blocks.push(at..types.braces[at]);
            }
        }
        let mut owners = Vec::new();
        for at in 0..source.tokens.len() {
            while owners.last().is_some_and(|&(end, _, _)| end <= at) {
                owners.pop();
            }
            match source.next(at) {
                (Some(Kind::Word("impl")), _, _) => {
                    let first = skip_angles(source, at + 1);
                    let body = body(source, first);
                    let mut ty = first;
                    for part in first..body {
                        if source.kind(part) == Some(Kind::Word("where")) {
                            break;
                        }
                        if source.kind(part) == Some(Kind::Word("for")) {
                            ty = part + 1;
                        }
                    }
                    if source.kind(body) == Some(Kind::Sign(b'{')) {
                        let owner = match types.ty(source, ty)? {
                            Some(Ty::Local(owner)) => Some(owner),
                            _ => None,
                        };
                        owners.push((types.braces[body], body, owner));
                    }
                }
                (Some(Kind::Word("struct")), Some(Kind::Word(owner)), _) => {
                    let start = skip_angles(source, at + 2);
                    if source.kind(start) == Some(Kind::Sign(b'{')) {
                        let end = types.braces[start];
                        let fields = types.names(source, start + 1, end)?;
                        for (field, ty) in fields {
                            types.fields.insert((owner, field), ty);
                        }
                    }
                }
                (Some(Kind::Word("fn")), Some(Kind::Word(word)), _) => {
                    let open = skip_angles(source, at + 2);
                    let Some(close) = source
                        .close(open)
                        .filter(|_| source.kind(open) == Some(Kind::Sign(b'(')))
                    else {
                        continue;
                    };
                    let first = close + 1;
                    let owner = owners
                        .last()
                        .filter(|&&(_, body, _)| body < at)
                        .and_then(|&(_, _, owner)| owner);
                    let returns = if matches!(
                        source.next(first),
                        (Some(Kind::Sign(b'-')), Some(Kind::Sign(b'>')), _)
                    ) {
                        if source.kind(first + 2) == Some(Kind::Word("Self")) {
                            owner.map(Ty::Local)
                        } else {
                            types.ty(source, first + 2)?
                        }
                    } else {
                        None
                    };
                    types
                        .returns
                        .entry((owner, word))
                        .and_modify(|ty| {
                            if *ty != returns {
                                *ty = None;
                            }
                        })
                        .or_insert(returns);
                    let body = body(source, first);
                    if source.kind(body) == Some(Kind::Sign(b'{')) {
                        let mut names = types.names(source, open + 1, close)?;
                        for ty in names.values_mut() {
                            // A type parameter hides a type of the same name.
                            source.budget.spend(open - at).ok_or(SPENT)?;
                            if let Some(Ty::Local(word)) = *ty {
                                if (at + 2..open)
                                    .any(|at| source.kind(at) == Some(Kind::Word(word)))
                                {
                                    *ty = None;
                                }
                            }
                        }
                        if let Some(owner) = owner {
                            names.insert("self", Some(Ty::Local(owner)));
                        }
                        types.bodies.insert(body, names);
                    }
                }
                _ => {}
            }
        }
        Ok(types)
    }

    pub(super) fn names(
        &self,
        source: &Source<'a>,
        mut at: usize,
        end: usize,
    ) -> Result<Names<'a>, &'static str> {
        let mut names = Names::new();
        while at < end {
            source.budget.spend(1).ok_or(SPENT)?;
            if let (Some(Kind::Word(word)), Some(Kind::Sign(b':')), _) = source.next(at) {
                names.insert(word, self.ty(source, at + 2)?);
            }
            if source.kind(at) == Some(Kind::Sign(b'(' | b'<')) {
                at = source.close(at).unwrap_or(at);
            }
            at += 1;
        }
        Ok(names)
    }

    pub(super) fn field(&self, owner: Option<Ty<'a>>, field: &str) -> Option<Ty<'a>> {
        let Ty::Local(owner) = owner? else {
            return None;
        };
        self.fields.get(&(owner, field)).copied().flatten()
    }

    pub(super) fn generated(&self, source: &Source, path: &str) -> Result<bool, &'static str> {
        let Some((prefix, ty)) = path.rsplit_once("::") else {
            return Ok(false);
        };
        let blocks = self.locals.get(ty).map_or(0, Vec::len);
        source.budget.spend(path.len() + blocks).ok_or(SPENT)?;
        // Only a type that the file itself has in that module is its own.
        let module = prefix.rsplit("::").next();
        if self.locals.get(ty).is_some_and(|blocks| {
            blocks.iter().any(|block| {
                matches!(super::before(source, block.start), Some(Kind::Word(word)) if Some(word) == module)
            })
        }) {
            return Ok(false);
        }
        let client = ty.as_bytes().ends_with(&bytes!(b"Client"))
            && prefix.as_bytes().ends_with(&bytes!(b"_client"));
        Ok(client
            || (ty.starts_with(char::is_uppercase)
                && prefix.split("::").any(|part| self.generated.contains(part))))
    }

    pub(super) fn shadows(
        &self,
        source: &Source,
        at: usize,
        word: &str,
    ) -> Result<bool, &'static str> {
        let Some(blocks) = self.locals.get(word) else {
            return Ok(false);
        };
        let imports = source.imports.get(word).map_or(&[][..], Vec::as_slice);
        source
            .budget
            .spend(blocks.len() + imports.len())
            .ok_or(SPENT)?;
        let Some(local) = blocks
            .iter()
            .filter(|block| block.contains(&at))
            .map(Range::len)
            .min()
        else {
            return Ok(false);
        };
        // Both in one block is a stand-in for a build that leaves the library out.
        Ok(!imports
            .iter()
            .any(|import| import.around.contains(&at) && import.around.len() <= local))
    }

    pub(super) fn ty(
        &self,
        source: &Source<'a>,
        mut at: usize,
    ) -> Result<Option<Ty<'a>>, &'static str> {
        while matches!(
            source.kind(at),
            Some(Kind::Sign(b'&') | Kind::Word("mut") | Kind::Path)
        ) {
            source.budget.spend(1).ok_or(SPENT)?;
            at += 1;
        }
        if let Some(Kind::Word(word)) = source.kind(at) {
            if super::before(source, at) != Some(Kind::Path) && self.shadows(source, at, word)? {
                return Ok(Some(Ty::Local(word)));
            }
        }
        if let Some((path, _)) = library_path(source, at)? {
            if let Some((role, None)) = target(&path) {
                return Ok(Some(Ty::Library(role)));
            }
            if self.generated(source, &path)? {
                return Ok(Some(Ty::Library(Target::Tonic)));
            }
        }
        Ok(source.written(at).and_then(|written| {
            if written.parts.len() < 2 {
                return None;
            }
            let word = *written.parts.last()?;
            self.locals
                .get_key_value(word)
                .map(|(&word, _)| Ty::Local(word))
        }))
    }

    pub(super) fn returned(&self, owner: Option<&str>, function: &str) -> Option<Ty<'a>> {
        self.returns.get(&(owner, function)).copied().flatten()
    }

    pub(super) fn option_map(
        &self,
        source: &Source<'a>,
        at: usize,
        some: &str,
    ) -> Result<Option<(usize, &'a str, Ty<'a>)>, &'static str> {
        if source.imports.contains_key(some)
            || self.returns.contains_key(&(None, some))
            || self.shadows(source, at, some)?
        {
            return Ok(None);
        }
        let Some(close) = source.close(at + 1) else {
            return Ok(None);
        };
        if !matches!(source.next(close + 1),
            (Some(Kind::Sign(b'.')), Some(Kind::Word(method)), Some(Kind::Sign(b'(')))
                if is!(method.as_bytes(), b"map"))
        {
            return Ok(None);
        }
        let open = close + 4;
        let (Some(Kind::Sign(b'|')), Some(Kind::Word(parameter)), Some(Kind::Sign(b'|'))) =
            source.next(open)
        else {
            return Ok(None);
        };
        let start = at + 2;
        let Some(written) = source.written(start) else {
            return Ok(None);
        };
        let end = if source.kind(written.end) == Some(Kind::Sign(b'(')) {
            source.close(written.end).map(|end| end + 1)
        } else {
            Some(written.end)
        };
        if end == Some(close) {
            if let Some(ty @ Ty::Local(_)) = self.initializer(source, start)? {
                return Ok(Some((open, parameter, ty)));
            }
        }
        Ok(None)
    }

    pub(super) fn initializer(
        &self,
        source: &Source<'a>,
        at: usize,
    ) -> Result<Option<Ty<'a>>, &'static str> {
        let ty = self.beginning(source, at)?;
        // What follows, such as another call, can have any type.
        if matches!(ty, Some(Ty::Local(_))) {
            let mut end = source.written(at).map_or(at + 1, |written| written.end);
            end = match source.kind(end) {
                Some(Kind::Sign(b'(')) => source.close(end).map_or(end, |close| close + 1),
                Some(Kind::Sign(b'{')) => self.braces[end] + 1,
                _ => end,
            };
            if !is_end(source, end) {
                return Ok(None);
            }
        }
        Ok(ty)
    }

    /// The type of the first name or call of an expression.
    fn beginning(&self, source: &Source<'a>, at: usize) -> Result<Option<Ty<'a>>, &'static str> {
        if let (Some(Kind::Word(word)), Some(Kind::Sign(b'(')), _) = source.next(at) {
            if !source.imports.contains_key(word) {
                if let Some(ty) = self.returned(None, word) {
                    return Ok(Some(ty));
                }
            }
        }
        let written = source.written(at);
        let called = written
            .as_ref()
            .filter(|written| source.kind(written.end) == Some(Kind::Sign(b'(')));
        if let Some(written) = called {
            if let [owner, member] = &written.parts[..] {
                if self.shadows(source, at, owner)? {
                    return Ok(self.returned(Some(owner), member));
                }
            }
        }
        if let Some(Kind::Word(word)) = source.kind(at) {
            if super::before(source, at) != Some(Kind::Path) && self.shadows(source, at, word)? {
                return Ok(Some(Ty::Local(word)));
            }
        }
        if let Some((path, _)) = library_path(source, at)? {
            if let Some((role, _)) = target(&path) {
                return Ok(Some(Ty::Library(role)));
            }
        }
        if called.is_some() {
            return Ok(None);
        }
        if let Some(written) = written.filter(|written| written.parts.len() > 1) {
            if let Some(word) = written
                .parts
                .iter()
                .rev()
                .find(|word| self.locals.contains_key(**word))
            {
                return Ok(Some(Ty::Local(word)));
            }
        }
        self.ty(source, at)
    }
}

fn skip_angles(source: &Source, at: usize) -> usize {
    if source.kind(at) == Some(Kind::Sign(b'<')) {
        return source.close(at).map_or(at, |end| end + 1);
    }
    at
}

/// Whether an expression ends here, with or without `.await` and `?`.
pub(super) fn is_end(source: &Source, mut at: usize) -> bool {
    if matches!(
        source.next(at),
        (Some(Kind::Sign(b'.')), Some(Kind::Word("await")), _)
    ) {
        at += 2;
    }
    at += usize::from(source.kind(at) == Some(Kind::Sign(b'?')));
    matches!(
        source.kind(at),
        Some(Kind::Sign(b';' | b')' | b',' | b'}')) | None
    )
}

fn body(source: &Source, at: usize) -> usize {
    source.until(at, |kind| matches!(kind, Kind::Sign(b'{' | b';')))
}

/// The braces of an `if`, a `while` or a `for`, after what it goes by.
pub(super) fn block(source: &Source, pairs: &[usize], mut at: usize) -> usize {
    let limit = source.tokens.len().min(at + MAX_INSIDE);
    while at < limit {
        if source.budget.spend(1).is_none() {
            break;
        }
        match source.kind(at) {
            Some(Kind::Sign(b'(')) => at = source.close(at).unwrap_or(at),
            // Braces that others follow belong to the expression.
            Some(Kind::Sign(b'{')) => match source.kind(pairs[at] + 1) {
                Some(Kind::Sign(b'{' | b'.' | b'?')) => at = pairs[at],
                _ => return at,
            },
            _ => {}
        }
        at += 1;
    }
    at
}

pub(super) fn closure_end(source: &Source, pairs: &[usize], mut at: usize) -> usize {
    let limit = source.tokens.len().min(at + MAX_INSIDE);
    if source.kind(at) == Some(Kind::Sign(b'{')) {
        return pairs[at];
    }
    while at < limit {
        if source.budget.spend(1).is_none() {
            break;
        }
        match source.kind(at) {
            Some(Kind::Sign(b',' | b';' | b')' | b'}' | b']')) => break,
            Some(Kind::Sign(b'{')) => at = pairs[at],
            Some(Kind::Sign(b'(')) => {
                at = source.close(at).unwrap_or(at);
            }
            _ => {}
        }
        at += 1;
    }
    at.min(source.tokens.len())
}
