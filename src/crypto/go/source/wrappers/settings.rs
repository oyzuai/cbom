use super::scopes::{Scopes, Span, Syntax, Value, Work};
use crate::crypto::go::source::{hash, named, tls, Algorithm, Checks, File, Found, Source, What};
use crate::crypto::settings::names::suite;
use std::{
    borrow::Cow,
    collections::{BTreeSet, HashMap, HashSet},
    rc::Rc,
};

const STEPS: usize = 32;
const UNREAD: &str = "Go cryptography settings were not all read";

#[derive(Default)]
pub(in crate::crypto::go::source) struct Settings {
    pub found: Vec<Found>,
    pub checks: HashSet<usize>,
    pub unrelated: HashSet<usize>,
    pub unread: BTreeSet<&'static str>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Tls,
    Certificate,
    Signature,
    Uint16,
    Struct(Span),
    Text,
    Other,
}

#[derive(Clone, Copy)]
enum Field {
    Checks,
    Suites,
    Signature,
}

impl Field {
    fn named(name: &str) -> Option<Self> {
        Some(match name {
            "InsecureSkipVerify" => Self::Checks,
            "CipherSuites" => Self::Suites,
            "SignatureAlgorithm" => Self::Signature,
            _ => return None,
        })
    }

    fn name(self) -> &'static str {
        match self {
            Self::Checks => "InsecureSkipVerify",
            Self::Suites => "CipherSuites",
            Self::Signature => "SignatureAlgorithm",
        }
    }

    fn kind(self) -> Kind {
        match self {
            Self::Checks | Self::Suites => Kind::Tls,
            Self::Signature => Kind::Certificate,
        }
    }

    fn unread(self) -> &'static str {
        match self {
            Self::Checks => {
                "Go cryptography settings: a TLS certificate check is chosen at runtime"
            }
            Self::Suites => "Go cryptography settings: a TLS cipher suite choice could not be read",
            Self::Signature => {
                "Go cryptography settings: an X.509 signature choice could not be read"
            }
        }
    }
}

pub(in crate::crypto::go::source) fn read(
    source: &Source<'_>,
    file: &File<'_>,
    room: &mut dyn FnMut(&Found) -> bool,
) -> Settings {
    let mut report = Settings::default();
    if !source
        .paths
        .iter()
        .any(|path| *path == "crypto/x509" || is_tls(path))
        || !source
            .tokens
            .iter()
            .any(|token| matches!(token.what, What::Name(name) if Field::named(name).is_some()))
    {
        return report;
    }
    if walk(source, file, room, &mut report).is_none() {
        report.unread.insert(UNREAD);
    }
    report
}

fn walk(
    source: &Source<'_>,
    file: &File<'_>,
    room: &mut dyn FnMut(&Found) -> bool,
    report: &mut Settings,
) -> Option<()> {
    let work = Work::new(file.budget);
    let syntax = Syntax::read(source, &work)?;
    let scopes = Scopes::read(&syntax, &work)?;
    let mut results = HashMap::new();
    for &at in &scopes.functions {
        if let Some(signature) = syntax.signature(at - 1, true, &work)? {
            results.insert(syntax.name(at)?, signature.result);
        }
    }
    let mut reader = Reader {
        syntax,
        scopes,
        work,
        results,
        copied: HashSet::new(),
        most: source.tokens.len() * 4 + 256,
    };
    for (at, token) in source.tokens.iter().enumerate() {
        if token.what != What::Name("copy") {
            continue;
        }
        if let Some(dest) = reader.copy_destination(at)? {
            if let Some(target) = reader.target(dest, report)? {
                if matches!(target.field, Field::Suites) {
                    report.unread.insert(target.field.unread());
                }
            }
            reader.record_copy(dest, 0)?;
        }
    }
    let mut stack = Vec::<(usize, Option<(Kind, usize)>)>::new();
    let mut caller = None;
    let mut start = 0;
    for at in 0..source.tokens.len() {
        reader.work.spend(1)?;
        match source.what(at)? {
            What::Name("func" | "type" | "var" | "const") if stack.is_empty() => {
                let next = (source.what(at) == Some(What::Name("func")))
                    .then(|| source.declared(at))
                    .flatten();
                if next.is_some() || source.what(at) != Some(What::Name("func")) {
                    caller = next.map(Rc::<str>::from);
                    start = at;
                }
            }
            What::Sign(open @ (b'{' | b'(' | b'[')) => {
                let mut literal = None;
                if open == b'{' {
                    if let Some(shape) = reader.literal(at)? {
                        literal = Some(shape);
                    } else if matches!(
                        source.what(at.saturating_sub(1)),
                        Some(What::Sign(b'{' | b',' | b':'))
                    ) {
                        literal = stack.last().and_then(|&(_, shape)| {
                            shape.and_then(|(kind, depth)| Some((kind, depth.checked_sub(1)?)))
                        });
                    }
                }
                stack.push((at, literal));
            }
            What::Sign(b'}' | b')' | b']') => {
                stack.pop();
            }
            What::Sign(b'=') if !source.is(at + 1, b'=') => {
                let Some((operator, plain)) = reader.assignment(at) else {
                    continue;
                };
                let left = reader.syntax.left(operator, &reader.work)?;
                let targets = reader.syntax.split((left, operator), &reader.work)?;
                let mut values = None;
                for (index, target) in targets.iter().copied().enumerate() {
                    let Some(target) = reader.target(target, report)? else {
                        continue;
                    };
                    if values.is_none() {
                        let end =
                            reader
                                .syntax
                                .statement(at + 1, source.tokens.len(), &reader.work)?;
                        values = Some(reader.syntax.split((at + 1, end), &reader.work)?);
                    }
                    let values = values.as_ref()?;
                    let value = (plain && values.len() == targets.len()).then(|| values[index]);
                    let mut site = Site {
                        at: target.at,
                        caller: &caller,
                        room,
                        report,
                        file,
                        start,
                    };
                    if target.known || !reader.is_other_value(value)? {
                        reader.setting(target.field, value, target.indexed, &mut site)?;
                    }
                }
            }
            What::Sign(b'&') if reader.unary_address(at) => {
                if let Some(target) = reader.address_target(at, report)? {
                    report.unread.insert(target.field.unread());
                }
            }
            What::Sign(sign @ (b'+' | b'-')) if source.is(at + 1, sign) => {
                let left = reader.syntax.left(at, &reader.work)?;
                if let Some(target) = reader.target((left, at), report)? {
                    report.unread.insert(target.field.unread());
                }
            }
            What::Name(name)
                if source.is(at + 1, b':')
                    && matches!(
                        at.checked_sub(1).and_then(|at| source.what(at)),
                        Some(What::Sign(b'{' | b','))
                    ) =>
            {
                let Some(&(open, shape)) = stack.last() else {
                    continue;
                };
                let Some(field) = Field::named(name).filter(|_| source.is(open, b'{')) else {
                    continue;
                };
                let known = shape == Some((field.kind(), 0));
                if !known && (matches!(field, Field::Checks) || !reader.possible(shape, field)?) {
                    continue;
                }
                let from = at + 2;
                let mut end = from;
                let close = reader.syntax.mate(open)?;
                while end < close && !source.is(end, b',') {
                    reader.work.spend(1)?;
                    end = reader.syntax.next(end);
                }
                let value = Some((from, end));
                if !known && reader.is_other_value(value)? {
                    continue;
                }
                let mut site = Site {
                    // Where the plain form of a signature is found as well.
                    at: match field {
                        Field::Signature => from,
                        _ => at,
                    },
                    caller: &caller,
                    room,
                    report,
                    file,
                    start: open,
                };
                reader.setting(field, value, false, &mut site)?;
            }
            _ => {}
        }
    }
    Some(())
}

struct Target {
    at: usize,
    field: Field,
    indexed: bool,
    known: bool,
}

struct Site<'a, 'f> {
    at: usize,
    caller: &'a Option<Rc<str>>,
    room: &'a mut dyn FnMut(&Found) -> bool,
    report: &'a mut Settings,
    file: &'a File<'f>,
    start: usize,
}

struct Reader<'s, 'a> {
    syntax: Syntax<'s, 'a>,
    scopes: Scopes<'a>,
    work: Work<'s>,
    results: HashMap<&'a str, Span>,
    copied: HashSet<Span>,
    /// A list named at many places counts at each. This keeps the sum in
    /// proportion to the file.
    most: usize,
}

impl<'a> Reader<'_, 'a> {
    fn source(&self) -> &Source<'a> {
        self.syntax.source
    }

    fn local(&self, at: usize) -> Option<Option<super::scopes::Local>> {
        match self.syntax.name(at) {
            Some(name) => self.scopes.local(at, name, &self.work),
            None => Some(None),
        }
    }

    fn member(&self, (from, to): Span, package: impl Fn(&str) -> bool) -> Option<Option<&'a str>> {
        let from_name = self.syntax.name(from);
        if from_name.is_none() || self.local(from)?.is_some() {
            return Some(None);
        }
        let source = self.source();
        Some(match to - from {
            1 if source.open.iter().any(|import| package(import.path)) => from_name,
            3 if source.is(from + 1, b'.')
                && from_name
                    .and_then(|name| source.imports.get(name))
                    .is_some_and(|import| package(import.path)) =>
            {
                self.syntax.name(from + 2)
            }
            _ => None,
        })
    }

    fn ty(&self, span: Span, steps: usize) -> Option<Option<(Kind, usize)>> {
        self.work.spend(1)?;
        let (from, to) = self.syntax.bare(span, &self.work)?;
        if steps == STEPS || from >= to {
            return Some(None);
        }
        let source = self.source();
        if source.is(from, b'*') {
            return self.ty((from + 1, to), steps + 1);
        }
        let collection = if self.syntax.name(from) == Some("map") {
            from + 1
        } else {
            from
        };
        if source.is(collection, b'[') {
            let Some(end) = self.syntax.mate(collection).filter(|&end| end < to) else {
                return Some(None);
            };
            return Some(
                self.ty((end + 1, to), steps + 1)?
                    .map(|(kind, depth)| (kind, depth + 1)),
            );
        }
        match self.member((from, to), is_tls)? {
            Some("Config") => return Some(Some((Kind::Tls, 0))),
            Some("ClientHelloInfo") => return Some(Some((Kind::Other, 0))),
            _ => {}
        }
        match self.member((from, to), |path| path == "crypto/x509")? {
            Some("Certificate" | "CertificateRequest" | "RevocationList") => {
                return Some(Some((Kind::Certificate, 0)));
            }
            Some("SignatureAlgorithm") => return Some(Some((Kind::Signature, 0))),
            _ => {}
        }
        if to == from + 1 {
            if let Some(local) = self.local(from)? {
                return match local.ty {
                    Some(ty) => self.ty(ty, steps + 1),
                    None => Some(None),
                };
            }
            match self.syntax.name(from) {
                Some("string") => return Some(Some((Kind::Text, 0))),
                Some("uint16") => return Some(Some((Kind::Uint16, 0))),
                _ => {}
            }
            if matches!(
                self.syntax.name(from),
                Some(
                    "bool"
                        | "byte"
                        | "rune"
                        | "int"
                        | "int8"
                        | "int16"
                        | "int32"
                        | "int64"
                        | "uint"
                        | "uint8"
                        | "uint32"
                        | "uint64"
                        | "uintptr"
                        | "float32"
                        | "float64"
                        | "complex64"
                        | "complex128"
                )
            ) {
                return Some(Some((Kind::Other, 0)));
            }
        }
        if self.syntax.name(from) == Some("struct")
            && source.is(from + 1, b'{')
            && self.syntax.mate(from + 1) == Some(to - 1)
        {
            return Some(Some((Kind::Struct((from + 2, to - 1)), 0)));
        }
        Some(None)
    }

    fn fields(&self, (mut at, end): Span) -> Option<Vec<(Option<&'a str>, Span)>> {
        let source = self.source();
        let mut fields = Vec::new();
        while at < end {
            self.work.spend(1)?;
            let next = self.syntax.statement(at, end, &self.work)?;
            if at == next {
                at += 1;
                continue;
            }
            let last = next - usize::from(matches!(source.what(next - 1), Some(What::Text(_))));
            let names = self.syntax.split((at, last), &self.work)?;
            if let Some(&(name, _)) = names.last() {
                if names.len() == 1 && self.syntax.type_end(name, &self.work)? == Some(last) {
                    fields.push((None, (name, last)));
                } else {
                    fields.extend(
                        names
                            .iter()
                            .map(|&(at, _)| (self.syntax.name(at), (name + 1, last))),
                    );
                }
            }
            at = next;
        }
        Some(fields)
    }

    fn unrelated(&self, kind: Kind, steps: usize) -> Option<bool> {
        match kind {
            Kind::Struct(body) if steps < STEPS => {
                for (_, ty) in self.fields(body)? {
                    let Some((kind, _)) = self.ty(ty, steps + 1)? else {
                        return Some(false);
                    };
                    if !self.unrelated(kind, steps + 1)? {
                        return Some(false);
                    }
                }
                Some(true)
            }
            Kind::Tls | Kind::Struct(_) => Some(false),
            _ => Some(true),
        }
    }

    fn declared_field(
        &self,
        body: Span,
        name: &str,
        steps: usize,
    ) -> Option<Option<(Kind, usize)>> {
        for (field, ty) in self.fields(body)? {
            if field == Some(name) {
                return self.ty(ty, steps);
            }
        }
        Some(None)
    }

    fn receiver(&self, span: Span, steps: usize) -> Option<Option<(Kind, usize)>> {
        self.work.spend(1)?;
        let (from, to) = self.syntax.bare(span, &self.work)?;
        if steps == STEPS || from >= to {
            return Some(None);
        }
        let source = self.source();
        if matches!(source.what(from), Some(What::Sign(b'&' | b'*'))) {
            return self.receiver((from + 1, to), steps + 1);
        }
        if to == from + 1 {
            if matches!(source.what(from), Some(What::Text(_))) {
                return Some(Some((Kind::Text, 0)));
            }
            let Some(local) = self.local(from)? else {
                return Some(None);
            };
            return match (local.ty, local.initial) {
                (Some(ty), _) => self.ty(ty, steps + 1),
                (_, Some(initial)) => self.receiver(initial, steps + 1),
                _ => Some(None),
            };
        }
        if to >= from + 3 && source.is(to - 2, b'.') {
            if let Some(name) = self.syntax.name(to - 1) {
                if let Some((Kind::Struct(body), 0)) = self.receiver((from, to - 2), steps + 1)? {
                    return self.declared_field(body, name, steps + 1);
                }
                return Some(None);
            }
        }
        let Some(open) = self
            .syntax
            .mate(to - 1)
            .filter(|&open| open >= from && open < to - 1)
        else {
            return Some(None);
        };
        match source.what(to - 1)? {
            What::Sign(b'}') => self.ty((from, open), steps + 1),
            What::Sign(b']') => Some(
                self.receiver((from, open), steps + 1)?
                    .and_then(|(kind, depth)| depth.checked_sub(1).map(|depth| (kind, depth))),
            ),
            What::Sign(b')') if open > from => {
                if open == from + 1 && self.local(from)?.is_none() {
                    if self.syntax.name(from) == Some("new") {
                        return self.ty((open + 1, to - 1), steps + 1);
                    }
                    if let Some(result) = self
                        .syntax
                        .name(from)
                        .and_then(|name| self.results.get(name))
                    {
                        return self.ty(*result, steps + 1);
                    }
                }
                if source.is(open - 1, b'.') {
                    return self.ty((open + 1, to - 1), steps + 1);
                }
                if open >= from + 3
                    && self.syntax.name(open - 1) == Some("Clone")
                    && source.is(open - 2, b'.')
                {
                    let owner = self.receiver((from, open - 2), steps + 1)?;
                    return Some(owner.filter(|&(kind, depth)| kind == Kind::Tls && depth == 0));
                }
                self.ty((from, open), steps + 1)
                    .map(|ty| ty.filter(|&(kind, _)| kind != Kind::Other))
            }
            _ => Some(None),
        }
    }

    fn assignment(&self, at: usize) -> Option<(usize, bool)> {
        let source = self.source();
        let before = at.checked_sub(1)?;
        match source.what(before)? {
            What::Sign(b'=' | b'!' | b':') => None,
            What::Sign(sign @ (b'<' | b'>')) => {
                (before > 0 && source.is(before - 1, sign)).then(|| (before - 1, false))
            }
            What::Sign(b'^') if before > 0 && source.is(before - 1, b'&') => {
                Some((before - 1, false))
            }
            What::Sign(b'+' | b'-' | b'*' | b'/' | b'%' | b'&' | b'|' | b'^') => {
                Some((before, false))
            }
            _ => Some((at, true)),
        }
    }

    fn target(&self, span: Span, report: &mut Settings) -> Option<Option<Target>> {
        let (from, mut to) = self.syntax.bare(span, &self.work)?;
        let mut indexed = false;
        while to > from && self.source().is(to - 1, b']') {
            self.work.spend(1)?;
            let Some(open) = self.syntax.mate(to - 1).filter(|&open| open >= from) else {
                break;
            };
            indexed = true;
            to = open;
        }
        if to < from + 3 || !self.source().is(to - 2, b'.') {
            return Some(None);
        }
        let at = to - 1;
        let Some(field) = self.syntax.name(at).and_then(Field::named) else {
            return Some(None);
        };
        let kind = self.receiver((from, to - 2), 0)?;
        let known = kind == Some((field.kind(), 0));
        let possible = if matches!(field, Field::Checks) {
            if let Some((kind, 0)) = kind {
                if self.unrelated(kind, 0)? {
                    report.unrelated.insert(at);
                }
            }
            false
        } else {
            self.possible(kind, field)?
        };
        Some((known || possible).then_some(Target {
            at,
            field,
            indexed,
            known,
        }))
    }

    /// Whether a suite or signature field of this type could be the real one.
    fn possible(&self, kind: Option<(Kind, usize)>, field: Field) -> Option<bool> {
        let possible = match kind {
            Some((kind @ Kind::Struct(_), 0)) if self.unrelated(kind, 0)? => false,
            Some((Kind::Struct(body), 0)) => {
                let declared = self.declared_field(body, field.name(), 0)?;
                declared.is_none()
                    || matches!(
                        (field, declared),
                        (Field::Suites, Some((Kind::Uint16, 1)))
                            | (Field::Signature, Some((Kind::Signature, 0)))
                    )
            }
            None => true,
            _ => false,
        };
        Some(possible && self.has_import(field))
    }

    fn has_import(&self, field: Field) -> bool {
        match field {
            Field::Checks | Field::Suites => self.source().paths.iter().any(|path| is_tls(path)),
            Field::Signature => self.source().paths.contains(&"crypto/x509"),
        }
    }

    fn copy_destination(&self, at: usize) -> Option<Option<Span>> {
        let source = self.source();
        if at > 0 && source.is(at - 1, b'.')
            || !source.is(at + 1, b'(')
            || self.results.contains_key("copy")
            || self.local(at)?.is_some()
        {
            return Some(None);
        }
        let Some(end) = self.syntax.mate(at + 1) else {
            return Some(None);
        };
        Some(
            self.syntax
                .split((at + 2, end), &self.work)?
                .first()
                .copied(),
        )
    }

    fn record_copy(&mut self, span: Span, steps: usize) -> Option<()> {
        self.work.spend(1)?;
        let (from, mut to) = self.syntax.bare(span, &self.work)?;
        if steps == STEPS || from >= to {
            return Some(());
        }
        if self.source().is(to - 1, b']') {
            if let Some(bracket) = self.syntax.mate(to - 1) {
                to = bracket;
            }
        }
        if to == from + 1 {
            if let Some(local) = self.local(from)? {
                if let Some(initial) = local.initial {
                    if self.copied.insert(initial) {
                        self.record_copy(initial, steps + 1)?;
                    }
                }
            }
        }
        Some(())
    }

    fn unary_address(&self, at: usize) -> bool {
        !matches!(
            at.checked_sub(1).and_then(|at| self.source().what(at)),
            Some(What::Number(_) | What::Text(_) | What::Sign(b')' | b']' | b'&'))
        ) && !matches!(
            at.checked_sub(1).and_then(|at| self.syntax.name(at)),
            Some(name) if !matches!(name, "return" | "case" | "if" | "switch")
        )
    }

    fn address_target(&self, at: usize, report: &mut Settings) -> Option<Option<Target>> {
        let source = self.source();
        let from = at + 1;
        let mut to = self.syntax.next(from);
        loop {
            self.work.spend(1)?;
            match source.what(to) {
                Some(What::Sign(b'.')) if self.syntax.name(to + 1).is_some() => to += 2,
                Some(What::Sign(b'(' | b'[')) => to = self.syntax.next(to),
                _ => break,
            }
        }
        self.target((from, to), report)
    }

    /// Whether this is a text or a plain `true`, which no suite or signature is.
    fn is_other_value(&self, span: Option<Span>) -> Option<bool> {
        let Some(span) = span else { return Some(false) };
        if span.1 == span.0 + 1
            && matches!(self.syntax.name(span.0), Some("true" | "false"))
            && self.local(span.0)?.is_none()
        {
            return Some(true);
        }
        Some(
            self.receiver(span, 0)?
                .is_some_and(|(kind, _)| kind == Kind::Text),
        )
    }

    /// The type of the literal that begins here, and how many lists it is in.
    fn literal(&self, open: usize) -> Option<Option<(Kind, usize)>> {
        let source = self.source();
        let Some(name) = open
            .checked_sub(1)
            .filter(|&at| self.syntax.name(at).is_some())
        else {
            return Some(None);
        };
        let from = if name > 1 && source.is(name - 1, b'.') {
            name - 2
        } else {
            name
        };
        let shape = self.ty((from, open), 0)?;
        Some(shape.map(|(kind, depth)| (kind, depth + source.lists(open))))
    }

    fn setting(
        &self,
        field: Field,
        value: Option<Span>,
        indexed: bool,
        site: &mut Site<'_, '_>,
    ) -> Option<()> {
        if matches!(field, Field::Checks) {
            site.report.checks.insert(site.at);
        }
        let complete = match value {
            Some(span) => self.value(
                field,
                span,
                matches!(field, Field::Suites) && !indexed,
                0,
                site,
            )?,
            None => false,
        };
        if !complete {
            if matches!(field, Field::Checks) {
                self.emit(tls(), "crypto/tls.Config".into(), Checks::Off, true, site)?;
            } else {
                site.report.unread.insert(field.unread());
            }
        }
        Some(())
    }

    fn value(
        &self,
        field: Field,
        span: Span,
        list: bool,
        steps: usize,
        site: &mut Site<'_, '_>,
    ) -> Option<bool> {
        self.work.spend(1)?;
        let (from, to) = self.syntax.bare(span, &self.work)?;
        if steps == STEPS || from >= to {
            return Some(false);
        }
        let source = self.source();
        if to == from + 1 {
            if let Some(local) = self.local(from)? {
                if let Value::Alias(value) | Value::PackageVar(value) = local.value {
                    if list && self.copied.contains(&value) {
                        return Some(false);
                    }
                    return self.value(field, value, list, steps + 1, site);
                }
                return Some(false);
            }
            if list && self.syntax.name(from) == Some("nil") {
                return Some(true);
            }
        }
        match field {
            Field::Checks => {
                if to != from + 1 {
                    return Some(false);
                }
                match self.syntax.name(from) {
                    Some("false") => Some(true),
                    Some("true") if !source.has_own_check(site.start, site.file)? => {
                        self.emit(tls(), "crypto/tls.Config".into(), Checks::Off, false, site)?;
                        Some(true)
                    }
                    _ => Some(false),
                }
            }
            Field::Suites if list => {
                let mut complete = true;
                if source.is(from, b'[')
                    && self.syntax.name(from + 2) == Some("uint16")
                    && self.syntax.mate(from) == Some(from + 1)
                    && source.is(from + 3, b'{')
                    && self.syntax.mate(from + 3) == Some(to - 1)
                {
                    for item in self.syntax.split((from + 4, to - 1), &self.work)? {
                        complete &= self.value(field, item, false, steps + 1, site)?;
                    }
                    return Some(complete);
                }
                if self.syntax.name(from) == Some("append")
                    && self.local(from)?.is_none()
                    && source.is(from + 1, b'(')
                    && self.syntax.mate(from + 1) == Some(to - 1)
                {
                    let parts = self.syntax.split((from + 2, to - 1), &self.work)?;
                    for (index, (first, last)) in parts.into_iter().enumerate() {
                        let spread =
                            last >= first + 3 && (last - 3..last).all(|at| source.is(at, b'.'));
                        complete &= self.value(
                            field,
                            (first, last - 3 * usize::from(spread)),
                            index == 0 || spread,
                            steps + 1,
                            site,
                        )?;
                    }
                    return Some(complete);
                }
                self.mention(field, (from, to), site)?;
                Some(false)
            }
            _ => {
                if self.constant(field, (from, to), site)? {
                    Some(true)
                } else {
                    self.mention(field, (from, to), site)?;
                    Some(false)
                }
            }
        }
    }

    fn mention(&self, field: Field, (from, to): Span, site: &mut Site<'_, '_>) -> Option<()> {
        for at in from..to {
            self.work.spend(1)?;
            if at > 0 && self.source().is(at - 1, b'.') {
                continue;
            }
            if self.syntax.name(at).is_none() {
                continue;
            }
            let end = if at + 3 <= to && self.source().is(at + 1, b'.') {
                at + 3
            } else {
                at + 1
            };
            self.constant(field, (at, end), site)?;
        }
        Some(())
    }

    fn constant(&self, field: Field, (from, to): Span, site: &mut Site<'_, '_>) -> Option<bool> {
        match field {
            Field::Checks => Some(false),
            Field::Suites => {
                let Some(name) = self.member((from, to), is_tls)? else {
                    return Some(false);
                };
                if !name.starts_with("TLS_") {
                    return Some(false);
                }
                if name == "TLS_FALLBACK_SCSV" {
                    return Some(true);
                }
                let Some((name, algorithms)) = suite(name) else {
                    return Some(false);
                };
                let symbol = format!("crypto/tls.{name}");
                for algorithm in algorithms {
                    self.emit(
                        algorithm,
                        Cow::from(symbol.clone()),
                        Checks::Unseen,
                        false,
                        site,
                    )?;
                }
                Some(true)
            }
            Field::Signature => {
                if to == from + 1 && super::super::zero_signature(self.source().what(from)) {
                    return Some(true);
                }
                let Some(name) = self.member((from, to), |path| path == "crypto/x509")? else {
                    return Some(false);
                };
                if name == "UnknownSignatureAlgorithm" {
                    return Some(true);
                }
                let Some((scheme, digest)) = signature(name) else {
                    return Some(false);
                };
                let symbol = format!("crypto/x509.{name}");
                for algorithm in [named(scheme), digest.and_then(hash)].into_iter().flatten() {
                    let algorithm = algorithm.for_signature();
                    self.emit(
                        algorithm,
                        Cow::from(symbol.clone()),
                        Checks::Unseen,
                        false,
                        site,
                    )?;
                }
                Some(true)
            }
        }
    }

    fn emit(
        &self,
        algorithm: Algorithm,
        symbol: Cow<'static, str>,
        checks: Checks,
        is_open: bool,
        site: &mut Site<'_, '_>,
    ) -> Option<()> {
        self.work.spend(32)?;
        let before = &site.report.found;
        let is_same = |item: &Found| item.symbol == symbol && item.algorithm == algorithm;
        if before
            .iter()
            .rev()
            .take_while(|item| item.at == site.at)
            .any(is_same)
        {
            return Some(());
        }
        if before.len() >= self.most {
            return None;
        }
        let found = Found {
            at: site.at,
            algorithm,
            function: None,
            checks,
            is_open,
            symbol,
            line: self.source().tokens[site.at].line,
            caller: site.caller.clone(),
            work: Box::default(),
        };
        (site.room)(&found).then(|| site.report.found.push(found))
    }
}

fn is_tls(path: &str) -> bool {
    path == "crypto/tls" || path.ends_with("/utls")
}

pub(in crate::crypto::go::source) fn signature(
    name: &str,
) -> Option<(&'static str, Option<&'static str>)> {
    let (scheme, digest) = match name {
        "MD5WithRSA" => ("RSASSA-PKCS1", "MD5"),
        "SHA1WithRSA" => ("RSASSA-PKCS1", "SHA-1"),
        "SHA256WithRSA" => ("RSASSA-PKCS1", "SHA-256"),
        "SHA384WithRSA" => ("RSASSA-PKCS1", "SHA-384"),
        "SHA512WithRSA" => ("RSASSA-PKCS1", "SHA-512"),
        "DSAWithSHA1" => ("DSA", "SHA-1"),
        "DSAWithSHA256" => ("DSA", "SHA-256"),
        "ECDSAWithSHA1" => ("ECDSA", "SHA-1"),
        "ECDSAWithSHA256" => ("ECDSA", "SHA-256"),
        "ECDSAWithSHA384" => ("ECDSA", "SHA-384"),
        "ECDSAWithSHA512" => ("ECDSA", "SHA-512"),
        "SHA256WithRSAPSS" => ("RSASSA-PSS", "SHA-256"),
        "SHA384WithRSAPSS" => ("RSASSA-PSS", "SHA-384"),
        "SHA512WithRSAPSS" => ("RSASSA-PSS", "SHA-512"),
        "PureEd25519" => return Some(("Ed25519", None)),
        _ => return None,
    };
    Some((scheme, Some(digest)))
}
