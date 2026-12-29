use super::scopes::{Scopes, Span, Syntax, Value, Work, WriteOrder};
use crate::crypto::go::source::{hash, named, tls, Algorithm, Checks, File, Found, Source, What};
use crate::crypto::settings::names::suite;
use std::{
    borrow::Cow,
    collections::{BTreeMap, HashMap, HashSet},
    rc::Rc,
};

const STEPS: usize = 32;
pub(in crate::crypto::go::source) const UNREAD: &str = "Go cryptography settings were not all read";

#[derive(Default)]
pub(in crate::crypto::go::source) struct Settings {
    pub found: Vec<(Field, Found)>,
    pub unread: BTreeMap<&'static str, u32>,
    pub conditional: BTreeMap<(Condition, Field), u32>,
    pub package_values: HashMap<usize, u8>,
    line: u32,
}

impl Settings {
    fn mark(&mut self, reason: &'static str, line: u32) {
        self.unread.entry(reason).or_insert(line);
    }

    fn conditional(&mut self, when: Condition, field: Field, line: u32) {
        self.conditional.entry((when, field)).or_insert(line);
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Kind {
    Tls,
    Utls,
    ClientHello,
    HttpConfig(&'static str),
    Certificate,
    CertificateRequest,
    RevocationList,
    Struct(Span),
    Text,
    Other,
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd, serde::Serialize, serde::Deserialize)]
pub(in crate::crypto::go::source) enum Condition {
    OtherFile,
    PackageAppend,
}

#[derive(
    Clone, Copy, Eq, Ord, PartialEq, PartialOrd, Hash, serde::Serialize, serde::Deserialize,
)]
pub(in crate::crypto::go::source) enum Field {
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

    fn belongs(self, kind: Kind) -> bool {
        match self {
            Self::Checks | Self::Suites => matches!(kind, Kind::Tls | Kind::Utls),
            Self::Signature => matches!(
                kind,
                Kind::Certificate | Kind::CertificateRequest | Kind::RevocationList
            ),
        }
    }

    pub fn import_bit(self) -> u8 {
        match self {
            Self::Checks | Self::Suites => 1,
            Self::Signature => 2,
        }
    }

    pub fn unread(self) -> &'static str {
        match self {
            Self::Checks => crate::crypto::checks::MAYBE,
            Self::Suites => "Go cryptography settings: a TLS cipher suite choice could not be read",
            Self::Signature => {
                "Go cryptography settings: an X.509 signature choice could not be read"
            }
        }
    }
}

pub(in crate::crypto::go::source) fn import_bits(source: &Source<'_>) -> u8 {
    source.paths.iter().fold(0, |bits, path| {
        bits | if is_tls(path) {
            1
        } else if *path == "crypto/x509" {
            2
        } else if *path == "reflect" {
            4
        } else {
            0
        }
    })
}

pub(in crate::crypto::go::source) fn declares_append(source: &Source<'_>, file: &File<'_>) -> bool {
    if !source
        .tokens
        .iter()
        .any(|token| token.what == What::Name("append"))
    {
        return false;
    }
    if source
        .tokens
        .windows(2)
        .any(|pair| pair[0].what == What::Name("func") && pair[1].what == What::Name("append"))
    {
        return true;
    }
    let work = Work::new(file.budget);
    Syntax::read(source, &work)
        .and_then(|syntax| Scopes::read(&syntax, &work))
        .is_none_or(|scopes| scopes.package_declares("append"))
}

pub(in crate::crypto::go::source) fn read(
    source: &Source<'_>,
    file: &File<'_>,
    imports: u8,
    room: &mut dyn FnMut(Field, &Found) -> bool,
) -> Settings {
    let mut report = Settings::default();
    let has_field = source.tokens.iter().any(|token| {
        matches!(token.what, What::Name(name) | What::Text(name) if Field::named(name).is_some())
    });
    let open_literal = imports & 3 != 0 && source.is(source.tokens.len().saturating_sub(1), b'{');
    if !(has_field || open_literal) {
        return report;
    }
    if walk(source, file, imports, room, &mut report).is_none() {
        report.mark(UNREAD, report.line.max(1));
    }
    report
}

fn walk(
    source: &Source<'_>,
    file: &File<'_>,
    imports: u8,
    room: &mut dyn FnMut(Field, &Found) -> bool,
    report: &mut Settings,
) -> Option<()> {
    let work = Work::new(file.budget);
    let syntax = Syntax::read(source, &work)?;
    let scopes = Scopes::for_settings(&syntax, &work)?;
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
        changed: HashSet::new(),
        indirect: HashSet::new(),
        callbacks: HashMap::new(),
        limited_callbacks: false,
        config_writes: HashMap::new(),
        imports,
        standard_tls: source.paths.contains(&"crypto/tls"),
        dots: source.open.iter().fold(0, |bits, import| {
            bits | if import.path.ends_with("/utls") {
                5
            } else if is_tls(import.path) {
                1
            } else if import.path == "crypto/x509" {
                2
            } else {
                0
            }
        }),
        most: source.tokens.len() * 4 + 256,
    };
    if let Some(at) = reader.scopes.limited_writes {
        report.mark(UNREAD, source.tokens[at].line);
        reader.limited_callbacks = reader.untracked_callbacks()?;
        return read_fields(&reader, room, report, false);
    }
    reader.mutations(report)?;
    read_fields(&reader, room, report, false)?;
    if source
        .tokens
        .iter()
        .any(|token| token.what == What::Name("CipherSuites"))
    {
        read_fields(&reader, room, report, true)?;
    }
    Some(())
}

fn read_fields(
    reader: &Reader<'_, '_>,
    room: &mut dyn FnMut(Field, &Found) -> bool,
    report: &mut Settings,
    suites: bool,
) -> Option<()> {
    let source = reader.source();
    let limited = reader.scopes.limited_writes.is_some();
    let mut stack = Vec::<(usize, Option<(Kind, usize)>)>::new();
    let mut caller = None;
    for at in 0..source.tokens.len() {
        reader.work.spend(1)?;
        report.line = source.tokens[at].line;
        match source.what(at)? {
            What::Name("func" | "type" | "var" | "const") if stack.is_empty() => {
                let next = (source.what(at) == Some(What::Name("func")))
                    .then(|| source.declared(at))
                    .flatten();
                if next.is_some() || source.what(at) != Some(What::Name("func")) {
                    caller = next.map(Rc::<str>::from);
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
                if matches!(
                    literal,
                    Some((
                        Kind::Tls
                            | Kind::Utls
                            | Kind::Certificate
                            | Kind::CertificateRequest
                            | Kind::RevocationList,
                        0
                    ))
                ) && reader.syntax.mate(at).is_none()
                {
                    report.mark(UNREAD, source.tokens[at].line);
                }
                stack.push((at, literal));
            }
            What::Sign(b'}' | b')' | b']') => {
                stack.pop();
            }
            What::Sign(b'=')
                if !source.is(at + 1, b'=')
                    && (!limited
                        || reader.syntax.name(at.saturating_sub(1))
                            == Some("InsecureSkipVerify")) =>
            {
                let Some((operator, plain)) = reader.assignment(at) else {
                    continue;
                };
                let left = reader.syntax.left(operator, &reader.work)?;
                let targets = reader.syntax.split((left, operator), &reader.work)?;
                let mut values = None;
                for (index, target) in targets.iter().copied().enumerate() {
                    let Some(target) = reader.target(target)? else {
                        continue;
                    };
                    if (target.field == Field::Suites) != suites {
                        continue;
                    }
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
                        field: target.field,
                        receiver: if limited {
                            None
                        } else {
                            reader.storage(target.receiver)?
                        },
                        receiver_expr: (!limited).then_some(target.receiver),
                        caller: &caller,
                        room,
                        report,
                    };
                    if target.owner.is_some() {
                        reader.setting(target.field, value, target.indexed, &mut site)?;
                    } else if matches!(target.field, Field::Checks) {
                        reader.check_assignment(value, &mut site)?;
                    } else if !reader.is_other_value(value)? {
                        reader.unresolved(report, target.field, target.at);
                    }
                }
            }
            What::Sign(sign @ (b'+' | b'-')) if !limited && source.is(at + 1, sign) => {
                let left = reader.syntax.left(at, &reader.work)?;
                if let Some(target) = reader.target((left, at))? {
                    reader.unresolved(report, target.field, target.at);
                }
            }
            What::Name(name) if Field::named(name).is_some() && source.what(at + 1).is_none() => {
                if let Some((open, Some((kind, 0)))) = stack.last().copied() {
                    if let Some(field) = Field::named(name) {
                        if field.belongs(kind) && reader.syntax.mate(open).is_none() {
                            report.mark(field.unread(), source.tokens[at].line);
                        }
                    }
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
                if (field == Field::Suites) != suites {
                    continue;
                }
                let owner = shape
                    .and_then(|(kind, depth)| (depth == 0 && field.belongs(kind)).then_some(kind));
                if owner.is_none()
                    && (shape.is_some()
                        || matches!(field, Field::Checks)
                        || !reader
                            .literal_head(open)
                            .is_some_and(|from| reader.literal_context(from)))
                {
                    continue;
                }
                let from = at + 2;
                let value = Some((from, reader.value_end(from, reader.syntax.mate(open)?)?));
                if owner.is_none() && reader.is_other_value(value)? {
                    continue;
                }
                let mut site = Site {
                    at,
                    field,
                    receiver: Some(open),
                    receiver_expr: None,
                    caller: &caller,
                    room,
                    report,
                };
                if owner.is_some() {
                    reader.setting(field, value, false, &mut site)?;
                } else {
                    reader.unresolved(report, field, at);
                }
            }
            _ => {}
        }
    }
    Some(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Selection {
    Other,
    Known(Kind),
    Open,
}

struct Target {
    at: usize,
    receiver: Span,
    field: Field,
    indexed: bool,
    owner: Option<Kind>,
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
enum Storage<'a> {
    Object(usize),
    Clone(Span),
    ConfigField(usize, &'a str),
    Name(&'a str),
}

#[derive(Clone, Copy)]
struct ConfigWrite {
    at: usize,
    after: usize,
    value: Option<Span>,
    definite: bool,
}

struct Site<'a> {
    at: usize,
    field: Field,
    receiver: Option<usize>,
    receiver_expr: Option<Span>,
    caller: &'a Option<Rc<str>>,
    room: &'a mut dyn FnMut(Field, &Found) -> bool,
    report: &'a mut Settings,
}

struct Reader<'s, 'a> {
    syntax: Syntax<'s, 'a>,
    scopes: Scopes<'a>,
    work: Work<'s>,
    results: HashMap<&'a str, Span>,
    changed: HashSet<Span>,
    indirect: HashSet<(Field, usize)>,
    callbacks: HashMap<Storage<'a>, Vec<(usize, usize)>>,
    limited_callbacks: bool,
    config_writes: HashMap<(usize, &'a str), Vec<ConfigWrite>>,
    imports: u8,
    standard_tls: bool,
    dots: u8,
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

    fn member(&self, (from, to): Span, field: Field) -> Option<Option<&'a str>> {
        let from_name = self.syntax.name(from);
        if from_name.is_none() || self.local(from)?.is_some() {
            return Some(None);
        }
        let source = self.source();
        Some(match to - from {
            1 if self.dots & field.import_bit() != 0 => from_name,
            3 if source.is(from + 1, b'.')
                && from_name
                    .and_then(|name| source.imports.get(name))
                    .is_some_and(|import| match field {
                        Field::Suites | Field::Checks => is_tls(import.path),
                        Field::Signature => import.path == "crypto/x509",
                    }) =>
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
        if to == from + 3
            && source.is(from + 1, b'.')
            && self
                .syntax
                .name(from)
                .and_then(|name| source.imports.get(name))
                .is_some_and(|import| import.path == "net/http")
            && self.local(from)?.is_none()
        {
            match self.syntax.name(from + 2) {
                Some("Transport") => return Some(Some((Kind::HttpConfig("TLSClientConfig"), 0))),
                Some("Server") => return Some(Some((Kind::HttpConfig("TLSConfig"), 0))),
                _ => {}
            }
        }
        match self.member((from, to), Field::Suites)? {
            Some("Config") => {
                let utls = if to == from + 1 {
                    self.dots & 4 != 0
                } else {
                    self.syntax
                        .name(from)
                        .and_then(|name| source.imports.get(name))
                        .is_some_and(|import| import.path.ends_with("/utls"))
                };
                return Some(Some((if utls { Kind::Utls } else { Kind::Tls }, 0)));
            }
            Some("ClientHelloInfo") => return Some(Some((Kind::ClientHello, 0))),
            _ => {}
        }
        match self.member((from, to), Field::Signature)? {
            Some("Certificate") => return Some(Some((Kind::Certificate, 0))),
            Some("CertificateRequest") => return Some(Some((Kind::CertificateRequest, 0))),
            Some("RevocationList") => return Some(Some((Kind::RevocationList, 0))),
            _ => {}
        }
        if to == from + 1 {
            if let Some(local) = self.local(from)? {
                return match local.ty {
                    Some(ty) => self.ty(ty, steps + 1),
                    None => Some(None),
                };
            }
            if self.syntax.name(from) == Some("string") {
                return Some(Some((Kind::Text, 0)));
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
                        | "uint16"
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

    fn selected(
        &self,
        shape: Option<(Kind, usize)>,
        field: Field,
        depth: usize,
    ) -> Option<Option<(Selection, usize)>> {
        self.work.spend(1)?;
        if depth == STEPS {
            return Some(Some((Selection::Open, depth)));
        }
        match shape {
            Some((kind, 0)) if field.belongs(kind) => Some(Some((Selection::Known(kind), depth))),
            Some((Kind::ClientHello, 0)) if matches!(field, Field::Suites) => {
                Some(Some((Selection::Other, depth)))
            }
            Some((Kind::Struct(body), 0)) => {
                let members = self.fields(body)?;
                if members.iter().any(|(name, _)| *name == Some(field.name())) {
                    return Some(Some((Selection::Other, depth)));
                }
                let mut selected = None::<(Selection, usize)>;
                for (_, ty) in members.into_iter().filter(|(name, _)| name.is_none()) {
                    let Some(candidate) =
                        self.selected(self.ty(ty, depth + 1)?, field, depth + 1)?
                    else {
                        continue;
                    };
                    selected = match selected {
                        Some((_, nearest)) if nearest < candidate.1 => selected,
                        Some((_, nearest)) if nearest == candidate.1 => {
                            Some((Selection::Open, nearest))
                        }
                        _ => Some(candidate),
                    };
                }
                Some(selected)
            }
            None => Some(Some((Selection::Open, depth))),
            _ => Some(None),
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
                return match self.receiver((from, to - 2), steps + 1)? {
                    Some((Kind::HttpConfig(field), 0)) if name == field => {
                        Some(Some((Kind::Tls, 0)))
                    }
                    Some((Kind::Struct(body), 0)) => self.declared_field(body, name, steps + 1),
                    _ => Some(None),
                };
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
                    return Some(owner.filter(|&(kind, depth)| {
                        matches!(kind, Kind::Tls | Kind::Utls) && depth == 0
                    }));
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

    fn target(&self, span: Span) -> Option<Option<Target>> {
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
        let receiver = (from, to - 2);
        let kind = if self.scopes.limited_writes.is_some() {
            if field != Field::Checks || indexed {
                return Some(None);
            }
            if receiver.1 == from + 1 {
                let Some(ty) = self.local(from)?.and_then(|local| local.ty) else {
                    return Some(None);
                };
                self.ty(ty, 0)?
            } else if self.config_field(receiver).is_some() {
                self.receiver(receiver, 0)?
            } else {
                return Some(None);
            }
        } else {
            self.receiver(receiver, 0)?
        };
        let owner = match self.selected(kind, field, 0)? {
            Some((Selection::Known(owner), _)) => Some(owner),
            Some((Selection::Open, _)) if self.scopes.limited_writes.is_none() => None,
            _ => return Some(None),
        };
        Some(Some(Target {
            at,
            receiver,
            field,
            indexed,
            owner,
        }))
    }

    fn unresolved(&self, report: &mut Settings, field: Field, at: usize) {
        report.mark(field.unread(), self.source().tokens[at].line);
    }

    fn storage(&self, span: Span) -> Option<Option<usize>> {
        let mut storage = None;
        self.visit_storage(span, 0, false, &mut |at, _| {
            if let Some(Storage::Object(at)) = at {
                storage = Some(at);
            }
        })?;
        Some(storage)
    }

    /// Visits storage through pointer aliases. A value copy has its own storage.
    fn visit_storage(
        &self,
        span: Span,
        steps: usize,
        possible: bool,
        visit: &mut dyn FnMut(Option<Storage<'a>>, bool),
    ) -> Option<()> {
        self.work.spend(1)?;
        let (from, to) = self.syntax.bare(span, &self.work)?;
        if steps == STEPS {
            return (!possible).then_some(());
        }
        if from >= to {
            return Some(());
        }
        let source = self.source();
        if let Some(What::Sign(sign @ (b'&' | b'*'))) = source.what(from) {
            return self.visit_storage((from + 1, to), steps + 1, possible, &mut |at, _| {
                visit(at, sign == b'&');
            });
        }
        if to == from + 1 {
            let Some(local) = self.local(from)? else {
                if let Some(name) = self.syntax.name(from).filter(|&name| name != "nil") {
                    if possible {
                        visit(Some(Storage::Name(name)), true);
                    }
                }
                return Some(());
            };
            let reaching = self.scopes.reaching(local, from);
            let alternatives = if possible && reaching.is_none() {
                Some(self.scopes.possible_values(local, from, &self.work)?)
            } else {
                None
            };
            let mut matched = false;
            for initial in reaching
                .into_iter()
                .chain(alternatives.into_iter().flatten())
            {
                let (start, end) = self.syntax.bare(initial, &self.work)?;
                if start < end {
                    let literal = source.is(end - 1, b'}') && !source.is(start, b'*');
                    self.visit_storage((start, end), steps + 1, possible, &mut |at, pointer| {
                        if pointer || literal {
                            visit(at, pointer);
                            matched = true;
                        }
                    })?;
                }
            }
            if !matched || (possible && reaching.is_none()) {
                let pointer = local.ty.is_some_and(|(at, _)| source.is(at, b'*'));
                visit(Some(Storage::Object(local.declaration)), pointer);
            }
        } else if let Some(origin) = self.clone_source((from, to), steps + 1)? {
            visit(Some(Storage::Clone(origin)), true);
        } else if let Some(field) = self.config_field((from, to)) {
            if !self
                .receiver((from, to), steps + 1)?
                .is_some_and(|(kind, depth)| depth == 0 && Field::Checks.belongs(kind))
            {
                visit(None, true);
                return Some(());
            }
            let mut bases = HashSet::new();
            self.visit_storage((from, to - 2), steps + 1, possible, &mut |base, _| {
                bases.insert(base);
            })?;
            if bases.is_empty() {
                visit(None, true);
            }
            for base in bases {
                let Some(Storage::Object(base)) = base else {
                    visit(None, true);
                    continue;
                };
                if possible {
                    visit(Some(Storage::ConfigField(base, field)), true);
                }
                let writes = self.config_writes.get(&(base, field));
                let mut replaced = false;
                if possible {
                    for write in writes.into_iter().flatten().rev() {
                        self.work.spend(1)?;
                        let order = self.scopes.write_order(write.at, write.after, from);
                        if order == WriteOrder::Later
                            || (replaced && order != WriteOrder::Unordered)
                        {
                            continue;
                        }
                        if let Some(value) = write.value {
                            self.visit_storage(value, steps + 1, true, visit)?;
                        } else {
                            visit(None, true);
                        }
                        replaced |= write.definite && order == WriteOrder::SameBlock;
                    }
                }
                if !replaced && (possible || writes.is_none()) {
                    if let Some(value) = self.keyed_value(base, field)? {
                        self.visit_storage(value, steps + 1, possible, visit)?;
                    }
                }
            }
        } else if source.is(to - 1, b'}') {
            if let Some(open) = self
                .syntax
                .mate(to - 1)
                .filter(|&open| open > from && open < to - 1)
            {
                visit(Some(Storage::Object(open)), false);
            }
        }
        Some(())
    }

    fn indirect_write(
        &mut self,
        report: &mut Settings,
        field: Field,
        receiver: Span,
        at: usize,
    ) -> Option<()> {
        if let Some(receiver) = self.storage(receiver)? {
            self.indirect.insert((field, receiver));
        }
        self.unresolved(report, field, at);
        Some(())
    }

    fn check_assignment(&self, value: Option<Span>, site: &mut Site<'_>) -> Option<()> {
        let source = self.source();
        let tls_context = self.standard_tls
            || site.at.checked_sub(2).is_some_and(|at| {
                matches!(
                    source.what(at),
                    Some(What::Name("TLSClientConfig" | "TLSConfig"))
                )
            });
        if let Some((from, to)) = value {
            if to == from + 1 && self.local(from)?.is_none() {
                match self.syntax.name(from) {
                    Some("false") => return Some(()),
                    Some("true") if tls_context && !self.has_callback(site)? => {
                        return self.emit(tls(), "crypto/tls.Config".into(), Checks::Off, site);
                    }
                    _ => {}
                }
            }
        }
        self.unresolved(site.report, Field::Checks, site.at);
        Some(())
    }

    fn clone_source(&self, (from, to): Span, steps: usize) -> Option<Option<Span>> {
        if to < from + 5
            || !self.source().is(to - 4, b'.')
            || self.syntax.name(to - 3) != Some("Clone")
            || !self.source().is(to - 2, b'(')
            || self.syntax.mate(to - 2) != Some(to - 1)
        {
            return Some(None);
        }
        let origin = (from, to - 4);
        Some((self.receiver(origin, steps)? == Some((Kind::Tls, 0))).then_some(origin))
    }

    fn config_field(&self, (from, to): Span) -> Option<&'a str> {
        (to >= from + 3 && self.source().is(to - 2, b'.'))
            .then(|| self.syntax.name(to - 1))
            .flatten()
            .filter(|name| matches!(*name, "TLSClientConfig" | "TLSConfig"))
    }

    fn callback_receiver(&self, (from, to): Span) -> Option<Span> {
        (to >= from + 3
            && self.source().is(to - 2, b'.')
            && matches!(
                self.syntax.name(to - 1),
                Some("VerifyConnection" | "VerifyPeerCertificate")
            ))
        .then(|| (from, to - 2))
    }

    fn value_end(&self, mut at: usize, end: usize) -> Option<usize> {
        while at < end && !matches!(self.source().what(at), Some(What::Sign(b',' | b'}'))) {
            self.work.spend(1)?;
            at = self.syntax.next(at);
        }
        Some(at)
    }

    fn keyed_value(&self, open: usize, field: &str) -> Option<Option<Span>> {
        let Some(close) = self
            .syntax
            .mate(open)
            .filter(|&close| close > open && self.source().is(open, b'{'))
        else {
            return Some(None);
        };
        let mut key = open + 1;
        while key < close {
            self.work.spend(1)?;
            let end = self.value_end(key, close)?;
            if self.syntax.name(key) == Some(field) && self.source().is(key + 1, b':') {
                return Some(Some((key + 2, end)));
            }
            key = end + 1;
        }
        Some(None)
    }

    fn is_nil(&self, value: Span) -> Option<bool> {
        let (from, to) = self.syntax.bare(value, &self.work)?;
        Some(to == from + 1 && self.syntax.name(from) == Some("nil") && self.local(from)?.is_none())
    }

    fn has_callback(&self, site: &Site<'_>) -> Option<bool> {
        if self.limited_callbacks {
            return Some(true);
        }
        if let Some(span) = site.receiver_expr {
            self.receiver_has_callback(span, None, 0)
        } else if let Some(open) = site.receiver {
            self.storage_has_callback(Storage::Object(open), None, 0)
        } else {
            Some(false)
        }
    }

    fn receiver_has_callback(&self, span: Span, read: Option<usize>, depth: usize) -> Option<bool> {
        if depth == STEPS {
            return None;
        }
        let mut receivers = HashSet::new();
        self.visit_storage(span, 0, true, &mut |receiver, _| receivers.extend(receiver))?;
        for receiver in receivers {
            if self.storage_has_callback(receiver, read, depth)? {
                return Some(true);
            }
        }
        Some(false)
    }

    fn storage_has_callback(
        &self,
        storage: Storage<'a>,
        read: Option<usize>,
        depth: usize,
    ) -> Option<bool> {
        for &(at, after) in self.callbacks.get(&storage).into_iter().flatten() {
            self.work.spend(1)?;
            if read.is_none_or(|read| self.scopes.write_order(at, after, read) != WriteOrder::Later)
            {
                return Some(true);
            }
        }
        match storage {
            Storage::Clone(origin) => self.receiver_has_callback(origin, Some(origin.1), depth + 1),
            Storage::Object(open) => {
                for field in ["VerifyConnection", "VerifyPeerCertificate"] {
                    if let Some(value) = self.keyed_value(open, field)? {
                        if !self.is_nil(value)? {
                            return Some(true);
                        }
                    }
                }
                Some(false)
            }
            _ => Some(false),
        }
    }

    fn untracked_callbacks(&self) -> Option<bool> {
        let source = self.source();
        self.work.spend(source.tokens.len())?;
        for (at, token) in source.tokens.iter().enumerate() {
            if !matches!(
                token.what,
                What::Name("VerifyConnection" | "VerifyPeerCertificate")
            ) {
                continue;
            }
            let from = at + 2;
            let end = match source.what(at + 1) {
                Some(What::Sign(b':')) => self.value_end(from, source.tokens.len())?,
                Some(What::Sign(b'=')) if !source.is(from, b'=') => {
                    self.syntax
                        .statement(from, source.tokens.len(), &self.work)?
                }
                _ => return Some(true),
            };
            if !self.is_nil((from, end))? {
                return Some(true);
            }
        }
        Some(false)
    }

    fn builtin(&self, at: usize, name: &str) -> Option<bool> {
        Some(
            self.syntax.name(at) == Some(name)
                && !(at > 0 && self.source().is(at - 1, b'.'))
                && !self.results.contains_key(name)
                && self.local(at)?.is_none(),
        )
    }

    fn mutations(&mut self, report: &mut Settings) -> Option<()> {
        let source = self.syntax.source;
        let mut callback_sites = Vec::new();
        let mut config_writes = Vec::new();
        for (at, token) in source.tokens.iter().enumerate() {
            self.work.spend(1)?;
            match token.what {
                What::Sign(b'=') if !source.is(at + 1, b'=') => {
                    if let Some((operator, plain)) = self.assignment(at) {
                        let left = self.syntax.left(operator, &self.work)?;
                        let targets = self.syntax.split((left, operator), &self.work)?;
                        let count = targets.len();
                        let mut values = None;
                        let mut after = at + 1;
                        for (index, target) in targets.into_iter().enumerate() {
                            let target = self.syntax.bare(target, &self.work)?;
                            let (first, end) = target;
                            let config = self.config_field(target);
                            let rebind = plain
                                && end == first + 1
                                && self.syntax.name(first).is_some_and(|name| name != "_")
                                && !self.scopes.declares(first);
                            let callback = self.callback_receiver(target);
                            if plain
                                && (rebind || callback.is_some() || config.is_some())
                                && values.is_none()
                            {
                                after = self.syntax.statement(
                                    at + 1,
                                    source.tokens.len(),
                                    &self.work,
                                )?;
                                values = Some(self.syntax.split((at + 1, after), &self.work)?);
                            }
                            if rebind && self.local(first)?.is_some() {
                                if let Some(&value) =
                                    values.as_ref().and_then(|values| values.get(index))
                                {
                                    self.record_mutation(value, at, 0, report)?;
                                }
                            }
                            if let Some(field) = config {
                                let value = values
                                    .as_ref()
                                    .filter(|values| values.len() == count)
                                    .map(|values| values[index]);
                                config_writes.push((
                                    (first, end - 2),
                                    field,
                                    ConfigWrite {
                                        at,
                                        after,
                                        value,
                                        definite: false,
                                    },
                                ));
                            }
                            if let Some(receiver) = callback {
                                let nil = match &values {
                                    Some(values) if values.len() == count => {
                                        self.is_nil(values[index])?
                                    }
                                    _ => false,
                                };
                                if !nil {
                                    callback_sites.push((receiver, after));
                                }
                            }
                            if target.0 < target.1
                                && source.is(target.1 - 1, b']')
                                && self.target(target)?.is_none()
                            {
                                self.record_mutation(target, at, 0, report)?;
                            }
                        }
                    }
                }
                What::Sign(sign @ (b'+' | b'-'))
                    if at > 0 && source.is(at - 1, b']') && source.is(at + 1, sign) =>
                {
                    let left = self.syntax.left(at, &self.work)?;
                    if self.target((left, at))?.is_none() {
                        self.record_mutation((left, at), at, 0, report)?;
                    }
                }
                What::Name("FieldByName")
                    if self.imports & 4 != 0
                        && at > 0
                        && source.is(at - 1, b'.')
                        && source.is(at + 1, b'(')
                        && source.is(at + 3, b')')
                        && source.is(at + 4, b'.')
                        && source.is(at + 6, b'(')
                        && self.syntax.name(at + 5).is_some_and(|name| {
                            matches!(
                                name,
                                "Set"
                                    | "SetZero"
                                    | "SetBool"
                                    | "SetInt"
                                    | "SetUint"
                                    | "SetLen"
                                    | "SetCap"
                            )
                        }) =>
                {
                    if let Some(What::Text(name)) = source.what(at + 2) {
                        if let Some(field) = Field::named(name) {
                            let receiver = self.reflect_value(at - 1)?;
                            let shape = match receiver {
                                Some(span) => self.receiver(span, 0)?,
                                None => None,
                            };
                            match self.selected(shape, field, 0)? {
                                Some((Selection::Known(_), _)) => {
                                    self.indirect_write(report, field, receiver?, at)?
                                }
                                Some((Selection::Open, _)) => self.unresolved(report, field, at),
                                _ => {}
                            }
                        }
                    }
                }
                What::Sign(b'&') if self.unary_address(at) => {
                    let operand = self.address_operand(at)?;
                    if let Some(field) = self.config_field(operand) {
                        config_writes.push((
                            (operand.0, operand.1 - 2),
                            field,
                            ConfigWrite {
                                at,
                                after: operand.1,
                                value: None,
                                definite: false,
                            },
                        ));
                    }
                    callback_sites.extend(
                        self.callback_receiver(operand)
                            .map(|receiver| (receiver, operand.1)),
                    );
                    if let Some(target) = self.target(operand)? {
                        self.indirect_write(report, target.field, target.receiver, target.at)?;
                    } else {
                        self.record_mutation(operand, at, 0, report)?;
                    }
                }
                What::Sign(b'(') if at > 0 && source.is_call(at) => {
                    let Some(end) = self.syntax.mate(at) else {
                        continue;
                    };
                    let callee = at - 1;
                    if self.builtin(callee, "append")? {
                        let args = self.syntax.split((at + 1, end), &self.work)?;
                        if let Some(&dest) = args.first() {
                            if self.is_slice_expression(dest, 0)? {
                                self.record_mutation(dest, at, 0, report)?;
                            }
                        }
                        continue;
                    }
                    if self.builtin(callee, "len")? || self.builtin(callee, "cap")? {
                        continue;
                    }
                    let args = self.syntax.split((at + 1, end), &self.work)?;
                    if self.builtin(callee, "copy")? {
                        if let Some(&dest) = args.first() {
                            self.record_mutation(dest, at, 0, report)?;
                        }
                    } else {
                        for (from, to) in args {
                            let spread =
                                to >= from + 3 && (to - 3..to).all(|one| source.is(one, b'.'));
                            self.record_mutation(
                                (from, to - 3 * usize::from(spread)),
                                at,
                                0,
                                report,
                            )?;
                        }
                    }
                }
                _ => {}
            }
        }
        let mut writes = HashMap::<_, Vec<_>>::new();
        for (base, field, mut write) in config_writes {
            let mut bases = HashSet::new();
            self.visit_storage(base, 0, true, &mut |receiver, _| {
                bases.insert(receiver);
            })?;
            write.definite = bases.len() == 1 && write.value.is_some();
            for base in bases {
                if let Some(Storage::Object(base)) = base {
                    writes.entry((base, field)).or_default().push(write);
                }
            }
        }
        self.config_writes = writes;

        let mut callbacks = HashMap::<_, Vec<_>>::new();
        for (span, after) in callback_sites {
            let selected = self.selected(self.receiver(span, 0)?, Field::Checks, 0)?;
            let relevant = match selected {
                Some((Selection::Known(_), _)) => true,
                Some((Selection::Open, _)) => {
                    self.imports & 1 != 0 || self.config_field(span).is_some()
                }
                _ => false,
            };
            if relevant {
                let (mut located, mut open) = (false, false);
                self.visit_storage(span, 0, true, &mut |receiver, _| {
                    if let Some(receiver) = receiver {
                        located |= matches!(receiver, Storage::Object(_) | Storage::Clone(_));
                        callbacks.entry(receiver).or_default().push((span.0, after));
                    } else {
                        open = true;
                    }
                })?;
                if !located || open {
                    report.mark(UNREAD, source.tokens[span.0].line);
                }
            }
        }
        self.callbacks = callbacks;
        Some(())
    }

    fn reflect_value(&self, mut end: usize) -> Option<Option<Span>> {
        let source = self.source();
        while end >= 4 && source.is(end - 1, b')') {
            self.work.spend(1)?;
            let Some(open) = self.syntax.mate(end - 1).filter(|&open| open >= 3) else {
                break;
            };
            if !source.is(open - 2, b'.') {
                break;
            }
            match self.syntax.name(open - 1) {
                Some("Elem") if open + 2 == end => end = open - 2,
                Some("ValueOf")
                    if self
                        .syntax
                        .name(open - 3)
                        .and_then(|name| source.imports.get(name))
                        .is_some_and(|import| import.path == "reflect")
                        && self.local(open - 3)?.is_none() =>
                {
                    return Some(Some((open + 1, end - 1)));
                }
                _ => break,
            }
        }
        Some(None)
    }

    fn is_slice_expression(&self, span: Span, steps: usize) -> Option<bool> {
        self.work.spend(1)?;
        let (from, to) = self.syntax.bare(span, &self.work)?;
        if steps == STEPS || from >= to {
            return Some(false);
        }
        if to == from + 1 {
            if let Some(initial) = self
                .local(from)?
                .and_then(|local| self.scopes.reaching(local, from))
            {
                return self.is_slice_expression(initial, steps + 1);
            }
        }
        Some(self.source().is(to - 1, b']'))
    }

    fn record_mutation(
        &mut self,
        span: Span,
        at: usize,
        steps: usize,
        report: &mut Settings,
    ) -> Option<()> {
        self.work.spend(1)?;
        let (from, mut to) = self.syntax.bare(span, &self.work)?;
        if steps == STEPS || from >= to {
            return Some(());
        }
        if matches!(self.source().what(from), Some(What::Sign(b'&' | b'*'))) {
            return self.record_mutation((from + 1, to), at, steps + 1, report);
        }
        if self.source().is(from + 1, b'(')
            && self.syntax.mate(from + 1) == Some(to - 1)
            && self.builtin(from, "append")?
        {
            let args = self.syntax.split((from + 2, to - 1), &self.work)?;
            if let Some((&first, rest)) = args.split_first() {
                let grows = rest.iter().any(|&(start, end)| {
                    end < start + 3 || !(end - 3..end).all(|at| self.source().is(at, b'.'))
                });
                if !grows || !self.full_slice(first, steps + 1)? {
                    self.record_mutation(first, at, steps + 1, report)?;
                }
            }
            return Some(());
        }
        if self.source().is(to - 1, b']') {
            if let Some(bracket) = self.syntax.mate(to - 1) {
                to = bracket;
            }
        }
        if let Some(target) = self.target((from, to))? {
            if matches!(target.field, Field::Suites) {
                self.indirect_write(report, target.field, target.receiver, at)?;
            }
        } else if to == from + 1 && !self.scopes.declares(from) {
            if let Some(local) = self.local(from)? {
                if let Some(initial) = self.scopes.reaching(local, from) {
                    if self.changed.insert(initial) {
                        self.record_mutation(initial, at, steps + 1, report)?;
                    }
                } else {
                    let mut possible = Vec::new();
                    for initial in self.scopes.possible_values(local, from, &self.work)? {
                        if self.changed.insert(initial) {
                            possible.push(initial);
                        }
                    }
                    for initial in possible {
                        self.record_mutation(initial, at, steps + 1, report)?;
                    }
                }
            }
        }
        Some(())
    }

    /// A slice literal starts with a capacity equal to its length.
    fn full_slice(&self, span: Span, steps: usize) -> Option<bool> {
        self.work.spend(1)?;
        let (from, to) = self.syntax.bare(span, &self.work)?;
        if steps == STEPS || from >= to {
            return Some(false);
        }
        if to == from + 1 {
            if let Some(local) = self.local(from)? {
                if let Some(initial) = self.scopes.reaching(local, from) {
                    return self.full_slice(initial, steps + 1);
                }
            }
        }
        Some(
            self.source().is(from, b'[')
                && self.syntax.mate(from) == Some(from + 1)
                && self.syntax.name(from + 2) == Some("uint16")
                && self.source().is(from + 3, b'{')
                && self.syntax.mate(from + 3) == Some(to - 1),
        )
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

    fn address_operand(&self, at: usize) -> Option<Span> {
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
        Some((from, to))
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

    fn literal_head(&self, open: usize) -> Option<usize> {
        let name = open
            .checked_sub(1)
            .filter(|&at| self.syntax.name(at).is_some())?;
        let from = if name > 1 && self.source().is(name - 1, b'.') {
            name - 2
        } else {
            name
        };
        Some(from)
    }

    fn literal_context(&self, from: usize) -> bool {
        let source = self.source();
        from >= 2 && source.is(from - 2, b'<') && source.is(from - 1, b'-')
            || matches!(
                from.checked_sub(1).and_then(|at| source.what(at)),
                Some(
                    What::Sign(b'=' | b'(' | b',' | b'&' | b'*' | b']' | b':' | b'{')
                        | What::Name("return")
                )
            )
    }

    /// The type of the literal that begins here, and how many lists it is in.
    fn literal(&self, open: usize) -> Option<Option<(Kind, usize)>> {
        let Some(from) = self
            .literal_head(open)
            .filter(|&from| self.literal_context(from))
        else {
            return Some(None);
        };
        let shape = self.ty((from, open), 0)?;
        Some(shape.map(|(kind, depth)| (kind, depth + self.source().lists(open))))
    }

    fn setting(
        &self,
        field: Field,
        value: Option<Span>,
        indexed: bool,
        site: &mut Site<'_>,
    ) -> Option<()> {
        if site
            .receiver
            .is_some_and(|receiver| self.indirect.contains(&(field, receiver)))
        {
            self.unresolved(site.report, field, site.at);
            return Some(());
        }
        let before = site.report.found.len();
        let complete = match value {
            Some(span) => self.value(
                field,
                span,
                matches!(field, Field::Suites) && !indexed,
                0,
                site,
            ),
            None => Some(false),
        };
        if complete != Some(true) {
            site.report.found.truncate(before);
            site.report
                .mark(field.unread(), self.source().tokens[site.at].line);
        }
        complete.map(|_| ())
    }

    fn value(
        &self,
        field: Field,
        span: Span,
        list: bool,
        steps: usize,
        site: &mut Site<'_>,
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
                    if matches!(local.value, Value::PackageVar(_)) {
                        if field != Field::Suites {
                            *site.report.package_values.entry(site.at).or_default() |= 1;
                        }
                        site.report.conditional(
                            Condition::OtherFile,
                            field,
                            source.tokens[site.at].line,
                        );
                    }
                    if list && self.changed.contains(&value) {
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
                    Some("true") if !self.has_callback(site)? => {
                        self.emit(tls(), "crypto/tls.Config".into(), Checks::Off, site)?;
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
                if self.builtin(from, "append")?
                    && source.is(from + 1, b'(')
                    && self.syntax.mate(from + 1) == Some(to - 1)
                {
                    *site.report.package_values.entry(site.at).or_default() |= 2;
                    site.report.conditional(
                        Condition::PackageAppend,
                        field,
                        source.tokens[site.at].line,
                    );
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
                Some(false)
            }
            _ => self.constant(field, (from, to), site),
        }
    }

    fn constant(&self, field: Field, (from, to): Span, site: &mut Site<'_>) -> Option<bool> {
        match field {
            Field::Checks => Some(false),
            Field::Suites => {
                let Some(name) = self.member((from, to), Field::Suites)? else {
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
                if !name.contains("_WITH_") {
                    return Some(true);
                }
                let symbol = format!("crypto/tls.{name}");
                for algorithm in algorithms {
                    self.emit(algorithm, Cow::from(symbol.clone()), Checks::Unseen, site)?;
                }
                Some(true)
            }
            Field::Signature => {
                if let Some(What::Number(number)) =
                    self.source().what(from).filter(|_| to == from + 1)
                {
                    self.work.spend(1 + number.len() / 16)?;
                    return Some(super::super::zero_signature(Some(What::Number(number))));
                }
                let Some(name) = self.member((from, to), Field::Signature)? else {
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
                    self.emit(algorithm, Cow::from(symbol.clone()), Checks::Unseen, site)?;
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
        site: &mut Site<'_>,
    ) -> Option<()> {
        self.work.spend(32)?;
        let before = &site.report.found;
        let is_same = |item: &Found| item.symbol == symbol && item.algorithm == algorithm;
        if before
            .iter()
            .rev()
            .map(|(_, item)| item)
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
            symbol,
            line: self.source().tokens[site.at].line,
            caller: site.caller.clone(),
            work: Box::default(),
        };
        (site.room)(site.field, &found).then(|| site.report.found.push((site.field, found)))
    }
}

fn is_tls(path: &str) -> bool {
    path == "crypto/tls" || path.ends_with("/utls")
}

fn signature(name: &str) -> Option<(&'static str, Option<&'static str>)> {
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
