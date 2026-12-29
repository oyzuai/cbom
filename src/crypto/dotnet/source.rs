//! C# source. Code there says neither whose a method is nor what it takes, so
//! the types of all values are told first, as far as the checkout and what .NET
//! offers for cryptography say them. Each method is then gone through in the
//! order that a compiler puts its calls in, and handed to the same reader as the
//! instructions of an assembly.

use super::{
    addresses::{self, Gives, How, Place as Taker, Program, Value as From},
    api::{self, Constant, Overload, API},
    basic, checks, cipher,
    commands::{Kind, Text, INTERACTION},
    declare::{declared, Body, Code, Form, Made, Method, Span, Unit, Using, Written, MAX_TYPES},
    derives, implements, numbers, pages, password_work,
    tokens::*,
    Member, Reader, CRYPTOGRAPHY, OWN,
};
use crate::{
    crypto::{
        address::{Address, ADDRESS, HANDED},
        algorithms::{hash, tls, Algorithm},
        derivations, name as short, rust, settings, Cryptography, Evidence, File, Occurrence,
        LIBRARY, MORE_PLACES,
    },
    join::within,
    Budget, SPENT,
};
use std::{
    borrow::Cow,
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    rc::Rc,
};

/// How deep expressions may go. People write a tenth of it.
const MAX_DEPTH: usize = 150;
/// How many types can be above each other, and how deep constants can be made
/// of others.
const MAX_LINE: usize = 64;
const MAX_CONSTANTS: usize = 8;
/// What all files may take once they are known, beside what their size allows.
const WORK: u64 = 1 << 27;
const WORK_PER_BYTE: u64 = 8;

/// What starts a program, and what says how.
const PROCESS: &str = "Process";
const STARTS: &str = "ProcessStartInfo";

/// The namespaces of libraries that use cryptography for who calls them, or are
/// for nothing else. Source that only names them doesn't say what they do.
pub(super) const LIBRARIES: &[&str] = &[
    "Amazon.KeyManagementService",
    "Azure.Security.KeyVault",
    "BCrypt.Net",
    "CryptSharp",
    "HashLib",
    "Isopoh.Cryptography",
    "JWT",
    "Jose",
    "Konscious.Security.Cryptography",
    "Microsoft.AspNetCore.Authentication.JwtBearer",
    "Microsoft.AspNetCore.Cryptography",
    "Microsoft.AspNetCore.DataProtection",
    "Microsoft.IdentityModel.JsonWebTokens",
    "Microsoft.IdentityModel.Tokens",
    "MimeKit.Cryptography",
    "NSec.Cryptography",
    "Renci.SshNet",
    "Scrypt",
    "Sodium",
    "System.IdentityModel.Tokens",
];

/// What was read of a checkout until all of it is known.
#[derive(Default)]
pub(in crate::crypto) struct Files {
    words: Words,
    sources: Vec<Source>,
    basic_variants: Vec<(usize, Vec<Source>)>,
    /// The folders that have a project in them.
    projects: BTreeSet<String>,
    /// What holds for all files below a folder.
    globals: Vec<(String, Using)>,
    basic_names: basic::Names,
    basic_projects: BTreeMap<String, BasicProject>,
}

impl Files {
    pub(in crate::crypto) fn cacheable(&self) -> bool {
        self.words.is_pristine()
            && self.sources.is_empty()
            && self.basic_variants.is_empty()
            && self.projects.is_empty()
            && self.globals.is_empty()
            && self.basic_names.is_pristine()
            && self.basic_projects.is_empty()
    }

    pub(in crate::crypto) fn absorb(&mut self, other: Self) -> Option<()> {
        let Self {
            words,
            sources,
            basic_variants,
            projects,
            globals,
            basic_names,
            basic_projects,
        } = other;
        // C# and Visual Basic source shares the checkout's parser and word table.
        if !sources.is_empty()
            || !basic_variants.is_empty()
            || !globals.is_empty()
            || !words.is_pristine()
            || !basic_names.is_pristine()
            || !basic_projects.is_empty()
        {
            return None;
        }
        self.projects.extend(projects);
        Some(())
    }
}

struct Source {
    path: String,
    unit: Unit,
    basic: bool,
    configuration: basic::Configuration,
    format: DotnetSource,
    razor: Option<Razor>,
}

#[derive(Clone, Copy)]
enum Razor {
    View,
    Component,
}

impl Razor {
    fn index(self) -> usize {
        usize::from(matches!(self, Self::Component))
    }

    fn imports(self) -> &'static str {
        match self {
            Self::View => "_ViewImports.cshtml",
            Self::Component => "_Imports.razor",
        }
    }
}

#[derive(Clone, Copy)]
pub(in crate::crypto) enum DotnetSource {
    Csharp,
    Basic,
    Web,
    Handler,
    Razor,
    OtherPage,
}

impl DotnetSource {
    pub(in crate::crypto) fn of(name: &str) -> Option<Self> {
        match name.rsplit_once('.')?.1.to_ascii_lowercase().as_str() {
            "cs" => Some(Self::Csharp),
            "vb" => Some(Self::Basic),
            "aspx" | "ascx" | "master" | "asax" => Some(Self::Web),
            "ashx" => Some(Self::Handler),
            "cshtml" | "razor" => Some(Self::Razor),
            "asmx" | "svc" | "vbhtml" => Some(Self::OtherPage),
            _ => None,
        }
    }
}

pub(in crate::crypto) fn read(
    into: &mut Cryptography,
    file: &File,
    source: DotnetSource,
) -> Result<(), &'static str> {
    let is_new = !matches!(source, DotnetSource::Csharp);
    if is_new && (file.bytes.len() > 4 << 20 || !into.has_room(0)) {
        return Err("has more .NET source than is read");
    }
    let text = lines(decoded(file.bytes).ok_or("is not text that can be read")?);
    let files = &mut into.dotnet;
    let before = files.words.kept + files.basic_names.kept;
    let mut open_condition = None;
    let read = match source {
        DotnetSource::OtherPage => return Err("has ASP.NET source in a format that is not read"),
        DotnetSource::Csharp => declared(&text, &mut files.words, file.budget)
            .map(|unit| (vec![(unit, basic::Configuration::default())], false)),
        DotnetSource::Basic => {
            basic_units(&text, files, file.budget, &mut open_condition).map(|units| (units, true))
        }
        DotnetSource::Web | DotnetSource::Handler | DotnetSource::Razor => pages::read(
            &text,
            file.path,
            matches!(source, DotnetSource::Razor),
            matches!(source, DotnetSource::Handler),
            &mut files.words,
            &mut files.basic_names,
            file.budget,
        )
        .map(|(unit, basic)| (vec![(unit, basic::Configuration::default())], basic)),
    };
    let kept = files.words.kept + files.basic_names.kept - before;
    if let Some(line) = open_condition {
        into.missed(
            file.path,
            format!("has an open Visual Basic conditional compilation value at line {line}"),
        );
    }
    if is_new && !into.keep(kept) {
        return Err(MORE_PLACES);
    }
    let (units, basic) = read?;
    let count = units.len();
    let mut sources = Vec::new();
    for (index, (unit, configuration)) in units.into_iter().enumerate() {
        let source = source_of(
            into,
            file,
            source,
            unit,
            basic,
            configuration,
            if index == 0 && !is_new { kept } else { 0 },
        );
        match source {
            Ok(Some(source)) => sources.push(source),
            Ok(None) => {}
            Err(why) if !sources.is_empty() => {
                into.missed(file.path, why);
                break;
            }
            Err(why) => return Err(why),
        }
    }
    let complete = sources.len() == count;
    let mut sources = sources.into_iter();
    if let Some(mut first) = sources.next() {
        if !complete {
            first.unit.left_out.get_or_insert(basic::CONDITIONAL);
        }
        let at = into.dotnet.sources.len();
        into.dotnet.sources.push(first);
        let rest: Vec<_> = sources.collect();
        if !rest.is_empty() {
            into.dotnet.basic_variants.push((at, rest));
        }
    }
    Ok(())
}

fn source_of(
    into: &mut Cryptography,
    file: &File,
    source: DotnetSource,
    unit: Unit,
    basic: bool,
    configuration: basic::Configuration,
    kept: usize,
) -> Result<Option<Source>, &'static str> {
    let words = &into.dotnet.words;
    let is_library = unit.kinds.iter().any(|kind| {
        let mut path = kind.path.iter().map(|word| words.text(*word));
        path.next() == Some("Org") && path.next() == Some("BouncyCastle")
    });
    let native = unit.native.iter().map(|word| words.text(*word));
    let native: BTreeSet<String> = native
        .filter(|name| super::is_native(name))
        .take(8)
        .map(str::to_owned)
        .collect();
    if is_library {
        into.missed(file.path, LIBRARY);
        return Ok(None);
    }
    if !native.is_empty() {
        let names: Vec<_> = native.into_iter().collect();
        into.missed(file.path, super::calls_native(&names.join(", ")));
    }
    if let Some(reason) = unit.left_out {
        into.missed(file.path, reason);
    }
    if !into.keep(file.path.len() + kept + unit.size() + size_of::<basic::Configuration>()) {
        return Err(MORE_PLACES);
    }
    Ok(Some(Source {
        path: file.path.to_owned(),
        unit,
        basic,
        configuration,
        format: source,
        razor: matches!(source, DotnetSource::Razor).then_some(
            if file.name().to_ascii_lowercase().ends_with(".razor") {
                Razor::Component
            } else {
                Razor::View
            },
        ),
    }))
}

fn basic_units(
    text: &str,
    files: &mut Files,
    budget: &Budget,
    open_condition: &mut Option<u32>,
) -> Result<Vec<(Unit, basic::Configuration)>, &'static str> {
    let variants = basic::variants(text, budget)?;
    *open_condition = variants.open_line;
    let mut incomplete = variants.incomplete;
    let conditional = incomplete || variants.len() > 1;
    let mut units = Vec::new();
    let mut selected = Vec::new();
    let mut exhausted = false;
    for index in 0..variants.len() {
        let unit = variants
            .select(index, &mut selected, budget)
            .and_then(|parts| basic_unit(parts, variants.opaque, files, budget));
        match unit {
            Ok((unit, recovered)) => {
                incomplete |= conditional && recovered;
                units.push((unit, variants.configuration(index)));
            }
            Err(SPENT) if !units.is_empty() => {
                exhausted = true;
                break;
            }
            Err(why) if conditional && why != SPENT => incomplete = true,
            Err(why) => return Err(why),
        }
    }
    let (first, _) = units.first().ok_or(basic::CONDITIONAL)?;
    incomplete |= variants.uncertain
        && units.iter().skip(1).any(|(unit, _)| {
            unit.usings != first.usings
                || different_declarations(unit, first)
                || different_constants(unit, first)
        });
    if exhausted || incomplete {
        units[0].0.left_out = Some(if exhausted { SPENT } else { basic::CONDITIONAL });
    }
    Ok(units)
}

fn different_declarations(left: &Unit, right: &Unit) -> bool {
    fn fields(unit: &Unit) -> impl Iterator<Item = (u32, Word, &Written)> {
        unit.fields
            .iter()
            .map(|field| (field.kind, field.name, &field.of))
    }
    left.kinds != right.kinds || left.methods != right.methods || !fields(left).eq(fields(right))
}

fn same_lookup_declarations(
    left: &Unit,
    right: &Unit,
    types: &BTreeSet<Word>,
    names: &[Word],
) -> bool {
    fn includes(path: &[Word], types: &BTreeSet<Word>) -> bool {
        path.last().is_some_and(|name| types.contains(name))
    }
    fn kinds<'a>(
        unit: &'a Unit,
        types: &'a BTreeSet<Word>,
    ) -> impl Iterator<Item = (&'a [Word], Form, &'a [Written])> + 'a {
        unit.kinds
            .iter()
            .filter(move |kind| includes(&kind.path, types))
            .map(|kind| (kind.path.as_slice(), kind.form, kind.bases.as_slice()))
    }
    fn fields<'a>(
        unit: &'a Unit,
        types: &'a BTreeSet<Word>,
        names: &'a [Word],
    ) -> impl Iterator<Item = (&'a [Word], Word, &'a Written, bool)> + 'a {
        unit.fields
            .iter()
            .filter(move |field| names.contains(&field.name))
            .filter_map(move |field| {
                let path = unit.kinds[field.kind as usize].path.as_slice();
                includes(path, types).then_some((
                    path,
                    field.name,
                    &field.of,
                    field.constant.is_some(),
                ))
            })
    }
    fn methods<'a>(
        unit: &'a Unit,
        types: &'a BTreeSet<Word>,
        names: &'a [Word],
    ) -> impl Iterator<Item = (&'a [Word], Word)> + 'a {
        unit.methods
            .iter()
            .filter(move |method| names.contains(&method.name))
            .filter_map(move |method| {
                let path = unit.kinds[method.kind as usize].path.as_slice();
                includes(path, types).then_some((path, method.name))
            })
    }
    kinds(left, types).eq(kinds(right, types))
        && fields(left, types, names).eq(fields(right, types, names))
        && methods(left, types, names).eq(methods(right, types, names))
}

fn different_constants(left: &Unit, right: &Unit) -> bool {
    left.fields
        .iter()
        .zip(&right.fields)
        .any(|(a, b)| match (a.constant, b.constant) {
            (Some(a), Some(b)) => !constant_tokens(left, a).eq(constant_tokens(right, b)),
            (a, b) => a.is_some() != b.is_some(),
        })
}

fn constant_tokens(unit: &Unit, (from, to): Span) -> impl ExactSizeIterator<Item = What> + '_ {
    unit.code.tokens[from as usize..to as usize]
        .iter()
        .map(|token| token.what)
}

fn different_return_bodies(left: &Unit, right: &Unit) -> bool {
    fn returns(unit: &Unit) -> impl Iterator<Item = Option<What>> + '_ {
        unit.bodies
            .iter()
            .filter(|body| body.gives.path != [VOID] && !body.is_value)
            .flat_map(|body| {
                let (from, to) = body.code;
                unit.code.tokens[from as usize..to as usize]
                    .iter()
                    .map(|token| Some(token.what))
                    .chain([None])
            })
    }
    !returns(left).eq(returns(right))
}

fn basic_unit(
    parts: &[basic::Part<'_>],
    opaque: bool,
    files: &mut Files,
    budget: &Budget,
) -> Result<(Unit, bool), &'static str> {
    let mut lower = basic::Lower::new(&mut files.words, &mut files.basic_names, budget);
    lower.parts(parts, opaque, false)?;
    lower.whole()?;
    let recovered = lower.recovered();
    let mut unit = super::declare::from_tokens(lower.out, lower.gap, lower.words, budget, true)
        .map_err(|why| {
            if why == NOT_WHOLE {
                "is not whole, so it could not be read as Visual Basic"
            } else {
                why
            }
        })?;
    unit.usings.extend(lower.imports);
    Ok((unit, recovered))
}

/// The text of a file, which older editors wrote in many ways. All of them have
/// the letters that code is written in.
fn decoded(bytes: &[u8]) -> Option<Cow<'_, str>> {
    let units = |start: usize, read: fn([u8; 2]) -> u16| {
        let units = bytes[start..].as_chunks::<2>().0.iter();
        let text = char::decode_utf16(units.map(|unit| read(*unit)));
        text.collect::<Result<String, _>>().ok().map(Cow::Owned)
    };
    match bytes {
        [0xff, 0xfe, ..] => units(2, u16::from_le_bytes),
        [0xfe, 0xff, ..] => units(2, u16::from_be_bytes),
        _ if bytes.contains(&0) => None,
        _ => Some(match std::str::from_utf8(bytes) {
            Ok(text) => text.into(),
            // Windows has `…` where others end a line.
            Err(_) => bytes
                .iter()
                .map(|byte| match byte {
                    0x85 => '…',
                    _ => char::from(*byte),
                })
                .collect(),
        }),
    }
}

/// The same with every line ended in one way. C# knows five more, and what is behind
/// one of these isn't a part of a `//` comment any more.
fn lines(text: Cow<'_, str>) -> Cow<'_, str> {
    const OTHERS: [char; 3] = ['\u{85}', '\u{2028}', '\u{2029}'];
    let mut pairs = text.as_bytes().windows(2);
    let is_alone = pairs.any(|pair| pair[0] == b'\r' && pair[1] != b'\n');
    if !is_alone && !text.contains(OTHERS) {
        return text;
    }
    text.replace("\r\n", "\n")
        .replace('\r', "\n")
        .replace(OTHERS, "\n")
        .into()
}

fn folder(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(folder, _)| folder)
}

#[derive(Default)]
struct BasicProject {
    root: Vec<Word>,
    imports: Vec<Using>,
}

pub(in crate::crypto) fn basic_project(
    into: &mut Cryptography,
    file: &File,
) -> Result<(), &'static str> {
    if file.bytes.len() > 256 << 10 || !into.has_room(0) {
        return Err(MORE_PLACES);
    }
    let text = decoded(file.bytes).ok_or(basic::PROJECT)?;
    let before = into.dotnet.words.kept + into.dotnet.basic_names.kept;
    let project = read_basic_project(&text, &mut into.dotnet, file);
    let kept = into.dotnet.words.kept + into.dotnet.basic_names.kept - before;
    if !into.keep(kept + file.path.len() + file.bytes.len()) {
        return Err(MORE_PLACES);
    }
    let (project, incomplete) = project?;
    if incomplete {
        into.missed(file.path, basic::PROJECT);
    }
    let folder = folder(file.path).to_owned();
    match into.dotnet.basic_projects.entry(folder) {
        std::collections::btree_map::Entry::Vacant(entry) => {
            entry.insert(project);
        }
        std::collections::btree_map::Entry::Occupied(mut entry) => {
            // Two projects in one folder can build the same source differently.
            entry.insert(BasicProject::default());
            into.missed(file.path, basic::PROJECT);
        }
    }
    Ok(())
}

fn read_basic_project(
    text: &str,
    files: &mut Files,
    file: &File,
) -> Result<(BasicProject, bool), &'static str> {
    use settings::xml::{Event, Xml};

    file.budget.spend(text.len() * 2).ok_or(SPENT)?;
    let mut project = BasicProject::default();
    let mut root = None;
    let mut elements = Vec::new();
    let mut incomplete = false;
    for event in Xml::new(text) {
        file.budget.spend(16).ok_or(SPENT)?;
        match event.map_err(|_| basic::PROJECT)? {
            Event::Open {
                name, attributes, ..
            } => {
                if elements.len() > 64 {
                    return Err(SPENT);
                }
                let conditional = attributes
                    .iter()
                    .any(|attr| attr.name.eq_ignore_ascii_case("Condition"))
                    || elements.last().is_some_and(|(_, conditional)| *conditional);
                elements.push((name, conditional));
                let value = |name: &str| {
                    attributes
                        .iter()
                        .find(|attr| attr.name.eq_ignore_ascii_case(name))
                        .map(|attr| attr.value.as_str())
                };
                if name.eq_ignore_ascii_case("Project")
                    && value("Sdk").is_some_and(|sdk| {
                        sdk == "Microsoft.NET.Sdk" || sdk.starts_with("Microsoft.NET.Sdk.")
                    })
                {
                    if let Some(import) = basic::import(
                        "System",
                        &mut files.words,
                        &mut files.basic_names,
                        file.budget,
                    )? {
                        project.imports.push(import);
                    }
                } else if name.eq_ignore_ascii_case("PackageReference") {
                    incomplete |= value("Include").is_some_and(|package| {
                        settings::word(package.as_bytes()).is_some()
                            || package
                                .split('.')
                                .next()
                                .is_some_and(|stem| stem.eq_ignore_ascii_case("BouncyCastle"))
                    });
                } else if name.eq_ignore_ascii_case("Import") {
                    if let Some(include) = value("Include") {
                        if conditional {
                            incomplete = true;
                        } else {
                            match basic::import(
                                include,
                                &mut files.words,
                                &mut files.basic_names,
                                file.budget,
                            ) {
                                Ok(Some(import)) => project.imports.push(import),
                                Ok(None) => {}
                                Err(SPENT) => return Err(SPENT),
                                Err(_) => incomplete = true,
                            }
                        }
                    } else if let Some(remove) = value("Remove") {
                        if conditional {
                            incomplete = true;
                        } else {
                            match basic::path(
                                remove,
                                &mut files.words,
                                &mut files.basic_names,
                                file.budget,
                            ) {
                                Ok(path) => {
                                    file.budget.spend(project.imports.len() * 4).ok_or(SPENT)?;
                                    project.imports.retain(|import| {
                                        !matches!(import, Using::Basic(import) if import.path == path)
                                    });
                                }
                                Err(SPENT) => return Err(SPENT),
                                Err(_) => incomplete = true,
                            }
                        }
                    } else if value("Project")
                        .is_some_and(|path| !path.ends_with("Microsoft.VisualBasic.targets"))
                    {
                        incomplete = true;
                    }
                } else if name.eq_ignore_ascii_case("RootNamespace") {
                    if conditional {
                        incomplete = true;
                    } else {
                        root = Some(String::new());
                    }
                }
            }
            Event::Close => {
                elements.pop();
            }
            Event::Text(text, _) => {
                if elements.last().is_some_and(|(name, conditional)| {
                    !conditional && name.eq_ignore_ascii_case("RootNamespace")
                }) {
                    if let Some(root) = &mut root {
                        root.push_str(text.trim());
                    }
                }
                if elements.last().is_some_and(|(name, _)| {
                    name.eq_ignore_ascii_case("OptionInfer")
                        || name.eq_ignore_ascii_case("OptionExplicit")
                }) && text.trim().eq_ignore_ascii_case("off")
                {
                    incomplete = true;
                }
            }
        }
    }
    let root = root
        .as_deref()
        .unwrap_or_else(|| file.name().rsplit_once('.').map_or("", |(stem, _)| stem));
    if !root.is_empty() {
        match basic::path(root, &mut files.words, &mut files.basic_names, file.budget) {
            Ok(root) => project.root = root,
            Err(SPENT) => return Err(SPENT),
            Err(_) => incomplete = true,
        }
    }
    Ok((project, incomplete))
}

/// A project says which files belong together, and can have usings for all.
/// Whether nothing else in it has to do with cryptography.
pub(in crate::crypto) fn project(into: &mut Cryptography, file: &File) -> bool {
    let Ok(text) = std::str::from_utf8(file.bytes) else {
        return false;
    };
    let folder = folder(file.path);
    if file.name().ends_with(".csproj") && into.keep(folder.len()) {
        into.dotnet.projects.insert(folder.to_owned());
    }
    for (at, start) in text.match_indices("<Using ") {
        let rest = &text[at + start.len()..];
        let rest = rest.split('>').next().unwrap_or_default();
        if rest.len() > 1 << 10 || !into.keep(folder.len() + 64) {
            continue;
        }
        let value = |name: &str| {
            let at = rest.find(&format!("{name}=\""))? + name.len() + 2;
            rest[at..].split('"').next()
        };
        let Some(path) = value("Include") else {
            continue;
        };
        let words = &mut into.dotnet.words;
        let path: Vec<Word> = path
            .split('.')
            .map(|part| words.number(part.trim()))
            .collect();
        let written = Written {
            path: path.clone(),
            ..Written::default()
        };
        let using = match value("Alias") {
            Some(alias) => Using::Alias(words.number(alias), written),
            None if value("Static").is_some_and(|is| is.eq_ignore_ascii_case("true")) => {
                Using::Static(written)
            }
            None => Using::Space(path),
        };
        into.dotnet.globals.push((folder.to_owned(), using));
    }
    // What it only refers to is said by the code that uses it.
    const REFERS: &[&str] = &[
        "<PackageReference ",
        "<PackageVersion ",
        "<Reference ",
        "<Using ",
    ];
    !text.contains("-----BEGIN")
        && text.lines().map(str::trim_start).all(|line| {
            let refers = REFERS.iter().any(|start| line.starts_with(start));
            refers && line.matches('<').count() == 1 || settings::word(line.as_bytes()).is_none()
        })
}

/// A namespace or type, by its number.
type Node = u32;
const ROOT: Node = 0;

/// Something in a file, by its number there.
type At = (usize, usize);

#[derive(Default)]
struct Place {
    up: Node,
    /// The type of .NET that it is.
    known: Option<usize>,
    /// Where the checkout declares it, which can be in several files.
    kinds: Vec<At>,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Is {
    Unknown,
    Known(usize),
    Own(Node),
    /// Neither in the checkout nor of interest, by its last name.
    Outside(Word),
}

/// The type of a value.
#[derive(Clone, PartialEq, Debug)]
struct Type {
    is: Is,
    arguments: Rc<[Type]>,
    arrays: u8,
    depth: usize,
}

impl Type {
    fn of(is: Is) -> Self {
        thread_local! {
            static NONE: Rc<[Type]> = Rc::new([]);
        }
        Self {
            is,
            arguments: NONE.with(Rc::clone),
            arrays: 0,
            depth: 0,
        }
    }

    fn unknown() -> Self {
        Self::of(Is::Unknown)
    }

    fn known(self) -> Option<usize> {
        match self.is {
            Is::Known(at) if self.arrays == 0 => Some(at),
            _ => None,
        }
    }

    /// Of a list, or anything else that is made for others.
    fn element(&self) -> Self {
        if self.arrays > 0 {
            return Self {
                arrays: self.arrays - 1,
                ..self.clone()
            };
        }
        self.arguments.last().cloned().unwrap_or_else(Self::unknown)
    }
}

/// Where a value is put, for one that is changed.
#[derive(Clone)]
struct Slot {
    owner: Type,
    /// The address that the object is made of.
    object: From,
    name: Word,
    line: u32,
}

#[derive(Clone)]
struct Value {
    of: Type,
    /// The address that it can be.
    from: From,
    number: Option<i64>,
    is_choice: bool,
    text: Option<Word>,
    /// The bits that can be set in it.
    bits: i32,
    /// It is the type itself, or a namespace.
    is_type: bool,
    space: Option<Node>,
    slot: Option<Slot>,
    local: Option<Word>,
}

impl Value {
    fn of(of: Type) -> Self {
        Self {
            of,
            from: From::open(),
            number: None,
            is_choice: false,
            text: None,
            bits: 0,
            is_type: false,
            space: None,
            slot: None,
            local: None,
        }
    }

    fn unknown() -> Self {
        Self::of(Type::unknown())
    }

    /// A type itself.
    fn kind(of: Type) -> Self {
        Self {
            is_type: true,
            ..Self::of(of)
        }
    }

    fn number(number: i64, of: Type) -> Self {
        Self {
            number: Some(number),
            bits: number as i32,
            ..Self::of(of)
        }
    }

    fn narrow_basic_integer(mut self, basic: bool) -> Self {
        if basic
            && self.of.is == Is::Outside(INT)
            && self.of.arrays == 0
            && self.number.is_some_and(|number| int32(number).is_none())
        {
            self.number = None;
            self.bits = 0;
        }
        self
    }
}

struct Follower<'a> {
    files: &'a [&'a Source],
    words: &'a Words,
    places: Vec<Place>,
    below: HashMap<(Node, Word), Node>,
    /// The node of each type, by file.
    nodes: Vec<Vec<Node>>,
    /// The usings of each file.
    usings: Vec<Vec<&'a Using>>,
    fields: HashMap<(Node, Word), At>,
    methods: HashMap<(Node, Word), Vec<At>>,
    extensions: HashMap<Word, Vec<At>>,
    budget: Budget,
    above: RefCell<HashMap<Node, Rc<[Type]>>>,
    /// The names of types that take others, as they are declared.
    generic: RefCell<HashMap<(Word, usize), Option<Word>>>,
    constants: RefCell<HashMap<At, Value>>,
    invariant_constants: RefCell<HashMap<At, bool>>,
    inherited_constants: RefCell<HashMap<(Node, At), bool>>,
    constant_readers: Option<&'a RefCell<BTreeMap<(usize, usize), u32>>>,
    primary_sources: &'a [Source],
    basic_variants: &'a [(usize, Vec<Source>)],
    basic_membership: &'a [Option<&'a BasicProject>],
    conditional_reads: RefCell<BTreeMap<usize, u32>>,
    depth: Cell<usize>,
    is_deep: Cell<bool>,
    /// Methods that make one kind of cipher and give it back.
    made: HashMap<(Node, Word), (Option<Algorithm>, usize)>,
    /// Where addresses go, and the calls that open one.
    addresses: RefCell<Program>,
    openings: RefCell<Vec<(Occurrence, From)>>,
    /// Where programs are started: the file, the line and the method.
    spots: RefCell<Vec<(usize, u32, Rc<str>)>>,
    /// What each type of the file that is read calls of .NET's cryptography, and where
    /// first.
    hashed: RefCell<BTreeMap<u32, (u32, derives::Uses)>>,
    /// The functions within its methods, with their types.
    inner: RefCell<Vec<(u32, Word)>>,
    /// Methods that are handed on, to be called by anyone.
    reached: RefCell<HashSet<At>>,
    basic_unbound: Cell<bool>,
}

pub(in crate::crypto) fn follow(into: &mut Cryptography) {
    let mut all = std::mem::take(&mut into.dotnet);
    if all.sources.is_empty() {
        return;
    }
    for source in all
        .sources
        .iter_mut()
        .chain(
            all.basic_variants
                .iter_mut()
                .flat_map(|(_, variants)| variants),
        )
        .filter(|source| matches!(source.format, DotnetSource::Basic))
    {
        if let Some(project) = basic_project_of(&all.basic_projects, &source.path) {
            let size = project.root.len() * size_of::<Word>() * source.unit.kinds.len();
            if !into.keep(size) {
                into.missed(&source.path, MORE_PLACES);
                continue;
            }
            let (root, kinds) = (&project.root, &mut source.unit.kinds);
            for kind in kinds {
                kind.path.splice(..0, root.iter().copied());
                kind.space += root.len();
            }
        }
    }
    let mut sources: Vec<_> = all.sources.iter().collect();
    let sizes = sources
        .iter()
        .copied()
        .chain(all.basic_variants.iter().flat_map(|(_, variants)| variants))
        .map(|source| source.unit.size() as u64);
    let work = sizes.sum::<u64>().saturating_mul(WORK_PER_BYTE);
    let basic_membership: Vec<_> = sources
        .iter()
        .map(|source| {
            matches!(source.format, DotnetSource::Basic)
                .then(|| basic_project_of(&all.basic_projects, &source.path))
                .flatten()
        })
        .collect();
    let imports = SourceImports {
        projects: &all.projects,
        globals: &all.globals,
        basic_projects: &all.basic_projects,
        basic_membership: &basic_membership,
        primary_sources: &all.sources,
        basic_variants: &all.basic_variants,
    };
    let constant_readers = RefCell::new(BTreeMap::new());
    let mut budget = follow_sources(
        into,
        &sources,
        &mut all.words,
        &imports,
        &(0..sources.len()).collect::<Vec<_>>(),
        Budget::new(work.saturating_add(WORK)),
        (!all.basic_variants.is_empty()).then_some(&constant_readers),
    );
    let constant_readers = constant_readers.into_inner();
    let mut changing = BTreeSet::new();
    let mut first_change = BTreeMap::new();
    let mut combinations = BTreeMap::new();
    let mut alternate_reads = BTreeMap::new();
    let mut skipped = BTreeSet::new();
    for (at, variants) in &all.basic_variants {
        let primary = sources[*at];
        let bindings_change = variants
            .iter()
            .any(|variant| different_declarations(&variant.unit, &primary.unit));
        let mut selected = vec![*at];
        let mut seen = BTreeSet::from([*at]);
        if sources.len() > 1 && bindings_change {
            into.missed(&primary.path, basic::CONDITIONAL);
        }
        if sources.len() > 1
            && (bindings_change
                || variants.iter().any(|variant| {
                    variant.unit.usings != primary.unit.usings
                        || different_constants(&variant.unit, &primary.unit)
                        || different_return_bodies(&variant.unit, &primary.unit)
                }))
        {
            changing.insert(*at);
            let mut index = 0;
            budget.begin(sources.len());
            'callers: while let Some(&source) = selected.get(index) {
                for (&(_, caller), &line) in
                    constant_readers.range((source, 0)..=(source, usize::MAX))
                {
                    if budget.spend(1).is_none() {
                        skipped.insert(*at);
                        break 'callers;
                    }
                    if seen.insert(caller) {
                        if *first_change.entry(caller).or_insert(*at) != *at {
                            combinations.entry(caller).or_insert(line);
                        }
                        selected.push(caller);
                    }
                }
                index += 1;
            }
        }
        for variant in variants {
            if budget.is_over() {
                into.missed(&primary.path, SPENT);
                break;
            }
            sources[*at] = variant;
            let mut paired = Vec::new();
            let mut reading = selected.clone();
            let configuration = variant.configuration;
            let project = basic_membership[*at];
            if project.is_some() && configuration.symbols != 0 {
                budget.begin(sources.len());
                for (other, choices) in &all.basic_variants {
                    if budget.spend(1 + choices.len()).is_none() {
                        skipped.insert(*at);
                        break;
                    }
                    if other == at || !same_project(project, basic_membership[*other]) {
                        continue;
                    }
                    let current = sources[*other].configuration;
                    let values = current.symbols & configuration.values;
                    if values == current.values {
                        continue;
                    }
                    if let Some(choice) = choices
                        .iter()
                        .find(|choice| choice.configuration.values == values)
                    {
                        sources[*other] = choice;
                        paired.push(*other);
                        if !seen.contains(other) {
                            reading.push(*other);
                        }
                    }
                }
            }
            let readers = RefCell::new(BTreeMap::new());
            budget = follow_sources(
                into,
                &sources,
                &mut all.words,
                &imports,
                &reading,
                budget,
                Some(&readers),
            );
            for (edge, line) in readers.into_inner() {
                let provider = sources[edge.0].configuration;
                if paired.binary_search(&edge.0).is_ok()
                    && !provider.open
                    && provider.symbols & !configuration.symbols == 0
                {
                    continue;
                }
                let read = alternate_reads.entry(edge).or_insert((Some(*at), line));
                if read.0 != Some(*at) {
                    read.0 = None;
                }
            }
            for other in paired {
                sources[other] = &all.sources[other];
            }
        }
        if budget.is_over() && changing.contains(at) {
            skipped.insert(*at);
        }
        sources[*at] = primary;
    }
    let mut open = BTreeMap::new();
    for ((provider, caller), (swap, line)) in alternate_reads {
        if changing.contains(&provider) && swap != Some(provider)
            || first_change
                .get(&provider)
                .is_some_and(|&root| swap != Some(root))
            || combinations.contains_key(&provider)
        {
            open.entry(caller).or_insert(line);
        }
    }
    for (caller, line) in open {
        combinations.entry(caller).or_insert(line);
    }
    unresolved_callers(&constant_readers, skipped, &mut combinations);
    for (caller, line) in combinations {
        into.missed(
            &sources[caller].path,
            format!("conditional value not resolved at line {line}"),
        );
    }
}

fn unresolved_callers(
    readers: &BTreeMap<(usize, usize), u32>,
    mut seen: BTreeSet<usize>,
    unresolved: &mut BTreeMap<usize, u32>,
) {
    let mut pending: Vec<_> = seen.iter().copied().collect();
    while let Some(source) = pending.pop() {
        for (&(_, caller), &line) in readers.range((source, 0)..=(source, usize::MAX)) {
            unresolved.entry(caller).or_insert(line);
            if seen.insert(caller) {
                pending.push(caller);
            }
        }
    }
}

struct SourceImports<'a> {
    projects: &'a BTreeSet<String>,
    globals: &'a [(String, Using)],
    basic_projects: &'a BTreeMap<String, BasicProject>,
    basic_membership: &'a [Option<&'a BasicProject>],
    primary_sources: &'a [Source],
    basic_variants: &'a [(usize, Vec<Source>)],
}

fn follow_sources(
    into: &mut Cryptography,
    sources: &[&Source],
    words: &mut Words,
    imports: &SourceImports<'_>,
    selected: &[usize],
    budget: Budget,
    constant_readers: Option<&RefCell<BTreeMap<(usize, usize), u32>>>,
) -> Budget {
    budget.begin(0);
    if budget.spend(sources.len() + API.types.len()).is_none() {
        for &at in selected {
            into.missed(&sources[at].path, SPENT);
        }
        return budget;
    }
    let has = |name| words.find(name).is_some();
    let basic_commands = sources.iter().any(|source| source.basic) && has("Shell");
    let is_started = basic_commands || has("Diagnostics") && (has(PROCESS) || has(STARTS));
    let mut places = vec![Place::default()];
    let mut below = HashMap::new();
    if basic_commands || has("CreateObject") {
        words.number(INTERACTION);
        let microsoft = place(&mut places, &mut below, ROOT, words.number("Microsoft"));
        place(
            &mut places,
            &mut below,
            microsoft,
            words.number("VisualBasic"),
        );
    }
    if is_started {
        words.number(STARTS);
        // `System.Diagnostics.Process.Start(…)`
        let up = place(&mut places, &mut below, ROOT, words.number("System"));
        place(&mut places, &mut below, up, words.number("Diagnostics"));
    }
    for (at, known) in API.types.iter().enumerate() {
        let mut node = ROOT;
        for part in known.path.split('.') {
            let word = words.number(part);
            node = place(&mut places, &mut below, node, word);
        }
        places[node as usize].known = Some(at);
    }
    let mut follower = Follower {
        files: sources,
        words,
        places,
        below,
        nodes: Vec::new(),
        usings: Vec::new(),
        fields: HashMap::new(),
        methods: HashMap::new(),
        extensions: HashMap::new(),
        budget,
        above: RefCell::default(),
        generic: RefCell::default(),
        constants: RefCell::default(),
        invariant_constants: RefCell::default(),
        inherited_constants: RefCell::default(),
        constant_readers,
        primary_sources: imports.primary_sources,
        basic_variants: imports.basic_variants,
        basic_membership: imports.basic_membership,
        conditional_reads: RefCell::default(),
        depth: Cell::new(0),
        is_deep: Cell::new(false),
        made: HashMap::new(),
        addresses: RefCell::default(),
        openings: RefCell::default(),
        spots: RefCell::default(),
        hashed: RefCell::default(),
        inner: RefCell::default(),
        reached: RefCell::default(),
        basic_unbound: Cell::new(false),
    };
    follower.addresses.get_mut().notes.is_on = is_started;
    if !follower.declare(imports.projects, imports.globals, imports.basic_projects) {
        for &at in selected {
            into.missed(&sources[at].path, SPENT);
        }
        return follower.budget;
    }
    let mut is_spent = vec![false; selected.len()];
    let mut unbound = vec![false; selected.len()];
    follower.libraries(into, selected);
    for step in [Follower::ciphers, Follower::uses] {
        for (index, &at) in selected.iter().enumerate() {
            let source = sources[at];
            follower.budget.begin(source.unit.size());
            follower.is_deep.set(false);
            follower.basic_unbound.set(false);
            step(&mut follower, into, at);
            if follower.basic_unbound.get() && !std::mem::replace(&mut unbound[index], true) {
                into.missed(
                    &source.path,
                    "has a Visual Basic name in a cryptography namespace that is not resolved",
                );
            }
            if follower.is_deep.get() {
                into.missed(&source.path, "has code that goes too deep to be read");
            }
            if follower.budget.is_spent() && !std::mem::replace(&mut is_spent[index], true) {
                into.missed(&source.path, SPENT);
            }
        }
    }
    for (&file, &line) in follower.conditional_reads.get_mut().iter() {
        into.missed(
            &sources[file].path,
            format!("conditional value not resolved at line {line}"),
        );
    }
    follower.connections(into);
    follower.budget
}

fn same_project(left: Option<&BasicProject>, right: Option<&BasicProject>) -> bool {
    left.map(std::ptr::from_ref) == right.map(std::ptr::from_ref)
}

fn basic_project_of<'a>(
    projects: &'a BTreeMap<String, BasicProject>,
    path: &str,
) -> Option<&'a BasicProject> {
    let mut at = folder(path);
    loop {
        if let Some(project) = projects.get(at) {
            return Some(project);
        }
        if at.is_empty() {
            return None;
        }
        at = folder(at);
    }
}

fn place(
    places: &mut Vec<Place>,
    below: &mut HashMap<(Node, Word), Node>,
    up: Node,
    word: Word,
) -> Node {
    *below.entry((up, word)).or_insert_with(|| {
        places.push(Place {
            up,
            ..Place::default()
        });
        places.len() as Node - 1
    })
}

impl<'a> Follower<'a> {
    /// Say which files use a library that isn't in the checkout.
    fn libraries(&self, into: &mut Cryptography, selected: &[usize]) {
        let mut all = HashMap::new();
        for library in LIBRARIES {
            let path: Option<Vec<Word>> = library
                .split('.')
                .map(|part| self.words.find(part))
                .collect();
            let Some(path) = path else { continue };
            let node = path
                .iter()
                .try_fold(ROOT, |node, word| self.below.get(&(node, *word)).copied());
            if node.is_none() {
                all.entry(path[0])
                    .or_insert_with(Vec::new)
                    .push((path, library));
            }
        }
        for source in selected.iter().map(|&at| self.files[at]) {
            for using in &source.unit.usings {
                let path = match using {
                    Using::Space(path) => path,
                    Using::Basic(written) | Using::Static(written) | Using::Alias(_, written) => {
                        &written.path
                    }
                };
                let first = path.first().and_then(|first| all.get(first));
                for (library, name) in first.into_iter().flatten() {
                    if path.starts_with(library) {
                        let reason =
                            format!("uses {name}, and what that does is not told from source yet");
                        into.missed(&source.path, reason);
                    }
                }
            }
        }
    }

    fn unit(&self, file: usize) -> &'a Unit {
        &self.files[file].unit
    }

    /// Give everything that is declared its place.
    fn declare(
        &mut self,
        projects: &BTreeSet<String>,
        globals: &'a [(String, Using)],
        basic_projects: &'a BTreeMap<String, BasicProject>,
    ) -> bool {
        let project = |path: &str| {
            let mut at = folder(path);
            while !projects.contains(at) {
                if at.is_empty() {
                    return String::new();
                }
                at = folder(at);
            }
            at.to_owned()
        };
        let mut shared: BTreeMap<String, Vec<&'a Using>> = BTreeMap::new();
        for (folder, using) in globals {
            shared.entry(folder.clone()).or_default().push(using);
        }
        for source in self.files {
            if !source.unit.globals.is_empty() {
                let all = shared.entry(project(&source.path)).or_default();
                all.extend(&source.unit.globals);
            }
        }
        let mut razor_imports = [BTreeMap::new(), BTreeMap::new()];
        for source in self.files {
            if let Some(razor) = source.razor {
                let name = source.path.rsplit('/').next().unwrap_or_default();
                if name.eq_ignore_ascii_case(razor.imports()) {
                    razor_imports[razor.index()].insert(folder(&source.path), &source.unit.usings);
                }
            }
        }
        for (file, source) in self.files.iter().enumerate() {
            let unit = &source.unit;
            self.budget.begin(unit.size());
            if self
                .budget
                .spend(1 + unit.fields.len() + unit.methods.len())
                .is_none()
            {
                return false;
            }
            let mut usings: Vec<&Using> = unit.usings.iter().collect();
            if source.basic {
                if let Some(project) = basic_project_of(basic_projects, &source.path) {
                    if self.budget.spend(project.imports.len() * 8).is_some() {
                        usings.extend(&project.imports);
                    }
                }
            }
            let mut at = folder(&source.path);
            loop {
                let all = shared.get(at).map_or(&[][..], Vec::as_slice);
                let razor = source
                    .razor
                    .and_then(|razor| razor_imports[razor.index()].get(at))
                    .map_or(&[][..], |imports| imports.as_slice());
                if self.budget.spend(8 + all.len() + razor.len()).is_none() {
                    break;
                }
                usings.extend(all);
                usings.extend(razor);
                if at.is_empty() {
                    break;
                }
                at = folder(at);
            }
            self.usings.push(usings);
            let mut nodes = Vec::new();
            for (number, kind) in unit.kinds.iter().enumerate() {
                let mut node = ROOT;
                if self.budget.spend(kind.path.len() * 4).is_none() {
                    return false;
                }
                for word in &kind.path {
                    node = place(&mut self.places, &mut self.below, node, *word);
                }
                self.places[node as usize].kinds.push((file, number));
                nodes.push(node);
            }
            for (number, field) in unit.fields.iter().enumerate() {
                let node = nodes[field.kind as usize];
                self.fields
                    .entry((node, field.name))
                    .or_insert((file, number));
            }
            for (number, method) in unit.methods.iter().enumerate() {
                let node = nodes[method.kind as usize];
                let all = self.methods.entry((node, method.name)).or_default();
                all.push((file, number));
                if method.extends {
                    let all = self.extensions.entry(method.name).or_default();
                    all.push((file, number));
                }
            }
            self.nodes.push(nodes);
        }
        true
    }

    fn below(&self, node: Node, word: Word, count: usize) -> Option<Node> {
        if count > 0 {
            let mut generic = self.generic.borrow_mut();
            let named = generic.entry((word, count)).or_insert_with(|| {
                let name = format!("{}`{count}", self.words.text(word));
                self.words.find(&name)
            });
            let found = named.and_then(|word| self.below.get(&(node, word)));
            if let Some(found) = found {
                return Some(*found);
            }
        }
        self.below.get(&(node, word)).copied()
    }

    fn is_type(&self, node: Node) -> bool {
        let place = &self.places[node as usize];
        place.known.is_some() || !place.kinds.is_empty()
    }

    fn in_cryptography(&self, mut node: Node) -> bool {
        let Some(crypto) = ["System", "Security", "Cryptography"]
            .iter()
            .try_fold(ROOT, |node, name| {
                self.below(node, self.words.find(name)?, 0)
            })
        else {
            return false;
        };
        while node != ROOT && self.budget.spend(4).is_some() {
            if node == crypto {
                return true;
            }
            node = self.places[node as usize].up;
        }
        false
    }

    fn type_of(&self, node: Node) -> Type {
        let place = &self.places[node as usize];
        match place.known {
            Some(known) => Type::of(Is::Known(known)),
            None => Type::of(Is::Own(node)),
        }
    }

    /// The namespace or type that a name stands for in a type.
    fn find(
        &self,
        file: usize,
        node: Node,
        name: Word,
        count: usize,
        depth: usize,
    ) -> Option<Node> {
        self.budget.spend(8)?;
        let mut at = node;
        loop {
            if let Some(found) = self.below(at, name, count) {
                return Some(found);
            }
            if !self.places[at as usize].kinds.is_empty() && depth == 0 {
                for above in self.line(at).iter() {
                    self.budget.spend(4)?;
                    if let Is::Own(above) = above.is {
                        if let Some(found) = self.below(above, name, count) {
                            return Some(found);
                        }
                    }
                }
            }
            if at == ROOT {
                break;
            }
            self.budget.spend(4)?;
            at = self.places[at as usize].up;
        }
        for using in &self.usings[file] {
            self.budget.spend(8)?;
            let found = match using {
                Using::Alias(alias, written) if *alias == name && depth < 4 => {
                    self.walk(file, ROOT, written, depth + 1)
                }
                Using::Alias(..) => None,
                Using::Space(path) | Using::Basic(Written { path, .. }) => {
                    let space = self.space(node, path)?;
                    space
                        .and_then(|space| self.below(space, name, count))
                        .filter(|found| self.files[file].basic || self.is_type(*found))
                }
                Using::Static(written) if depth < 4 => {
                    let owner = self.walk(file, ROOT, written, depth + 1);
                    owner.and_then(|owner| self.below(owner, name, count))
                }
                Using::Static(_) => None,
            };
            if found.is_some() {
                return found;
            }
        }
        None
    }

    /// A namespace by its whole name, or by what is behind the one around it.
    #[allow(clippy::option_option)]
    fn space(&self, node: Node, path: &[Word]) -> Option<Option<Node>> {
        let mut at = Some(ROOT);
        let mut is_first = true;
        loop {
            let start = at?;
            self.budget.spend(4 * path.len())?;
            let mut found = Some(start);
            for word in path {
                found = found.and_then(|node| self.below.get(&(node, *word)).copied());
            }
            if found.is_some() {
                return Some(found);
            }
            at = match std::mem::take(&mut is_first) {
                true => Some(node),
                false => Some(self.places[start as usize].up),
            };
            if at == Some(ROOT) {
                return Some(None);
            }
        }
    }

    fn walk(&self, file: usize, node: Node, written: &Written, depth: usize) -> Option<Node> {
        let (first, rest) = written.path.split_first()?;
        let count = |at: usize| match at + 1 == written.path.len() {
            true => written.arguments.len(),
            false => 0,
        };
        let found = self
            .find(file, node, *first, count(0), depth)
            .and_then(|found| self.path_after(found, rest, count));
        if found.is_some() || !self.files[file].basic || rest.is_empty() {
            return found;
        }
        for using in &self.usings[file] {
            self.budget.spend(8)?;
            let Using::Basic(import) = using else {
                continue;
            };
            let Some(namespace) = self.space(node, &import.path)? else {
                continue;
            };
            if let Some(found) = self
                .below(namespace, *first, count(0))
                .and_then(|found| self.path_after(found, rest, count))
            {
                return Some(found);
            }
        }
        None
    }

    fn path_after(
        &self,
        mut found: Node,
        rest: &[Word],
        count: impl Fn(usize) -> usize,
    ) -> Option<Node> {
        for (at, word) in (1..).zip(rest) {
            self.budget.spend(4)?;
            found = self.below(found, *word, count(at))?;
        }
        Some(found)
    }

    fn resolve(&self, file: usize, node: Node, written: &Written) -> Type {
        let Some(last) = written.path.last() else {
            return Type::unknown();
        };
        if self.budget.spend(4 + written.arguments.len()).is_none() {
            return Type::unknown();
        }
        let found = match is_built_in(*last) {
            true => None,
            false => self.walk(file, node, written, 0),
        };
        if self.files[file].basic && found.is_none() {
            if let Some(end) = written
                .path
                .iter()
                .position(|word| self.words.text(*word) == "Cryptography")
            {
                if self.budget.spend(4 + end).is_some() {
                    let namespace = Written {
                        path: written.path[..=end].to_vec(),
                        ..Written::default()
                    };
                    if self
                        .walk(file, node, &namespace, 0)
                        .is_some_and(|node| self.in_cryptography(node))
                    {
                        self.basic_unbound.set(true);
                    }
                }
            }
        }
        let mut out = match found.filter(|found| self.is_type(*found)) {
            Some(found) => self.type_of(found),
            None => {
                // What is called so without saying where it is from.
                Type::of(Is::Outside(match written.path.len() {
                    1 => self.alias(file, *last),
                    _ => *last,
                }))
            }
        };
        // `global using Key = System.Security.Cryptography.RSA;`
        if !written.arguments.is_empty() {
            let arguments = written.arguments.iter();
            out = self.with_arguments(out, arguments.map(|w| self.resolve(file, node, w)));
        }
        out.arrays = written.arrays;
        out
    }

    fn with_arguments(&self, mut of: Type, arguments: impl IntoIterator<Item = Type>) -> Type {
        let arguments: Rc<[_]> = arguments.into_iter().collect();
        let depth = arguments.iter().map(|of| of.depth + 1).max().unwrap_or(0);
        if depth > MAX_TYPES {
            self.is_deep.set(true);
            return Type::unknown();
        }
        of.arguments = arguments;
        of.depth = depth;
        of
    }

    /// A list or task, or anything else that has this.
    fn holding(&self, of: Type) -> Type {
        self.with_arguments(Type::of(Is::Outside(EMPTY)), [of])
    }

    /// The last name of what a file calls so, for a type that isn't of interest by
    /// itself: `using Runs = System.Diagnostics.Process;`
    fn alias(&self, file: usize, name: Word) -> Word {
        let usings = &self.usings[file];
        if self.budget.spend(4 * usings.len()).is_none() {
            return name;
        }
        let mut usings = usings.iter();
        let of = usings.find_map(|using| match using {
            Using::Alias(alias, written) if *alias == name => written.path.last(),
            _ => None,
        });
        of.copied().unwrap_or(name)
    }

    /// Whether it is made from .NET's `Process`, and so starts itself.
    fn is_process(&self, node: Node) -> Option<Type> {
        let line = self.line(node);
        self.budget.spend(line.len())?;
        let mut line = line.iter();
        let is =
            |of: &&Type| matches!(of.is, Is::Outside(word) if self.words.text(word) == PROCESS);
        line.find(is).cloned()
    }

    /// What a type of the checkout is made from, all of it, nearest first.
    fn line(&self, node: Node) -> Rc<[Type]> {
        if let Some(line) = self.above.borrow().get(&node) {
            return line.clone();
        }
        // Whoever asks while it is told gets nothing.
        self.above.borrow_mut().insert(node, Rc::new([]));
        let mut out: Vec<Type> = Vec::new();
        let mut waiting = vec![node];
        let mut at = 0;
        while let Some(node) = waiting.get(at).copied() {
            at += 1;
            for (file, kind) in &self.places[node as usize].kinds {
                let kind = &self.unit(*file).kinds[*kind];
                for base in &kind.bases {
                    if out.len() >= MAX_LINE || self.budget.spend(16 + out.len()).is_none() {
                        break;
                    }
                    // What it is made from is told from outside of it.
                    let up = self.places[node as usize].up;
                    let base = self.resolve(*file, up, base);
                    if out.contains(&base) {
                        continue;
                    }
                    if let Is::Own(node) = base.is {
                        waiting.push(node);
                    }
                    out.push(base);
                }
            }
        }
        let line: Rc<[Type]> = out.into();
        self.above.borrow_mut().insert(node, line.clone());
        line
    }

    /// The type of .NET that a type is made from.
    fn known(&self, of: &Type) -> Option<usize> {
        match of.is {
            _ if of.arrays > 0 => None,
            Is::Known(known) => Some(known),
            Is::Own(node) => self
                .line(node)
                .iter()
                .find_map(|above| above.clone().known()),
            _ => None,
        }
    }

    fn own(&self, of: &Type) -> Option<Node> {
        match of.is {
            Is::Own(node) if of.arrays == 0 => Some(node),
            _ => None,
        }
    }

    /// A field or property of a type or one above it.
    fn field(&self, node: Node, name: Word) -> Option<At> {
        self.budget.spend(4)?;
        if let Some(found) = self.fields.get(&(node, name)) {
            return Some(*found);
        }
        self.line(node).iter().find_map(|above| {
            self.budget.spend(4)?;
            let node = self.own(above)?;
            self.fields.get(&(node, name)).copied()
        })
    }

    fn type_of_field(&self, (file, field): At) -> Type {
        let field = &self.unit(file).fields[field];
        let node = self.nodes[file][field.kind as usize];
        self.resolve(file, node, &field.of)
    }

    /// The methods of a type or the nearest one above it that has any.
    fn methods(&self, node: Node, name: Word) -> Option<(Node, &[At])> {
        self.budget.spend(4)?;
        if let Some(found) = self.methods.get(&(node, name)) {
            return Some((node, found));
        }
        self.line(node).iter().find_map(|above| {
            self.budget.spend(4)?;
            let node = self.own(above)?;
            let found = self.methods.get(&(node, name))?;
            Some((node, found.as_slice()))
        })
    }

    fn method(&self, (file, method): At) -> &'a Method {
        &self.unit(file).methods[method]
    }

    /// The one of several that takes this many.
    fn fitting(&self, methods: &[At], count: usize) -> Option<At> {
        self.budget.spend(methods.len())?;
        let mut fits = methods.iter().filter(|at| {
            let method = self.method(**at);
            count >= method.least && (method.is_open || count <= method.takes.len())
        });
        fits.next().or(methods.first()).copied()
    }

    /// The type of a method's part, where the method is declared.
    fn part(&self, at: At, written: &Written) -> Type {
        let node = self.nodes[at.0][self.method(at).kind as usize];
        self.resolve(at.0, node, written)
    }

    fn variants_of(&self, file: usize) -> &[Source] {
        self.basic_variants
            .binary_search_by_key(&file, |(file, _)| *file)
            .ok()
            .map_or(&[], |index| self.basic_variants[index].1.as_slice())
    }

    /// What a constant is.
    fn constant(&self, at: At, span: Span) -> Value {
        if let Some(known) = self.constants.borrow().get(&at) {
            return known.clone();
        }
        let of = self.type_of_field(at);
        if self.depth.get() >= MAX_CONSTANTS {
            return Value::of(of);
        }
        // One that is made of itself is nothing.
        self.constants
            .borrow_mut()
            .insert(at, Value::of(of.clone()));
        self.depth.set(self.depth.get() + 1);
        let kind = self.unit(at.0).fields[at.1].kind;
        let mut walker = Walker::new(self, at.0, kind, span);
        let value = walker.expression(Some(&of));
        self.depth.set(self.depth.get() - 1);
        let value = Value {
            number: value.number,
            is_choice: value.is_choice,
            text: value.text,
            bits: value.bits,
            from: value.from,
            ..Value::of(of)
        }
        .narrow_basic_integer(self.files[at.0].basic);
        self.constants.borrow_mut().insert(at, value.clone());
        value
    }

    fn constant_stays(&self, field: At) -> bool {
        if let Some(&stays) = self.invariant_constants.borrow().get(&field) {
            return stays;
        }
        let stays = self.invariant_constant(field, 0).is_some();
        if !self.budget.is_spent() {
            self.invariant_constants.borrow_mut().insert(field, stays);
        }
        stays
    }

    fn inherited_constant_stays(&self, node: Node, name: Word, field: At) -> bool {
        if let Some(&stays) = self.inherited_constants.borrow().get(&(node, field)) {
            return stays;
        }
        let stays = self.lookup_stays(node, None, &[name]).is_some() && self.constant_stays(field);
        if !self.budget.is_spent() {
            self.inherited_constants
                .borrow_mut()
                .insert((node, field), stays);
        }
        stays
    }

    fn invariant_constant(&self, (file, at): At, depth: usize) -> Option<()> {
        if depth >= MAX_CONSTANTS {
            return None;
        }
        let unit = self.unit(file);
        let field = &unit.fields[at];
        let span = field.constant?;
        let owner = &unit.kinds[field.kind as usize];
        let node = self.nodes[file][field.kind as usize];
        if !matches!(field.of.path.as_slice(), [word] if is_built_in(*word))
            || field.of.arrays != 0
            || !field.of.arguments.is_empty()
        {
            return None;
        }
        let tokens = || constant_tokens(unit, span);
        for source in std::iter::once(&self.primary_sources[file]).chain(self.variants_of(file)) {
            let other = &source.unit;
            self.budget.spend(1 + tokens().len())?;
            if other.left_out.is_some() {
                return None;
            }
            if std::ptr::eq(other, unit) {
                continue;
            }
            self.budget
                .spend(other.fields.len() * (1 + owner.path.len()))?;
            let matching = other.fields.iter().find(|candidate| {
                candidate.name == field.name
                    && other.kinds[candidate.kind as usize].path == owner.path
            })?;
            let kind = &other.kinds[matching.kind as usize];
            if matching.of != field.of
                || matching.reach != field.reach
                || kind.form != owner.form
                || !tokens().eq(constant_tokens(other, matching.constant?))
            {
                return None;
            }
        }
        let mut tokens = (span.0..span.1).zip(tokens()).peekable();
        while let Some((at, token)) = tokens.next() {
            match token {
                What::Number(_)
                | What::Text(_)
                | What::Letter(_)
                | What::Name(TRUE | FALSE)
                | What::Sign(
                    b'(' | b')' | b'+' | b'-' | b'*' | b'/' | b'%' | b'&' | b'|' | b'^' | b'!'
                    | b'~' | FLOAT_DIV | INT_DIV | BASIC_MOD | SHIFT,
                ) => {}
                What::Name(name) if is_free(name) => {
                    let mut last = at;
                    let mut names = Vec::new();
                    while matches!(tokens.peek(), Some((_, What::Sign(b'.' | SCOPE)))) {
                        if names.len() == MAX_LINE {
                            return None;
                        }
                        if names.is_empty() {
                            names.push(name);
                        }
                        tokens.next();
                        let (position, What::Name(next)) = tokens.next()? else {
                            return None;
                        };
                        names.push(next);
                        last = position;
                    }
                    if matches!(tokens.peek(), Some((_, What::Sign(b'(')))) {
                        return None;
                    }
                    let dependency = if names.is_empty() {
                        *self.fields.get(&(node, name))?
                    } else {
                        self.qualified_constant(file, field.kind, (at, last - 1), &names)?
                    };
                    self.invariant_constant(dependency, depth + 1)?;
                }
                _ => return None,
            }
        }
        Some(())
    }

    fn qualified_constant(
        &self,
        file: usize,
        kind: u32,
        qualifier: Span,
        names: &[Word],
    ) -> Option<At> {
        self.lookup_stays(self.nodes[file][kind as usize], Some(file), names)?;
        let mut walker = Walker::new(self, file, kind, qualifier);
        walker.qualifying = true;
        let value = walker.expression(None);
        if !value.is_type || walker.at != qualifier.1 as usize {
            return None;
        }
        let owner = self.own(&value.of)?;
        let name = *names.last()?;
        if self.below(owner, name, 0).is_some() {
            return None;
        }
        self.field(owner, name)
    }

    fn lookup_stays(&self, scope: Node, file: Option<usize>, names: &[Word]) -> Option<()> {
        let mut types: BTreeSet<_> = names.iter().copied().collect();
        let mut imports: BTreeSet<_> = file.into_iter().collect();
        let mut scope = scope;
        while scope != ROOT {
            let place = &self.places[scope as usize];
            self.budget.spend(1 + place.kinds.len())?;
            for &(file, at) in &place.kinds {
                let path = &self.unit(file).kinds[at].path;
                self.budget.spend(path.len())?;
                types.extend(path.iter().copied());
            }
            scope = place.up;
        }
        // Bases and imports can introduce names used by the lookup.
        loop {
            let before = types.len();
            for (file, source) in self.files.iter().enumerate() {
                self.budget.spend(1 + source.unit.kinds.len())?;
                for kind in &source.unit.kinds {
                    if !kind.path.last().is_some_and(|word| types.contains(word)) {
                        continue;
                    }
                    if source.unit.left_out.is_some()
                        && (source.configuration.open || source.configuration.symbols != 0)
                    {
                        return None;
                    }
                    self.budget.spend(kind.path.len())?;
                    types.extend(kind.path.iter().copied());
                    if !kind.bases.is_empty() {
                        imports.insert(file);
                        for base in &kind.bases {
                            self.lookup_type_names(base, &mut types)?;
                        }
                    }
                }
            }
            for &file in &imports {
                let usings = &self.usings[file];
                self.budget.spend(1 + usings.len())?;
                for using in usings {
                    match using {
                        Using::Alias(name, written) if types.contains(name) => {
                            self.lookup_type_names(written, &mut types)?;
                        }
                        Using::Alias(..) => {}
                        Using::Basic(written) | Using::Static(written) => {
                            self.lookup_type_names(written, &mut types)?;
                        }
                        Using::Space(path) => {
                            self.budget.spend(1 + path.len())?;
                            types.extend(path.iter().copied());
                        }
                    }
                }
            }
            if types.len() == before {
                break;
            }
        }

        // A prefix can be supplied by any file that declares it in every variant.
        let mut possible = BTreeSet::new();
        let mut certain = BTreeSet::new();
        for (file, source) in self.primary_sources.iter().enumerate() {
            let primary = &source.unit;
            let mut paths = self.lookup_paths(primary, &types)?;
            possible.extend(paths.iter().copied());
            for alternative in self.variants_of(file) {
                let other = &alternative.unit;
                self.budget
                    .spend(primary.size().saturating_add(other.size()))?;
                if primary.left_out.is_some()
                    || other.left_out.is_some()
                    || primary.globals != other.globals
                    || imports.contains(&file) && primary.usings != other.usings
                    || !same_lookup_declarations(primary, other, &types, names)
                {
                    return None;
                }
                let other_paths = self.lookup_paths(other, &types)?;
                possible.extend(other_paths.iter().copied());
                paths.retain(|path| other_paths.contains(path));
            }
            certain.extend(paths);
        }
        possible.is_subset(&certain).then_some(())
    }

    fn lookup_type_names(&self, written: &Written, names: &mut BTreeSet<Word>) -> Option<()> {
        self.budget.spend(1 + written.path.len())?;
        names.extend(written.path.iter().copied());
        if let Some(&word) = written
            .path
            .last()
            .filter(|_| !written.arguments.is_empty())
        {
            names.extend(self.words.find(&format!(
                "{word}`{count}",
                word = self.words.text(word),
                count = written.arguments.len()
            )));
        }
        for argument in &written.arguments {
            self.lookup_type_names(argument, names)?;
        }
        Some(())
    }

    fn lookup_paths<'b>(
        &self,
        unit: &'b Unit,
        names: &BTreeSet<Word>,
    ) -> Option<BTreeSet<&'b [Word]>> {
        self.budget.spend(1 + unit.kinds.len())?;
        let mut paths = BTreeSet::new();
        for kind in &unit.kinds {
            self.budget.spend(kind.path.len())?;
            for (index, name) in kind.path.iter().enumerate() {
                if names.contains(name) {
                    paths.insert(&kind.path[..=index]);
                }
            }
        }
        Some(paths)
    }

    /// Which methods make one kind of cipher and give it back.
    fn ciphers(&mut self, _: &mut Cryptography, file: usize) {
        for body in &self.unit(file).bodies {
            if self.budget.spend(4).is_none() {
                return;
            }
            let gives = self.resolve(file, self.nodes[file][body.kind as usize], &body.gives);
            let gives = gives.known().map(|known| &API.types[known]);
            let is_cipher = gives.is_some_and(|gives| {
                gives.space == CRYPTOGRAPHY
                    && (gives.name == "SymmetricAlgorithm" || cipher(gives.name).is_some())
            });
            if !is_cipher || body.makes.is_some() || body.name == CTOR {
                continue;
            }
            let mut walker = Walker::new(self, file, body.kind, body.code);
            walker.body(body);
            let mut made = walker.made.into_iter();
            let first = made.next();
            let only = first.filter(|first| made.all(|other| other == *first));
            let only = only.or(gives.and_then(|gives| cipher(gives.name)));
            let node = self.nodes[file][body.kind as usize];
            let known = self.made.entry((node, body.name)).or_insert((only, file));
            if known.0 != only {
                known.0 = None;
            }
        }
    }

    /// Key derivations that a type does itself, with a hash of .NET.
    fn derives(&self, into: &mut Cryptography, file: usize) {
        let mut methods: BTreeMap<u32, Vec<&str>> = BTreeMap::new();
        let hashed = self.hashed.take();
        let bodies = self
            .unit(file)
            .bodies
            .iter()
            .filter(|body| body.field.is_none());
        let bodies = bodies.map(|body| (body.kind, body.name));
        for (kind, name) in bodies.chain(self.inner.take()) {
            if hashed.contains_key(&kind) {
                methods.entry(kind).or_default().push(self.words.text(name));
            }
        }
        for (kind, (line, uses)) in hashed {
            let symbol = self.symbol(file, kind);
            let methods = methods.remove(&kind).unwrap_or_default();
            if self
                .budget
                .spend(16 + symbol.len() + 8 * methods.len())
                .is_none()
            {
                return;
            }
            for name in uses.derives(&symbol, methods.into_iter()) {
                let place = Occurrence {
                    evidence: Evidence::Source,
                    location: self.files[file].path.clone(),
                    line: Some(line),
                    symbol: derivations::symbol(name),
                    caller: Some(symbol.clone()),
                    source: None,
                };
                let algorithm = rust::algorithm(name).expect("derivations have known names");
                into.found(algorithm, None, place);
            }
        }
    }

    /// The name of a type as an assembly has it.
    fn symbol(&self, file: usize, kind: u32) -> String {
        let kind = &self.unit(file).kinds[kind as usize];
        let mut out = String::new();
        for (at, word) in kind.path.iter().enumerate() {
            if at > 0 {
                out.push(if at > kind.space { '+' } else { '.' });
            }
            let name = self.words.text(*word);
            out.push_str(if self.files[file].basic {
                name.trim_start_matches('@')
            } else {
                name
            });
        }
        short(&out)
    }

    fn algorithm(&self, node: Node) -> Option<Algorithm> {
        let (file, kind) = *self.places[node as usize].kinds.first()?;
        if !matches!(self.files[file].format, DotnetSource::Csharp)
            && !api::TELLING.iter().any(|name| {
                self.words
                    .find(name)
                    .is_some_and(|word| self.methods.contains_key(&(node, word)))
            })
        {
            return None;
        }
        let kind = &self.unit(file).kinds[kind];
        let is_made = match kind.form {
            Form::Class => true,
            Form::Struct => kind.has_constructor,
            _ => false,
        };
        implements(self.words.text(*kind.path.last()?)).filter(|_| is_made)
    }

    /// What the addresses are that something connects to.
    fn connections(&mut self, into: &mut Cryptography) {
        self.budget.begin(self.words.kept);
        self.opens_reached();
        let program = self.addresses.get_mut();
        let is_known = program.solve(&self.budget).is_some();
        if !is_known {
            program.notes.fails();
        }
        let budget = Budget::of(super::MAX_STARTED);
        let spots = self.spots.get_mut();
        for (spot, start) in program.notes.commands() {
            let (file, line, caller) = &spots[spot as usize];
            let path = &self.files[*file].path;
            let Some(start) = start else {
                into.missed(path, super::RUNS);
                continue;
            };
            let place = settings::Place {
                path,
                line: *line,
                source: None,
                caller,
                installed: false,
                is_fed: false,
                settings: &[],
            };
            settings::started(into, &budget, &place, Some((*start).clone()));
        }
        let openings = self.openings.take();
        let has_base = openings
            .iter()
            .any(|(place, _)| place.symbol.ends_with(".set_BaseAddress"));
        for (place, from) in openings {
            let is_http = place.symbol.starts_with("Http");
            match program.address(&from, has_base || !is_http) {
                _ if !is_known => into.missed(&place.location, SPENT),
                Some(Address::Tls) => {
                    into.found(tls(), None, place);
                }
                Some(_) => into.missed(&place.location, ADDRESS),
                None => {}
            }
        }
    }

    /// What others can give or put in place of what is in the checkout.
    fn opens_reached(&self) {
        let mut program = self.addresses.borrow_mut();
        for (file, source) in self.files.iter().enumerate() {
            for (number, method) in source.unit.methods.iter().enumerate() {
                let at = (file, number);
                if self.budget.spend(4 + method.takes.len()).is_none() {
                    return;
                }
                if self.is_reached(at, method) {
                    for index in 0..method.takes.len() {
                        program.opens(Taker::Taken(at, index));
                    }
                }
                let form = source.unit.kinds[method.kind as usize].form;
                if method.reach.is_virtual || form == Form::Interface {
                    program.opens(Taker::Given(at));
                }
            }
            for (number, field) in source.unit.fields.iter().enumerate() {
                self.budget.spend(1);
                let form = source.unit.kinds[field.kind as usize].form;
                let reach = field.reach;
                if reach.is_virtual || reach.is_setting || form == Form::Interface {
                    program.opens(Taker::Holds((file, number)));
                }
            }
        }
    }

    /// Whether a method can be called in a way that isn't followed: through what
    /// is above its class, or because it is handed on.
    fn is_reached(&self, at: At, method: &Method) -> bool {
        // These have nothing that takes an address.
        const HARMLESS: &[&str] = &["BackgroundService", "IAsyncDisposable", "IDisposable"];
        let reach = method.reach;
        if reach.is_virtual || self.reached.borrow().contains(&at) {
            return true;
        }
        reach.is_public
            && self
                .line(self.nodes[at.0][method.kind as usize])
                .iter()
                .any(|above| {
                    self.budget.spend(4);
                    match above.is {
                        Is::Own(node) => self.methods.contains_key(&(node, method.name)),
                        Is::Outside(word) => !HARMLESS.contains(&self.words.text(word)),
                        Is::Unknown => true,
                        Is::Known(_) => false,
                    }
                })
    }

    /// The method that some code is of.
    fn method_of(&self, file: usize, body: &Body) -> Option<At> {
        let node = self.nodes[file][body.kind as usize];
        let all = self.methods.get(&(node, body.name))?;
        self.budget.spend(all.len() * (1 + body.takes.len()))?;
        let is = |at: &&At| {
            let method = self.method(**at);
            let takes = body.takes.iter().map(|(_, of)| of);
            at.0 == file && method.kind == body.kind && method.takes.iter().eq(takes)
        };
        all.iter().find(is).copied()
    }

    /// A field, or the property that some code is of.
    fn field_of(&self, file: usize, body: &Body) -> Option<At> {
        let node = self.nodes[file][body.kind as usize];
        if let Some(field) = body.field {
            return self.fields.get(&(node, field)).copied();
        }
        let name = self.words.text(body.name);
        let name = name
            .strip_prefix("get_")
            .or_else(|| name.strip_prefix("set_"))?;
        let field = self.fields.get(&(node, self.words.find(name)?))?;
        Some(*field)
    }

    /// What the methods of a file use.
    fn uses(&mut self, into: &mut Cryptography, file: usize) {
        let unit = self.unit(file);
        let path = &self.files[file].path;
        let code = &unit.code;
        let mut has_own = false;
        for (kind, node) in (0..).zip(&self.nodes[file]) {
            if self.places[*node as usize].kinds.first() != Some(&(file, kind as usize)) {
                continue;
            }
            if let Some(algorithm) = self.algorithm(*node) {
                has_own = true;
                let place = Occurrence {
                    evidence: Evidence::LibraryName,
                    location: path.clone(),
                    line: None,
                    symbol: self.symbol(file, kind),
                    caller: None,
                    source: None,
                };
                into.found(algorithm, None, place);
            }
        }
        if has_own {
            into.missed(path, OWN);
        }
        for (name, kind, line) in &unit.marks {
            let caller = kind.map(|kind| self.symbol(file, kind));
            let size = caller.as_ref().map_or(0, |caller| caller.len());
            if self.budget.spend(16 + size).is_none() {
                return;
            }
            let place = Occurrence {
                evidence: Evidence::Source,
                location: path.clone(),
                line: Some(*line),
                symbol: numbers::symbol(name),
                caller,
                source: None,
            };
            let algorithm = rust::algorithm(name).expect("marks have known names");
            into.found(algorithm, None, place);
        }
        let others = self.usings[file].iter().filter_map(|using| match using {
            Using::Alias(name, of) => Some((*name, of)),
            _ => None,
        });
        let names = checks::Names::new(self.words, others);
        self.hashed.borrow_mut().clear();
        self.inner.borrow_mut().clear();
        for body in &unit.bodies {
            let symbol = self.symbol(file, body.kind);
            if self.budget.spend(16 + symbol.len()).is_none() {
                return;
            }
            let name = self.words.text(body.name);
            let name = within(if self.files[file].basic {
                name.trim_start_matches('@')
            } else {
                name
            });
            let caller = short(&format!("{symbol}.{name}"));
            let mut reader = Reader {
                into,
                place: Occurrence {
                    evidence: Evidence::OwnCall,
                    location: path.clone(),
                    line: Some(code.line(body.code.0 as usize)),
                    symbol: String::new(),
                    caller: Some(caller),
                    source: None,
                },
                curve: None,
                digest: None,
                cipher: None,
                derived: None,
            };
            let unchecked = checks::written(&names, body, code, self.words, &self.budget);
            for found in unchecked.unwrap_or_default() {
                reader.unchecked(&found);
            }
            let mut walker = Walker::new(self, file, body.kind, body.code);
            walker.reader = Some(&mut reader);
            walker.body(body);
        }
        self.derives(into, file);
        // A class without a constructor has one that makes what is above it.
        for (number, kind) in (0..).zip(&unit.kinds) {
            if kind.form != Form::Class || kind.has_constructor || kind.bases.is_empty() {
                continue;
            }
            let body = Body {
                kind: number,
                name: CTOR,
                takes: Vec::new(),
                gives: Written::default(),
                code: (0, 0),
                is_value: false,
                field: None,
                makes: Some(Made::Plain),
            };
            let mut reader = Reader {
                into,
                place: Occurrence {
                    evidence: Evidence::OwnCall,
                    location: path.clone(),
                    line: None,
                    symbol: String::new(),
                    caller: Some(short(&format!("{}..ctor", self.symbol(file, number)))),
                    source: None,
                },
                curve: None,
                digest: None,
                cipher: None,
                derived: None,
            };
            let mut walker = Walker::new(self, file, number, (0, 0));
            walker.reader = Some(&mut reader);
            walker.body(&body);
        }
    }
}

/// What a call is given.
#[derive(Default)]
struct Given {
    values: Vec<Value>,
    /// Those that are lists, of which all is given: `[..words]`.
    spread: Vec<usize>,
    /// Some say which argument they are, and can come in another order.
    named: Vec<(usize, Word)>,
    iterations: Option<usize>,
}

#[derive(Default)]
struct Locals {
    values: HashMap<Word, Value>,
    undo: Vec<(Word, Option<Value>)>,
}

impl Locals {
    fn insert(&mut self, name: Word, value: Value) {
        self.undo.push((name, self.values.insert(name, value)));
    }

    fn get(&self, name: &Word) -> Option<&Value> {
        self.values.get(name)
    }

    fn get_mut(&mut self, name: &Word) -> Option<&mut Value> {
        self.values.get_mut(name)
    }

    fn mark(&self) -> usize {
        self.undo.len()
    }

    fn restore(&mut self, mark: usize) {
        self.restore_range(mark, self.undo.len());
    }

    fn restore_range(&mut self, start: usize, end: usize) {
        for (name, old) in self.undo.drain(start..end).rev() {
            match old {
                Some(value) => self.values.insert(name, value),
                None => self.values.remove(&name),
            };
        }
    }
}

struct Scope {
    end: usize,
    mark: usize,
    label_end: Option<usize>,
}

/// Goes through some code in the order that it runs.
struct Walker<'a, 'b, 'c> {
    all: &'b Follower<'a>,
    code: &'a Code,
    file: usize,
    /// The type that the code is in, by its number in the file and as a place.
    kind: u32,
    node: Node,
    at: usize,
    end: usize,
    depth: usize,
    locals: Locals,
    scoped: bool,
    /// Where the statement behind an `else` ends, as far as that is known.
    else_ends: HashMap<usize, usize>,
    /// Methods inside of this one, by what they give back.
    inner: HashMap<Word, Type>,
    gives: Option<Type>,
    /// What a function in here was seen to give back.
    given: Type,
    /// Where the addresses go that the method gives back.
    returned: Option<Taker>,
    /// Finds are only noted with one.
    reader: Option<&'b mut Reader<'c>>,
    qualifying: bool,
    /// The ciphers that are made.
    made: Vec<Algorithm>,
    /// The number of the last line where a program is started or made ready.
    spot: Option<(u32, u32)>,
    caller: Option<Rc<str>>,
}

impl<'a, 'b, 'c> Walker<'a, 'b, 'c> {
    fn new(all: &'b Follower<'a>, file: usize, kind: u32, (from, to): Span) -> Self {
        Self {
            all,
            code: &all.unit(file).code,
            file,
            kind,
            node: all.nodes[file][kind as usize],
            at: from as usize,
            end: to as usize,
            depth: 0,
            locals: Locals::default(),
            scoped: false,
            else_ends: HashMap::new(),
            inner: HashMap::new(),
            gives: None,
            given: Type::unknown(),
            returned: None,
            reader: None,
            qualifying: false,
            made: Vec::new(),
            spot: None,
            caller: None,
        }
    }

    fn what(&self) -> What {
        self.ahead(0)
    }

    fn ahead(&self, count: usize) -> What {
        match self.at + count < self.end {
            true => self.code.what(self.at + count),
            false => What::End,
        }
    }

    fn is(&self, sign: u8) -> bool {
        self.what() == What::Sign(sign)
    }

    fn is_word(&self, word: Word) -> bool {
        self.what() == What::Name(word)
    }

    fn takes(&mut self, sign: u8) -> bool {
        let is = self.is(sign);
        self.at += usize::from(is);
        is
    }

    fn line(&self) -> u32 {
        self.code.line(self.at)
    }

    /// Where the bracket that is here ends.
    fn close(&self) -> usize {
        self.code.close(self.at).min(self.end)
    }

    fn resolve(&self, written: &Written) -> Type {
        self.all.resolve(self.file, self.node, written)
    }

    fn written(&self, is_whole: bool) -> Option<(Written, usize)> {
        let found = self.code.written(self.at, is_whole, &self.all.budget)?;
        (found.1 <= self.end).then_some(found)
    }

    fn body(&mut self, body: &Body) {
        let field = self.all.field_of(self.file, body);
        let method = match field {
            None => self.all.method_of(self.file, body),
            Some(_) => None,
        };
        self.returned = method.map(Taker::Given).or(field.map(Taker::Holds));
        for (index, (name, of)) in body.takes.iter().enumerate() {
            let mut value = Value::of(self.resolve(of));
            if self.follows(&value.of) {
                let place = method.map(|method| Taker::Taken(method, index));
                // `value`, in what sets a property.
                if let Some(place) = place.or(field.map(Taker::Holds)) {
                    value.from = self.taken(place);
                    self.keeps(&mut value);
                }
            }
            self.locals.insert(*name, value);
        }
        let gives = self.resolve(&body.gives);
        if let Some(made) = body.makes {
            self.makes(made);
        }
        self.functions();
        if body.is_value {
            let value = self.expression(Some(&gives));
            self.returns(&value);
        }
        self.gives = Some(gives);
        self.statements();
    }

    /// What the type above is made with, before the code of its own.
    fn makes(&mut self, made: Made) {
        let above = self.all.line(self.node);
        let above = above.first().and_then(|above| above.clone().known());
        let line = match made {
            Made::This => return,
            Made::Base((from, _)) => self.code.line(from as usize),
            Made::Plain => self.code.line(self.at),
        };
        let given = match made {
            Made::Base((from, to)) => {
                let back = (self.at, self.end);
                (self.at, self.end) = (from as usize, to as usize);
                let given = self.arguments(&[]);
                (self.at, self.end) = back;
                given
            }
            _ => Given::default(),
        };
        let line_above = self.all.line(self.node);
        if let Some(node) = line_above.first().and_then(|above| self.all.own(above)) {
            let methods = self.all.methods.get(&(node, CTOR));
            self.gives_to(methods.map_or(&[], Vec::as_slice), None, &given, line);
        }
        if let Some(above) = above {
            self.known(above, ".ctor", &given, line);
        }
    }

    /// Methods in this one can be called before they are written.
    fn functions(&mut self) {
        for at in self.at + 1..self.end {
            if !self.code.is(at, b'(') || self.code.name(at - 1).is_none() {
                continue;
            }
            let close = self.code.close(at);
            let is_function = self.code.is(close + 1, b'{') || self.code.is(close + 1, ARROW);
            if !is_function || self.all.budget.spend(16).is_none() {
                continue;
            }
            // The type before it ends where the name is.
            for start in (at.saturating_sub(12).max(self.at)..at - 1).rev() {
                let Some((written, end)) = self.code.written(start, true, &self.all.budget) else {
                    continue;
                };
                let is_whole = start == self.at
                    || !matches!(
                        self.code.what(start - 1),
                        What::Sign(b'.' | b'<' | b',' | SCOPE)
                    );
                if end == at - 1 && is_whole {
                    let of = self.resolve(&written);
                    if let Some(name) = self.code.name(at - 1) {
                        self.inner.insert(name, of);
                    }
                    break;
                }
            }
        }
    }

    fn statements(&mut self) {
        let mark = self.locals.mark();
        let enclosing = self.scoped;
        let mut scopes = Vec::<Scope>::new();
        let mut pending = None::<(usize, usize)>;
        while self.at < self.end {
            let before = self.at;
            if self.all.budget.spend(8).is_none() {
                self.at = self.end;
                break;
            }
            while scopes.last().is_some_and(|scope| scope.end <= self.at) {
                let scope = scopes.pop().expect("an open scope");
                if let Some(end) = scope.label_end {
                    self.locals.restore_range(scope.mark, end);
                } else {
                    self.locals.restore(scope.mark);
                }
            }
            if let Some((start, end)) = pending.filter(|&(start, _)| start <= self.at) {
                pending = None;
                if start < end && self.at < end {
                    scopes.push(Scope {
                        end,
                        mark: self.locals.mark(),
                        label_end: None,
                    });
                }
            }
            let limit = scopes.last().map_or(self.end, |scope| scope.end);
            if let Some((start, end)) = self.statement_scope(limit) {
                if start == self.at {
                    let mark = self.locals.mark();
                    if self.is_word(CASE) {
                        self.statement();
                        scopes.push(Scope {
                            end,
                            mark,
                            label_end: Some(self.locals.mark()),
                        });
                        continue;
                    }
                    scopes.push(Scope {
                        end,
                        mark,
                        label_end: None,
                    });
                } else {
                    pending = Some((start, end));
                }
            }
            self.scoped = enclosing || !scopes.is_empty();
            self.statement();
            if self.at == before {
                self.at += 1;
            }
        }
        self.locals.restore(mark);
        self.scoped = enclosing;
    }

    fn statement_scope(&mut self, limit: usize) -> Option<(usize, usize)> {
        let head = self.at + 1;
        let body = |head| self.code.close(head).min(limit) + 1;
        let (start, end) = match self.what() {
            What::Sign(b'{') => (self.at, self.close() + 1),
            What::Name(CASE) => (self.at, self.section_end(head, limit)),
            What::Name(FOR | FOREACH | USING | WHILE | FIXED | LOCK)
                if self.code.is(head, b'(') =>
            {
                (self.at, self.embedded_end(body(head), limit))
            }
            What::Name(CATCH) => (self.at, self.embedded_end(self.catch_body(head), limit)),
            What::Name(IF) if self.code.is(head, b'(') && !self.code.is(body(head), b'{') => {
                let start = body(head);
                (start, self.embedded_end(start, limit))
            }
            What::Name(ELSE | DO) if !self.code.is(head, b'{') => {
                let end = self.else_ends.get(&self.at).copied();
                (head, end.unwrap_or_else(|| self.embedded_end(head, limit)))
            }
            _ => return None,
        };
        let end = end.min(limit);
        (start < end).then_some((start, end))
    }

    fn catch_body(&self, mut at: usize) -> usize {
        if self.code.is(at, b'(') {
            at = self.code.close(at) + 1;
        }
        if self.code.is_word(at, WHEN) && self.code.is(at + 1, b'(') {
            at = self.code.close(at + 1) + 1;
        }
        at
    }

    fn section_end(&self, mut at: usize, limit: usize) -> usize {
        while at < limit && self.all.budget.spend(4).is_some() {
            at = match self.code.what(at) {
                What::Name(CASE) | What::Sign(b'}') => break,
                What::Name(DEFAULT) if self.code.is(at + 1, b':') => break,
                What::Name(GOTO) => at + 2,
                What::Sign(b'(' | b'[' | b'{') => self.code.close(at) + 1,
                _ => at + 1,
            };
        }
        at
    }

    fn embedded_end(&mut self, mut at: usize, limit: usize) -> usize {
        let mut tails = Vec::new();
        // `else if (…) … else if (…) …` ends in one place for all of them.
        let mut chain = Vec::new();
        'statement: while at < limit && self.all.budget.spend(4).is_some() {
            match self.code.what(at) {
                What::Sign(b'{') => at = self.code.close(at) + 1,
                What::Name(word @ (IF | FOR | FOREACH | WHILE | USING | LOCK | FIXED | SWITCH))
                    if self.code.is(at + 1, b'(') =>
                {
                    if word == IF {
                        tails.push(IF);
                    }
                    at = self.code.close(at + 1) + 1;
                    continue;
                }
                What::Name(word @ (DO | TRY)) => {
                    tails.push(word);
                    at += 1;
                    continue;
                }
                What::Name(AWAIT | CHECKED | UNCHECKED | UNSAFE)
                    if matches!(
                        self.code.what(at + 1),
                        What::Name(USING | FOREACH) | What::Sign(b'{')
                    ) =>
                {
                    at += 1;
                    continue;
                }
                _ => {
                    while at < limit && self.all.budget.spend(4).is_some() {
                        at = match self.code.what(at) {
                            What::Sign(b';') => {
                                at += 1;
                                break;
                            }
                            What::Sign(b'}') => break,
                            What::Sign(b'(' | b'[' | b'{') => self.code.close(at) + 1,
                            _ => at + 1,
                        };
                    }
                }
            }
            while let Some(tail) = tails.pop() {
                match (tail, self.code.what(at)) {
                    (IF, What::Name(ELSE)) | (TRY, What::Name(FINALLY)) => {
                        if tail == IF && tails.is_empty() {
                            chain.push(at);
                        }
                        at += 1;
                        continue 'statement;
                    }
                    (TRY, What::Name(CATCH)) => {
                        at = self.catch_body(at + 1);
                        tails.push(TRY);
                        continue 'statement;
                    }
                    (DO, What::Name(WHILE)) if self.code.is(at + 1, b'(') => {
                        at = self.code.close(at + 1) + 1;
                        at += usize::from(self.code.is(at, b';'));
                    }
                    _ => {}
                }
            }
            break;
        }
        self.else_ends
            .extend(chain.into_iter().map(|from| (from, at)));
        at
    }

    fn statement(&mut self) {
        match self.what() {
            What::Sign(b'{' | b'}' | b')' | b';' | b',' | b':' | ARROW) => self.at += 1,
            What::Name(RETURN) => {
                self.at += 1;
                let gives = self.gives.clone();
                let value = self.expression(gives.as_ref());
                self.returns(&value);
                if self.given.is == Is::Unknown {
                    self.given = value.of;
                }
            }
            What::Name(AWAIT) if matches!(self.ahead(1), What::Name(FOREACH | USING)) => {
                self.at += 1;
            }
            What::Name(FOREACH) => {
                self.at += 1;
                self.takes(b'(');
                self.each();
            }
            // What is in the brackets is read like any other code.
            What::Name(IF | WHILE | FOR | USING | LOCK | SWITCH | CATCH | FIXED | WHEN) => {
                self.at += 1;
                self.at += usize::from(self.is_word(VAR) && self.ahead(1) == What::Sign(b'('));
                if self.takes(b'(') {
                    self.statement();
                }
            }
            What::Name(CASE) => {
                self.at += 1;
                self.pattern();
                if self.is_word(WHEN) {
                    self.at += 1;
                    self.expression(None);
                }
            }
            What::Name(GOTO) => self.at += 2,
            What::Name(DEFAULT) if self.ahead(1) == What::Sign(b':') => self.at += 2,
            What::Name(
                ELSE | DO | TRY | FINALLY | BREAK | CONTINUE | UNSAFE | CONST | THROW | EXTERN,
            ) => self.at += 1,
            What::Name(YIELD) if matches!(self.ahead(1), What::Name(_)) => self.at += 1,
            What::Name(CHECKED | UNCHECKED) if self.ahead(1) == What::Sign(b'{') => self.at += 1,
            _ => {
                if !self.declaration() {
                    self.expression(None);
                }
            }
        }
    }

    /// `var key in keys`, `RSA key in keys`, `key in keys`, `var (a, b) in keys`.
    fn each(&mut self) -> bool {
        if self.ahead(1) == What::Name(IN) {
            let Some(name) = self.code.name(self.at) else {
                return false;
            };
            self.at += 2;
            let all = self.binary(2, None);
            self.locals.insert(name, one_in(&all, one_of(&all.of)));
            return true;
        }
        if self.is_word(VAR) && self.ahead(1) == What::Sign(b'(') {
            let (from, close) = (self.at + 2, self.code.close(self.at + 1).min(self.end));
            if !self.code.is_word(close + 1, IN) {
                return false;
            }
            self.at = close + 2;
            let of = self.expression(None).of;
            let names = (from..close).filter_map(|at| self.code.name(at));
            for (at, name) in names.enumerate() {
                let of = of.arguments.get(at).cloned();
                let of = of.unwrap_or_else(Type::unknown);
                self.locals.insert(name, Value::of(of));
            }
            return true;
        }
        let Some((written, end)) = self.written(true) else {
            return false;
        };
        let name = self
            .code
            .name(end)
            .filter(|_| self.code.is_word(end + 1, IN));
        let Some(name) = name else { return false };
        self.at = end + 2;
        let all = self.binary(2, None);
        let of = match written.path == [VAR] {
            true => one_of(&all.of),
            false => self.resolve(&written),
        };
        self.locals.insert(name, one_in(&all, of));
        true
    }

    /// `from key in keys where key.KeySize > 1024 select key.SignData(data)`
    fn query(&mut self) -> Option<Value> {
        let start = self.at;
        let mark = self.locals.mark();
        self.at += 1;
        if !self.each() {
            self.at = start;
            return None;
        }
        let mut of = Type::unknown();
        while self.at < self.end && self.all.budget.spend(8).is_some() {
            let What::Name(word) = self.what() else {
                if !self.takes(b',') {
                    break;
                }
                self.expression(None);
                continue;
            };
            let is_order = matches!(self.all.words.text(word), "ascending" | "descending");
            if !is_order && !is_query(word) {
                break;
            }
            self.at += 1;
            match word {
                FROM | JOIN => {
                    self.each();
                }
                LET | INTO => {
                    let name = self.code.name(self.at);
                    self.at += 1;
                    let value = match self.takes(b'=') {
                        true => self.expression(None).of,
                        false => of.clone(),
                    };
                    if let Some(name) = name {
                        self.locals.insert(name, Value::of(value));
                    }
                }
                SELECT => of = self.expression(None).of,
                _ if is_order => {}
                _ => {
                    self.expression(None);
                }
            }
        }
        self.locals.restore(mark);
        Some(Value::of(self.all.holding(of)))
    }

    /// `RSA one = RSA.Create(), two;`, `var (a, b) = …`, `RSA Make() {…}`.
    fn declaration(&mut self) -> bool {
        while matches!(
            self.what(),
            What::Name(REF | READONLY | SCOPED | STATIC | ASYNC)
        ) && matches!(self.ahead(1), What::Name(_))
        {
            self.at += 1;
        }
        if self.is_word(VAR) && self.ahead(1) == What::Sign(b'(') {
            let close = self.code.close(self.at + 1).min(self.end);
            if self.code.is(close + 1, b'=') {
                for at in self.at + 2..close {
                    if let Some(name) = self.code.name(at) {
                        self.locals.insert(name, Value::unknown());
                    }
                }
                self.all.budget.spend(close - self.at);
                self.at = close + 2;
                self.expression(None);
                return true;
            }
        }
        let Some((written, end)) = self.written(true) else {
            return false;
        };
        let Some(name) = self.code.name(end).filter(|_| end < self.end) else {
            return false;
        };
        // `from key in keys`, `select key`, `x is Key or Other`.
        let first = written.path.first().copied().unwrap_or(EMPTY);
        if matches!(name, AND | OR | WHEN | WITH) || is_query(first) {
            return false;
        }
        let behind = match end + 1 < self.end {
            true => self.code.what(end + 1),
            false => What::End,
        };
        match behind {
            What::Sign(b'(') => {
                let close = self.code.close(end + 1);
                let is_function = self.code.is(close + 1, b'{')
                    || self.code.is(close + 1, ARROW)
                    || self.code.is_word(close + 1, WHERE);
                if !is_function {
                    return false;
                }
                let of = self.resolve(&written);
                if self.reader.is_some() {
                    self.all.inner.borrow_mut().push((self.kind, name));
                }
                self.inner.insert(name, of);
                self.at = end + 1;
                self.function(None, None);
                true
            }
            What::Sign(b'=' | b';' | b',' | b')' | b']' | b'}' | ARROW)
            | What::Name(IN)
            | What::End => {
                let is_open = written.path == [VAR];
                let of = self.resolve(&written);
                let mut name = name;
                self.at = end + 1;
                loop {
                    let value = match self.takes(b'=') {
                        true => self.expression((!is_open).then_some(&of)),
                        // Nothing yet: `Uri address;`
                        false => Value {
                            from: match self.is(b';') || self.is(b',') {
                                true => From::default(),
                                false => From::open(),
                            },
                            ..Value::unknown()
                        },
                    };
                    let of = if is_open {
                        value.of.clone()
                    } else {
                        of.clone()
                    };
                    let mut value = Value {
                        slot: None,
                        is_type: false,
                        space: None,
                        local: None,
                        of,
                        ..value
                    }
                    .narrow_basic_integer(!is_open && self.all.files[self.file].basic);
                    self.keeps(&mut value);
                    self.locals.insert(name, value);
                    let next = self.code.name(self.at + 1).filter(|_| self.is(b','));
                    let next =
                        next.filter(|_| matches!(self.ahead(2), What::Sign(b'=' | b';' | b',')));
                    let Some(next) = next else { return true };
                    name = next;
                    self.at += 2;
                }
            }
            _ => false,
        }
    }

    /// `(RSA key, int size)` of a function in here, from its bracket on.
    /// `for_them` are the types that they have if they don't say one.
    fn parameters(&mut self, for_them: Option<&Type>) {
        let for_them = for_them.map(|of| self.asks(of)).unwrap_or_default();
        let close = self.close();
        self.at += 1;
        let mut number = 0;
        while self.at < close {
            self.all.budget.spend(2);
            while matches!(
                self.what(),
                What::Name(REF | OUT | IN | PARAMS | SCOPED | READONLY | THIS)
            ) {
                self.at += 1;
            }
            let written = self.written(true);
            let named = written.and_then(|(written, end)| {
                let name = self.code.name(end).filter(|_| end < close)?;
                Some((name, self.resolve(&written)))
            });
            let named = named.or_else(|| {
                let of = for_them.get(number).cloned();
                let name = self.code.name(self.at)?;
                Some((name, of.unwrap_or_else(Type::unknown)))
            });
            if let Some((name, of)) = named {
                self.locals.insert(name, Value::of(of));
            }
            while self.at < close && !self.is(b',') {
                self.at = match self.what() {
                    What::Sign(b'(' | b'[' | b'{') => self.close() + 1,
                    _ => self.at + 1,
                };
            }
            self.at += 1;
            number += 1;
        }
        self.at = close + 1;
    }

    /// What a function of this type takes.
    fn asks(&self, of: &Type) -> Vec<Type> {
        let delegate = self.all.own(of);
        let delegate = delegate.and_then(|node| self.all.methods.get(&(node, INVOKE)));
        let Some(at) = delegate.and_then(|methods| methods.first()) else {
            return of.arguments.to_vec();
        };
        let takes = self.all.method(*at).takes.iter();
        takes.map(|written| self.all.part(*at, written)).collect()
    }

    fn expression(&mut self, wanted: Option<&Type>) -> Value {
        self.binary(0, wanted)
    }

    /// Whether code can go on this deep. If not, it is left out.
    fn enter(&mut self) -> bool {
        if self.depth >= MAX_DEPTH || self.all.budget.spend(8).is_none() {
            if self.depth >= MAX_DEPTH {
                self.all.is_deep.set(true);
            }
            self.at = match self.what() {
                What::Sign(b'(' | b'[' | b'{') => self.close() + 1,
                _ => self.at + 1,
            };
            return false;
        }
        self.depth += 1;
        true
    }

    /// Everything that binds at least this strongly.
    fn binary(&mut self, least: u8, wanted: Option<&Type>) -> Value {
        if !self.enter() {
            return Value::unknown();
        }
        let mut left = self.operand(wanted);
        while self.at < self.end {
            if self.all.budget.spend(4).is_none() {
                break;
            }
            let sign = match self.what() {
                What::Sign(sign) => sign,
                What::Name(IS) => {
                    self.at += 1;
                    self.pattern();
                    left = Value::unknown();
                    continue;
                }
                What::Name(AS) => {
                    self.at += 1;
                    let Some((written, end)) = self.written(false) else {
                        break;
                    };
                    self.at = end;
                    left = Value::of(self.resolve(&written));
                    continue;
                }
                What::Name(SWITCH) if self.ahead(1) == What::Sign(b'{') => {
                    self.at += 1;
                    left = self.choices(wanted);
                    continue;
                }
                What::Name(WITH) if self.ahead(1) == What::Sign(b'{') => {
                    self.at += 1;
                    let (of, object) = (left.of.clone(), left.from.clone());
                    self.filled(&of, &object);
                    continue;
                }
                _ => break,
            };
            let strength = match sign {
                b'=' | ADDS | CHANGES | RESIZES | PRESERVES => 1,
                b'?' => 2,
                OTHERWISE => 3,
                EITHER => 4,
                BOTH => 5,
                b'|' => 6,
                b'^' => 7,
                b'&' => 8,
                SAME | OTHER => 9,
                b'<' | b'>' | LESS | MORE => 10,
                SHIFT => 11,
                b'+' | b'-' => 12,
                BASIC_MOD => 13,
                INT_DIV => 14,
                b'*' | b'/' | b'%' | FLOAT_DIV => 15,
                RANGE => 16,
                _ => break,
            };
            if strength < least {
                break;
            }
            self.at += 1;
            match sign {
                b'=' | ADDS | CHANGES | RESIZES | PRESERVES => {
                    let of = left.of.clone();
                    let right = self.binary(1, Some(&of));
                    self.set(&left, &right, sign);
                    left = Value {
                        slot: None,
                        local: None,
                        ..right
                    };
                }
                b'?' => {
                    let one = self.binary(1, wanted);
                    self.takes(b':');
                    let other = self.binary(1, wanted);
                    left = either(one, other);
                }
                OTHERWISE => {
                    let of = left.of.clone();
                    let other = self.binary(3, Some(&of));
                    left = either(left, other);
                }
                // Two of these are one that moves to the right.
                b'>' if self.is(b'>') => {
                    self.at += 1;
                    self.binary(12, None);
                    left = Value::unknown();
                }
                _ => {
                    let right = self.binary(strength + 1, None);
                    left = self.together(sign, left, right);
                }
            }
        }
        self.depth -= 1;
        left
    }

    fn together(&self, sign: u8, left: Value, right: Value) -> Value {
        if let (b'+', Some(one), Some(other)) = (sign, left.text, right.text) {
            let words = self.all.words;
            let whole = format!("{}{}", words.text(one), words.text(other));
            let from = self.all.addresses.borrow_mut().begins(&left.from);
            let from = from.told(Text::whole(&whole));
            // One that nothing else says is no name of an algorithm either.
            return Value {
                text: words.find(&whole),
                from,
                ..Value::of(Type::of(Is::Outside(STRING)))
            };
        }
        let of = match left.of.is {
            Is::Unknown => right.of.clone(),
            _ => left.of.clone(),
        };
        let bits = match sign {
            b'|' => left.bits | right.bits,
            b'&' => left.bits & right.bits,
            _ => 0,
        };
        let number = left.number.zip(right.number).and_then(|(a, b)| match sign {
            b'|' => Some(a | b),
            b'&' => Some(a & b),
            b'^' => Some(a ^ b),
            b'+' => a.checked_add(b),
            b'-' => a.checked_sub(b),
            b'*' => a.checked_mul(b),
            b'/' | INT_DIV => a.checked_div(b),
            b'%' | BASIC_MOD => a.checked_rem(b),
            FLOAT_DIV
                if !left.is_choice
                    && !right.is_choice
                    && left.of.arrays == 0
                    && right.of.arrays == 0
                    && matches!(left.of.is, Is::Outside(INT | LONG_TYPE) | Is::Unknown)
                    && matches!(right.of.is, Is::Outside(INT | LONG_TYPE) | Is::Unknown)
                    && a.unsigned_abs() <= 1 << 53
                    && b.unsigned_abs() <= 1 << 53
                    && a.checked_rem(b) == Some(0) =>
            {
                a.checked_div(b)
            }
            SHIFT => a.checked_shl(u32::try_from(b).ok()?),
            _ => None,
        });
        let from = match sign == b'+' && number.is_none() {
            true => {
                let text = said(&left).then(&said(&right));
                let begun = self.all.addresses.borrow_mut().begins(&left.from);
                self.all.budget.spend(16);
                begun.told(text)
            }
            false => From::open(),
        };
        Value {
            bits: number.map_or(bits, |number| number as i32),
            number,
            from,
            ..Value::of(match sign {
                b'|' | b'&' | b'^' => of,
                b'+' | b'-' | b'*' | b'/' | b'%' | INT_DIV | BASIC_MOD | SHIFT
                    if number.is_some() =>
                {
                    Type::of(Is::Outside(INT))
                }
                _ => Type::unknown(),
            })
        }
    }

    /// Something gets another value.
    fn set(&mut self, left: &Value, right: &Value, sign: u8) {
        if matches!(sign, RESIZES | PRESERVES) {
            let mut replacement = Value::of(left.of.clone());
            if sign == PRESERVES {
                let length = right.number.and_then(int32).map(|upper| upper + 1);
                if let Some(length) = length.filter(|&length| length >= 0) {
                    replacement.from = replacement.from.told(left.from.text.prefix(length));
                } else if let Some(reader) = &mut self.reader {
                    let line = self.code.line(self.at.saturating_sub(1));
                    reader.into.missed(
                        &reader.place.location,
                        format!(
                            "has a Visual Basic array resize with an open bound at line {line}"
                        ),
                    );
                }
            }
            if let Some(name) = left.local {
                if self.scoped {
                    if let Some(local) = self.locals.get_mut(&name) {
                        local.from.merge(&From::open());
                        (local.number, local.text) = (None, None);
                    }
                    if let Some(reader) = &mut self.reader {
                        let line = self.code.line(self.at.saturating_sub(1));
                        reader.into.missed(
                            &reader.place.location,
                            format!(
                            "has a Visual Basic array resize with an open result at line {line}"
                        ),
                        );
                    }
                } else {
                    self.locals.insert(name, replacement);
                }
            } else if let Some(slot) = &left.slot {
                if self.follows(&left.of) {
                    if let Some(reader) = &mut self.reader {
                        reader.into.missed(
                            &reader.place.location,
                            "has a Visual Basic array resize through a member that is not resolved",
                        );
                    }
                }
                self.set_member(
                    (&slot.owner, &slot.object),
                    slot.name,
                    replacement,
                    slot.line,
                );
            }
            return;
        }
        if let Some(name) = left.local {
            if let Some(local) = self.locals.get_mut(&name) {
                local.bits |= right.bits;
                // It isn't what it started with any more.
                (local.number, local.text) = (None, None);
                if sign != ADDS {
                    let mut program = self.all.addresses.borrow_mut();
                    // `address += "s://…"`
                    let begun = (sign == CHANGES).then(|| {
                        let text = local.from.text.then(&said(right));
                        program.begins(&local.from).told(text)
                    });
                    program.gets(&mut local.from, begun.as_ref().unwrap_or(&right.from));
                }
                if local.of.is == Is::Unknown && sign == b'=' {
                    local.of = right.of.clone();
                }
            }
        }
        let Some(slot) = &left.slot else { return };
        let mut value = right.clone();
        if sign == ADDS {
            (value.bits, value.number) = (left.bits | right.bits, None);
        }
        if sign == CHANGES {
            if self.kind(&slot.owner) == STARTS {
                let given = Given {
                    values: vec![value],
                    ..Given::default()
                };
                let on = Value {
                    from: slot.object.clone(),
                    ..Value::of(slot.owner.clone())
                };
                let name = format!("add_{}", self.all.words.text(slot.name));
                self.noted(&on, &name, &given, slot.line);
                return;
            }
            let begun = self.all.addresses.borrow_mut().begins(&left.from);
            value.from = begun.told(left.from.text.then(&said(right)));
        }
        self.set_member((&slot.owner, &slot.object), slot.name, value, slot.line);
    }

    fn set_member(&mut self, (owner, object): (&Type, &From), name: Word, value: Value, line: u32) {
        let own = self
            .all
            .own(owner)
            .and_then(|node| self.all.field(node, name));
        if let Some(field) = own {
            if self.follows(&self.all.type_of_field(field)) {
                self.puts(Taker::Holds(field), &value.from);
            }
            return;
        }
        let Some(known) = self.all.known(owner) else {
            let name = format!("set_{}", self.all.words.text(name));
            let given = Given {
                values: vec![value],
                ..Given::default()
            };
            let on = Value {
                from: object.clone(),
                ..Value::of(owner.clone())
            };
            self.noted(&on, &name, &given, line);
            self.outside(&on, &name, &given, line);
            return;
        };
        let name = format!("set_{}", self.all.words.text(name));
        let given = Given {
            values: vec![value],
            ..Given::default()
        };
        // The mode is that of this cipher, and not of the last one made.
        let of = &API.types[known];
        if let (Some(cipher), Some(reader)) = (cipher(of.name), &mut self.reader) {
            if of.space == CRYPTOGRAPHY {
                reader.cipher = Some(cipher);
            }
        }
        self.known(known, &name, &given, line);
    }

    /// `x switch { RSA key => …, _ => … }`, from the bracket on.
    fn choices(&mut self, wanted: Option<&Type>) -> Value {
        let close = self.close();
        let mut all: Option<Value> = None;
        self.at += 1;
        while self.at < close {
            let before = self.at;
            let mark = self.locals.mark();
            self.pattern();
            if self.is_word(WHEN) {
                self.at += 1;
                self.expression(None);
            }
            if self.takes(ARROW) {
                let value = self.expression(wanted);
                all = Some(match all {
                    Some(all) => either(all, value),
                    None => value,
                });
            }
            self.takes(b',');
            self.locals.restore(mark);
            if self.at == before {
                self.at += 1;
            }
        }
        self.at = close + 1;
        all.unwrap_or_else(Value::unknown)
    }

    /// What a value is compared with: `not null`, `RSA { KeySize: > 2048 } key`.
    fn pattern(&mut self) {
        if !self.enter() {
            return;
        }
        loop {
            while self.is_word(NOT) {
                self.at += 1;
            }
            match self.what() {
                What::Sign(b'(' | b'[' | b'{') => self.patterns(),
                What::Sign(b'<' | b'>' | LESS | MORE | RANGE) => {
                    self.at += 1;
                    self.binary(11, None);
                }
                _ => match self.written(false) {
                    Some((written, end)) => {
                        let name = self
                            .code
                            .name(end)
                            .filter(|name| end < self.end && !matches!(*name, AND | OR | WHEN));
                        self.at = end;
                        let of = self.resolve(&written);
                        if let Some(name) = name {
                            self.locals.insert(name, Value::of(of.clone()));
                            self.at += 1;
                        }
                        if matches!(self.what(), What::Sign(b'(' | b'{')) {
                            self.patterns();
                            let name = self.code.name(self.at);
                            let name = name.filter(|name| !matches!(*name, AND | OR | WHEN));
                            if let Some(name) = name.filter(|_| self.at < self.end) {
                                self.locals.insert(name, Value::of(of));
                                self.at += 1;
                            }
                        }
                    }
                    None => {
                        self.binary(11, None);
                    }
                },
            }
            if !(self.is_word(AND) || self.is_word(OR)) {
                break;
            }
            self.at += 1;
            if self.all.budget.spend(4).is_none() {
                break;
            }
        }
        self.depth -= 1;
    }

    /// Those in brackets, of which some say what they are for.
    fn patterns(&mut self) {
        let close = self.close();
        self.at += 1;
        while self.at < close {
            let before = self.at;
            let mut names = self.at;
            while self.code.name(names).is_some() && self.code.is(names + 1, b'.') {
                names += 2;
            }
            if self.code.name(names).is_some() && self.code.is(names + 1, b':') {
                self.at = names + 2;
            }
            self.pattern();
            self.takes(b',');
            if self.at == before {
                self.at += 1;
            }
        }
        self.at = close + 1;
    }

    /// A value and all that is asked of it.
    fn operand(&mut self, wanted: Option<&Type>) -> Value {
        let mut is_less = false;
        let (mut waits, mut is_out, mut is_lent) = (false, false, false);
        loop {
            match self.what() {
                What::Sign(b'-') => is_less = !is_less,
                What::Sign(b'!' | b'~' | b'+' | b'&' | b'*' | b'^' | STEP | RANGE) => {}
                What::Name(AWAIT) if !matches!(self.ahead(1), What::Sign(b'=' | b';' | b')')) => {
                    waits = true;
                }
                What::Name(sign @ (REF | OUT)) => {
                    is_out |= sign == OUT;
                    is_lent = true;
                    let local = self.code.name(self.at + 1);
                    if let Some(local) = local.and_then(|name| self.locals.get_mut(&name)) {
                        (local.number, local.text) = (None, None);
                        let mut program = self.all.addresses.borrow_mut();
                        program.gets(&mut local.from, &From::open());
                    }
                }
                What::Name(IN | THROW | STACKALLOC | CONST | SCOPED) => {}
                What::Name(STATIC | ASYNC)
                    if matches!(self.ahead(1), What::Name(_) | What::Sign(b'(')) => {}
                _ => break,
            }
            self.at += 1;
        }
        // `out var key`, or `RSA key` where a value can only be a new name.
        if matches!(self.what(), What::Name(_))
            && matches!(
                self.ahead(1),
                What::Name(_) | What::Sign(b'<' | b'.' | b'[' | b'?')
            )
        {
            let start = self.at;
            if !self.is_word(NEW) && self.declaration() {
                let name = self.code.name(self.at - 1).filter(|_| is_out);
                if let Some(local) = name.and_then(|name| self.locals.get_mut(&name)) {
                    local.from = From::open();
                }
                return Value {
                    local: name,
                    ..Value::unknown()
                };
            }
            self.at = start;
        }
        let first = self.primary(wanted);
        let mut value = self.asked(first);
        // `Set(ref this.address)`
        if let Some(slot) = value.slot.as_ref().filter(|_| is_lent) {
            let own = self.all.own(&slot.owner);
            if let Some(field) = own.and_then(|node| self.all.field(node, slot.name)) {
                self.puts(Taker::Holds(field), &From::open());
            }
        }
        if waits {
            // `await key.LoadAsync()`
            if let Some(inner) = value.of.arguments.first() {
                value = Value {
                    from: value.from,
                    ..Value::of(inner.clone())
                };
            }
        }
        if is_less {
            value.number = value.number.and_then(i64::checked_neg);
        }
        value
    }

    fn primary(&mut self, wanted: Option<&Type>) -> Value {
        let line = self.line();
        let what = self.what();
        match what {
            What::Text(word) => {
                self.at += 1;
                self.says(word, line);
                Value {
                    text: Some(word),
                    from: match word {
                        LONG => From::text("").told(Text::Open),
                        _ => From::text(self.all.words.text(word)),
                    },
                    ..Value::of(Type::of(Is::Outside(STRING)))
                }
            }
            What::Number(number) => {
                self.at += 1;
                Value::number(number, Type::of(Is::Outside(INT)))
            }
            What::Name(word @ (TRUE | FALSE)) => {
                self.at += 1;
                Value {
                    is_choice: true,
                    ..Value::number(i64::from(word == TRUE), Type::of(Is::Outside(BOOL)))
                }
            }
            What::Name(NULL) => {
                self.at += 1;
                Value {
                    from: From::default(),
                    ..Value::unknown()
                }
            }
            What::Name(NEW) => self.new_one(wanted),
            What::Name(THIS) => {
                self.at += 1;
                Value::of(self.all.type_of(self.node))
            }
            What::Name(BASE) => {
                self.at += 1;
                let line = self.all.line(self.node);
                Value::of(line.first().cloned().unwrap_or_else(Type::unknown))
            }
            What::Name(TYPEOF | SIZEOF | NAMEOF) if self.ahead(1) == What::Sign(b'(') => {
                self.at += 1;
                self.at = self.close() + 1;
                Value::unknown()
            }
            What::Name(DEFAULT) => {
                self.at += 1;
                if self.is(b'(') {
                    self.at = self.close() + 1;
                }
                Value::of(wanted.cloned().unwrap_or_else(Type::unknown))
            }
            What::Name(CHECKED | UNCHECKED) if self.ahead(1) == What::Sign(b'(') => {
                self.at += 1;
                self.primary(wanted)
            }
            What::Name(DELEGATE) => {
                self.at += 1;
                self.function(wanted, None)
            }
            What::Name(GLOBAL) if self.ahead(1) == What::Sign(SCOPE) => {
                self.at += 1;
                Value {
                    space: Some(ROOT),
                    ..Value::unknown()
                }
            }
            What::Name(word) => {
                if self.ahead(1) == What::Sign(ARROW) {
                    self.at += 1;
                    return self.function(wanted, Some(word));
                }
                if word == FROM && matches!(self.ahead(1), What::Name(_)) {
                    if let Some(all) = self.query() {
                        return all;
                    }
                }
                self.at += 1;
                self.named(word, line)
            }
            What::Sign(b'(') => self.brackets(wanted),
            What::Sign(b'[') => {
                let of = wanted.map(Type::element);
                let from = self.listed(of.as_ref());
                Value {
                    from,
                    ..Value::of(wanted.cloned().unwrap_or_else(Type::unknown))
                }
            }
            What::Sign(b'{') => {
                let of = wanted.map(Type::element);
                let from = self.listed(of.as_ref());
                Value {
                    from,
                    ..Value::of(wanted.cloned().unwrap_or_else(Type::unknown))
                }
            }
            What::Letter(letter) => {
                self.at += 1;
                Value {
                    from: From::open().told(Text::whole(letter.encode_utf8(&mut [0; 4]))),
                    ..Value::unknown()
                }
            }
            What::Literal => {
                self.at += 1;
                Value::unknown()
            }
            _ => Value::unknown(),
        }
    }

    fn function(&mut self, wanted: Option<&Type>, parameter: Option<Word>) -> Value {
        let mark = self.locals.mark();
        if let Some(name) = parameter {
            let of = wanted.and_then(|wanted| self.asks(wanted).into_iter().next());
            self.locals
                .insert(name, Value::of(of.unwrap_or_else(Type::unknown)));
        } else if self.is(b'(') {
            self.parameters(wanted);
        }
        self.takes(ARROW);
        let gives = self.gives.take();
        let returned = self.returned.take();
        let given = std::mem::replace(&mut self.given, Type::unknown());
        if self.is(b'{') {
            if self.enter() {
                let (close, end) = (self.close(), self.end);
                self.at += 1;
                self.end = close;
                self.statements();
                self.end = end;
                self.at = close + 1;
                self.depth -= 1;
            }
        } else {
            self.given = self.expression(None).of;
        }
        self.gives = gives;
        self.returned = returned;
        self.locals.restore(mark);
        let given = std::mem::replace(&mut self.given, given);
        let of = self
            .all
            .with_arguments(Type::of(Is::Outside(DELEGATE)), [given]);
        Value::of(of)
    }

    /// `(a + b)`, `(RSA) key`, `(key, size) => …`, `(a, b)`.
    fn brackets(&mut self, wanted: Option<&Type>) -> Value {
        let close = self.close();
        if self.code.is(close + 1, ARROW) && close + 1 < self.end {
            return self.function(wanted, None);
        }
        let start = self.at;
        self.at += 1;
        if let Some((written, end)) = self.written(true) {
            let is_behind = close + 1 < self.end
                && match self.code.what(close + 1) {
                    What::Text(_) | What::Number(_) | What::Letter(_) | What::Literal => true,
                    What::Sign(sign) => matches!(sign, b'(' | b'!' | b'~'),
                    What::Name(word) => {
                        !matches!(word, IS | AS | SWITCH | WITH | AND | OR | WHEN | IN)
                    }
                    What::End => false,
                };
            // `(int)-1`
            let is_built_in = written.path.last().is_some_and(|word| is_built_in(*word))
                && written.path.len() == 1;
            if end == close && (is_behind || is_built_in) {
                self.at = close + 1;
                let of = self.resolve(&written);
                if !self.enter() {
                    return Value::of(of);
                }
                let value = self.operand(Some(&of));
                self.depth -= 1;
                return Value {
                    of,
                    slot: None,
                    local: None,
                    is_type: false,
                    space: None,
                    ..value
                }
                .narrow_basic_integer(self.all.files[self.file].basic);
            }
        }
        self.at = start;
        // `$"https://{host}"` is a list that starts with a text.
        let is_text = matches!(self.code.what(start + 1), What::Text(_));
        let mut given = self.arguments(&[]);
        match given.values.len() {
            1 => given.values.remove(0),
            _ if is_text => {
                let mut pieces = given.values.iter();
                let first = pieces.find(|piece| piece.text != Some(EMPTY));
                let first = first.map_or_else(From::default, |first| first.from.clone());
                let text = Text::joined(given.values.iter().map(said).collect());
                Value {
                    from: self.all.addresses.borrow_mut().begins(&first).told(text),
                    ..Value::unknown()
                }
            }
            _ => Value::unknown(),
        }
    }

    /// `new RSACryptoServiceProvider(2048) { … }`, `new()`, `new[] {…}`.
    fn new_one(&mut self, wanted: Option<&Type>) -> Value {
        let line = self.line();
        self.at += 1;
        let of = match self.what() {
            What::Sign(b'(') => wanted.cloned().unwrap_or_else(Type::unknown),
            What::Sign(b'{') => Type::unknown(),
            What::Sign(b'[') => {
                self.at = self.close() + 1;
                let of = wanted.map(Type::element);
                let from = match self.is(b'{') {
                    true => self.listed(of.as_ref()),
                    false => From::open(),
                };
                return Value {
                    from,
                    ..Value::of(wanted.cloned().unwrap_or_else(Type::unknown))
                };
            }
            _ => {
                let Some((written, end)) = self.written(false) else {
                    return Value::unknown();
                };
                self.at = end;
                self.resolve(&written)
            }
        };
        if self.is(b'[') {
            // `new byte[32]`, which could have been `new RSA[] {…}` before.
            self.arguments(&[]);
            let mut of = of;
            of.arrays += 1;
            return self.array(of);
        }
        if of.arrays > 0 {
            return self.array(of);
        }
        let methods = self
            .all
            .own(&of)
            .and_then(|node| self.all.methods.get(&(node, CTOR)));
        let given = match self.is(b'(') {
            true => self.arguments(methods.map_or(&[], Vec::as_slice)),
            false => Given::default(),
        };
        self.gives_to(methods.map_or(&[], Vec::as_slice), None, &given, line);
        let object = Value::of(of.clone());
        let text = match of.is {
            Is::Outside(_) => self.noted(&object, ".ctor", &given, line),
            _ => Text::Open,
        };
        let mut from = From::open();
        match of.is {
            Is::Known(known) => {
                self.known(known, ".ctor", &given, line);
            }
            Is::Own(node) => self.own_algorithm(node, line),
            _ => match self.outside(&object, ".ctor", &given, line) {
                Some(made) => from = made.from,
                None => self.handed(&of, &given),
            },
        }
        let from = from.told(text);
        if self.is(b'{') {
            self.filled(&of, &from);
        }
        Value {
            from,
            ..Value::of(of)
        }
    }

    /// `{ "dgst", "-md5" }` of an array, or one that is empty.
    fn array(&mut self, of: Type) -> Value {
        let from = match self.is(b'{') {
            true => self.listed(Some(&of.element())),
            false => {
                let line = self.line();
                self.object(line)
            }
        };
        Value {
            from,
            ..Value::of(of)
        }
    }

    /// One that is made of a type that is an algorithm by its name.
    fn own_algorithm(&mut self, node: Node, line: u32) {
        let Some(algorithm) = self.all.algorithm(node) else {
            return;
        };
        // One algorithm that is made of another is still one.
        if self.all.algorithm(self.node).is_some() {
            return;
        }
        let (file, kind) = self.all.places[node as usize].kinds[0];
        let symbol = self.all.symbol(file, kind as u32);
        if let Some(reader) = &mut self.reader {
            let mut place = reader.place.clone();
            (place.symbol, place.line) = (symbol, Some(line));
            reader.into.found(algorithm, None, place);
        }
    }

    /// `{ Mode = CipherMode.CBC, Key = key }`, from the bracket on.
    fn filled(&mut self, of: &Type, object: &From) {
        if !self.enter() {
            return;
        }
        let close = self.close();
        self.at += 1;
        while self.at < close {
            let before = self.at;
            let name = self.code.name(self.at);
            let line = self.line();
            match name.filter(|_| self.ahead(1) == What::Sign(b'=')) {
                Some(name) => {
                    self.at += 2;
                    let mut wanted = self.type_of_member(of, name);
                    if self.is(b'{') {
                        let mut from = From::open();
                        if let Some(value) = self.made_ready(of, object, name) {
                            (wanted, from) = (value.of, value.from);
                        }
                        self.filled(&wanted, &from);
                    } else {
                        let value = self.expression(Some(&wanted));
                        self.set_member((of, object), name, value, line);
                    }
                }
                None if self.is(b'{') => {
                    self.listed(None);
                }
                None => {
                    let value = self.expression(Some(&of.element()));
                    let mut program = self.all.addresses.borrow_mut();
                    program.notes.adds(&object.text, &said(&value));
                }
            }
            self.takes(b',');
            if self.at == before {
                self.at += 1;
            }
        }
        self.at = close + 1;
        self.depth -= 1;
    }

    /// The values of a list, from the bracket on.
    fn listed(&mut self, of: Option<&Type>) -> From {
        let line = self.line();
        let given = self.arguments_for(|_| of.cloned());
        let list = self.object(line);
        self.puts_in(&list, &given.values, &given.spread);
        list
    }

    fn puts_in(&self, list: &From, values: &[Value], spread: &[usize]) {
        if !list.text.is_told() {
            return;
        }
        let notes = &mut self.all.addresses.borrow_mut().notes;
        for (at, value) in values.iter().enumerate() {
            match spread.contains(&at) {
                true => notes.adds_all(&list.text, &value.from.text),
                false => notes.adds(&list.text, &said(value)),
            }
        }
    }

    /// A new list, if it can be what a program is given.
    fn object(&mut self, line: u32) -> From {
        let Some(spot) = self.spot(line) else {
            return From::open();
        };
        let mut program = self.all.addresses.borrow_mut();
        From::open().told(program.notes.object(spot))
    }

    /// A number for this line, if anything starts programs at all.
    fn spot(&mut self, line: u32) -> Option<u32> {
        let reader = self.reader.as_ref()?;
        if !self.all.addresses.borrow().notes.is_on {
            return None;
        }
        if let Some((_, spot)) = self.spot.filter(|(last, _)| *last == line) {
            return Some(spot);
        }
        self.all.budget.spend(16)?;
        let caller = self.caller.get_or_insert_with(|| {
            let caller = reader.place.caller.as_deref();
            caller.unwrap_or_default().into()
        });
        let mut spots = self.all.spots.borrow_mut();
        let spot = u32::try_from(spots.len()).ok()?;
        spots.push((self.file, line, caller.clone()));
        self.spot = Some((line, spot));
        Some(spot)
    }

    /// What a call says about commands, and about the text or list that it gives.
    fn noted(&mut self, on: &Value, name: &str, given: &Given, line: u32) -> Text {
        let Some(spot) = self.spot(line) else {
            return Text::Open;
        };
        let mut all = Vec::new();
        if !on.is_type {
            all.push(on);
        }
        all.extend(&given.values);
        if self.all.budget.spend(16 + all.len()).is_none() {
            return Text::Open;
        }
        let kinds = all.iter().map(|value| match value.of.is {
            Is::Outside(STRING) if value.of.arrays == 0 => Kind::Text,
            _ if value.text.is_some() => Kind::Text,
            _ if value.number.is_some() => Kind::Number,
            _ => Kind::Other,
        });
        let kinds: Vec<_> = kinds.collect();
        let texts: Vec<_> = all.into_iter().map(said).collect();
        let process = match on.of.is {
            Is::Own(node) if name == "Start" => self.all.is_process(node),
            _ => None,
        };
        let kind = self.kind(process.as_ref().unwrap_or(&on.of));
        let notes = &mut self.all.addresses.borrow_mut().notes;
        notes.called(spot, (kind, name), &texts, &kinds)
    }

    /// `process.StartInfo` and `info.ArgumentList`, which are there from the start.
    fn made_ready(&self, of: &Type, object: &From, name: Word) -> Option<Value> {
        let words = self.all.words;
        let of = match (self.kind(of), words.text(name)) {
            (PROCESS, "StartInfo") => Type::of(Is::Outside(words.find(STARTS)?)),
            (STARTS, "ArgumentList") => Type::unknown(),
            _ => return None,
        };
        Some(Value {
            from: From::open().told(object.text.clone()),
            ..Value::of(of)
        })
    }

    /// The type of a field or property, without asking for it.
    fn type_of_member(&self, of: &Type, name: Word) -> Type {
        if let Some(field) = self.all.own(of).and_then(|node| self.all.field(node, name)) {
            return self.all.type_of_field(field);
        }
        let Some(known) = self.all.known(of) else {
            return Type::unknown();
        };
        let name = format!("get_{}", self.all.words.text(name));
        let mut line = API.line(known);
        let found = line.find_map(|at| API.types[at].members.get(&*name)?.first());
        found.map_or_else(Type::unknown, |found| given_back(found.gives))
    }

    /// What is in the brackets here, for one of these methods.
    fn arguments(&mut self, methods: &[At]) -> Given {
        let of = self.all.budget.spend(methods.len()).and_then(|()| {
            let [only] = methods else { return None };
            Some(*only)
        });
        let all = self.all;
        self.arguments_for(|number| {
            let of = of?;
            let written = all.method(of).takes.get(number)?;
            Some(all.part(of, written))
        })
    }

    fn arguments_for(&mut self, wanted: impl Fn(usize) -> Option<Type>) -> Given {
        let mut given = Given::default();
        if !self.enter() {
            return given;
        }
        let (close, end) = (self.close(), self.end);
        self.at += 1;
        self.end = close;
        while self.at < close {
            let before = self.at;
            // `size: 2048`
            if let Some(word) = self
                .code
                .name(self.at)
                .filter(|_| self.ahead(1) == What::Sign(b':'))
            {
                // Visual Basic takes it in any spelling.
                if self.all.words.text(word).eq_ignore_ascii_case("iterations") {
                    given.iterations = Some(given.values.len());
                }
                if given.values.len() < 256 {
                    given.named.push((given.values.len(), word));
                }
                self.at += 2;
            }
            let of = wanted(given.values.len());
            if self.is(RANGE) {
                given.spread.push(given.values.len());
            }
            let value = self.expression(of.as_ref());
            if given.values.len() < 256 {
                given.values.push(value);
            }
            while self.at < close && !self.is(b',') {
                // Something that isn't understood, but could be code.
                let before = self.at;
                self.statement();
                if self.at == before || self.all.budget.spend(8).is_none() {
                    self.at += 1;
                }
            }
            self.at += 1;
            if self.at == before {
                self.at += 1;
            }
        }
        self.end = end;
        self.at = close + 1;
        self.depth -= 1;
        given
    }

    /// A text can be an address that stands for an algorithm.
    fn says(&mut self, word: Word, line: u32) {
        if let Some(reader) = &mut self.reader {
            reader.place.line = Some(line);
            reader.says(self.all.words.text(word));
        }
    }

    /// A name with nothing before it.
    fn named(&mut self, name: Word, line: u32) -> Value {
        let mut arguments = Vec::new();
        if self.is(b'<') {
            if let Some((all, end)) = self.types() {
                (arguments, self.at) = (all, end);
            }
        }
        if self.is(b'(') {
            return self.called(name, &arguments, line);
        }
        if let Some(local) = self.locals.get(&name) {
            return Value {
                local: Some(name),
                ..local.clone()
            };
        }
        // Its own fields, and those of the types around it.
        let mut node = self.node;
        while node != ROOT && !self.all.places[node as usize].kinds.is_empty() {
            self.hands_on(node, name);
            if let Some(field) = self.all.field(node, name) {
                let owner = self.all.type_of(node);
                return self.field_value(field, owner, name, line);
            }
            let own = Type::of(Is::Own(node));
            if let Some(value) = self.basic_without_arguments(&own, name, line) {
                return value;
            }
            if let Some(known) = self.all.known(&own) {
                if self.has(known, name) {
                    return self.member_of(&Value::of(own), name, line);
                }
            }
            node = self.all.places[node as usize].up;
        }
        let count = arguments.len();
        if self.all.files[self.file].basic && self.is(b'.') {
            if let Some(value) = self.basic_qualified(name) {
                return value;
            }
        }
        if let Some(found) = self.all.find(self.file, self.node, name, count, 0) {
            return self.at_node(found);
        }
        for using in &self.all.usings[self.file] {
            let (Using::Static(written) | Using::Basic(written)) = using else {
                continue;
            };
            let of = self.all.resolve(self.file, ROOT, written);
            let has = match of.is {
                Is::Known(known) => self.has(known, name),
                Is::Own(node) => self.all.field(node, name).is_some(),
                _ => false,
            };
            if has {
                return self.member_of(&Value::kind(of), name, line);
            }
            if let Some(value) = self.basic_without_arguments(&of, name, line) {
                return value;
            }
        }
        if self.all.files[self.file].basic
            && self.is(b'.')
            && self.all.words.text(name) == "Interaction"
        {
            if let Some(owner) = self.all.words.find(INTERACTION) {
                return Value::kind(Type::of(Is::Outside(owner)));
            }
        }
        Value {
            // A type that isn't known, or a name of the namespace it is in.
            of: Type::of(Is::Outside(self.all.alias(self.file, name))),
            is_type: true,
            ..Value::unknown()
        }
    }

    fn basic_qualified(&mut self, name: Word) -> Option<Value> {
        let mut written = Written {
            path: vec![name],
            ..Written::default()
        };
        let mut at = self.at;
        while self.code.is(at, b'.') && written.path.len() < MAX_LINE {
            self.all.budget.spend(8)?;
            let next = self.code.name(at + 1)?;
            written.path.push(next);
            at += 2;
            let Some(found) = self.all.walk(self.file, self.node, &written, 0) else {
                continue;
            };
            if self.all.is_type(found) {
                self.at = at;
                return Some(self.at_node(found));
            }
        }
        None
    }

    /// Whether a type of .NET has a property or constant by this name.
    fn has(&self, known: usize, name: Word) -> bool {
        let name = self.all.words.text(name);
        self.all.budget.spend(16);
        API.line(known).any(|at| {
            let of = &API.types[at];
            let gets = |name: &str| of.members.contains_key(name);
            of.constants.contains_key(name)
                || gets(&format!("get_{name}"))
                || gets(&format!("set_{name}"))
        })
    }

    fn has_method(known: usize, name: &str) -> bool {
        API.line(known)
            .any(|at| API.types[at].members.contains_key(name))
    }

    fn at_node(&self, node: Node) -> Value {
        match self.all.is_type(node) {
            true => Value {
                is_type: true,
                // It can have others in it.
                space: Some(node),
                ..Value::of(self.all.type_of(node))
            },
            false => Value {
                space: Some(node),
                ..Value::unknown()
            },
        }
    }

    fn reads_value(&self, provider: usize, line: u32) {
        if let Some(readers) = self.all.constant_readers {
            if provider != self.file && self.all.budget.spend(8).is_some() {
                readers
                    .borrow_mut()
                    .entry((provider, self.file))
                    .or_insert(line);
            }
        }
    }

    fn configuration_agrees(&self, provider: usize) -> bool {
        let membership = self.all.basic_membership;
        provider == self.file
            || (membership[provider].is_some()
                && membership[self.file].is_some()
                && !same_project(membership[provider], membership[self.file]))
            || self.all.files[self.file]
                .configuration
                .agrees(self.all.files[provider].configuration)
    }

    fn unresolved_binding(&self, line: u32) {
        self.all
            .conditional_reads
            .borrow_mut()
            .entry(self.file)
            .or_insert(line);
    }

    fn agrees_with(&self, provider: usize, line: u32) -> bool {
        let agrees = self.configuration_agrees(provider);
        if !agrees {
            self.unresolved_binding(line);
        }
        agrees
    }

    fn inherited_binding_agrees(&self, node: Node, name: Word, field: At, line: u32) -> bool {
        if self.all.fields.get(&(node, name)) == Some(&field) {
            return true;
        }
        let bases = self.all.line(node);
        let lookup = std::iter::once(node).chain(bases.iter().filter_map(|of| self.all.own(of)));
        let mut readers = BTreeSet::new();
        let mut found = false;
        for owner in lookup {
            if self.all.fields.get(&(owner, name)) == Some(&field) {
                found = true;
                break;
            }
            let kinds = &self.all.places[owner as usize].kinds;
            if self.all.budget.spend(1 + kinds.len()).is_none() {
                break;
            }
            readers.extend(kinds.iter().map(|&(file, _)| file));
        }
        let agrees = readers.iter().all(|&file| self.configuration_agrees(file));
        if found && !agrees && self.all.inherited_constant_stays(node, name, field) {
            return true;
        }
        for file in readers {
            self.reads_value(file, line);
        }
        if found && agrees {
            return true;
        }
        self.unresolved_binding(line);
        false
    }

    fn field_value(&mut self, field: At, owner: Type, name: Word, line: u32) -> Value {
        if self.qualifying {
            return Value::unknown();
        }
        let about = &self.all.unit(field.0).fields[field.1];
        if about.constant.is_some()
            && self
                .all
                .own(&owner)
                .is_some_and(|node| !self.inherited_binding_agrees(node, name, field, line))
        {
            return Value::unknown();
        }
        let agrees = self.configuration_agrees(field.0);
        if !agrees && !self.all.constant_stays(field) {
            self.unresolved_binding(line);
            self.reads_value(field.0, line);
            return Value::unknown();
        }
        if let Some(constant) = about.constant {
            if agrees {
                self.reads_value(field.0, line);
            }
            let value = self.all.constant(field, constant);
            if let Some(text) = value.text {
                self.says(text, line);
            }
            return value;
        }
        // A property can make a cipher too.
        if !self.is_set() {
            self.makes_cipher(
                self.all.nodes[field.0][about.kind as usize],
                name,
                true,
                line,
            );
        }
        Value {
            slot: Some(Slot {
                owner,
                object: From::open(),
                name,
                line,
            }),
            from: match self.is_set() {
                true => From::open(),
                false => self.taken(Taker::Holds(field)),
            },
            ..Value::of(self.all.type_of_field(field))
        }
    }

    fn makes_cipher(&mut self, node: Node, name: Word, is_property: bool, line: u32) {
        let name = match is_property {
            true => {
                let name = format!("get_{}", self.all.words.text(name));
                self.all.words.find(&name)
            }
            false => Some(name),
        };
        let made = name.and_then(|name| self.all.made.get(&(node, name)));
        let Some((Some(cipher), provider)) = made else {
            return;
        };
        if !self.agrees_with(*provider, line) {
            return;
        }
        if let Some(reader) = &mut self.reader {
            reader.cipher = Some(*cipher);
        }
    }

    /// Whether the value here is only put somewhere.
    fn is_set(&self) -> bool {
        self.is(b'=') || self.is(RESIZES) || self.is(PRESERVES)
    }

    /// `<RSA, string>` where that can be nothing else.
    fn types(&self) -> Option<(Vec<Type>, usize)> {
        let (written, end) = self.code.arguments(self.at, &self.all.budget, 0)?;
        let is_end = end >= self.end
            || matches!(
                self.code.what(end),
                What::Sign(
                    b'(' | b')'
                        | b']'
                        | b'}'
                        | b':'
                        | b';'
                        | b','
                        | b'.'
                        | b'?'
                        | b'{'
                        | b'['
                        | b'>'
                        | b'|'
                        | b'^'
                        | b'&'
                        | b'!'
                        | SAME
                        | OTHER
                        | BOTH
                        | EITHER
                        | MAYBE
                )
            );
        let types = written.iter().map(|written| self.resolve(written));
        is_end.then(|| (types.collect(), end))
    }

    /// A method that is called without saying whose it is.
    fn called(&mut self, name: Word, types: &[Type], line: u32) -> Value {
        if let Some(of) = self.inner.get(&name).cloned() {
            self.arguments(&[]);
            return Value::of(of);
        }
        if let Some(local) = self.locals.get(&name).cloned() {
            // `Func<HashAlgorithm> make`
            self.basic_late(&local.of, "Invoke");
            self.arguments(&[]);
            return Value::of(self.invoked(&local.of));
        }
        let mut node = self.node;
        while node != ROOT && !self.all.places[node as usize].kinds.is_empty() {
            let own = Type::of(Is::Own(node));
            if self.all.methods(node, name).is_some() {
                return self.call(&Value::of(own), name, types, line);
            }
            if let Some(field) = self.all.field(node, name) {
                self.arguments(&[]);
                return Value::of(self.invoked(&self.all.type_of_field(field)));
            }
            if let Some(known) = self.all.known(&own) {
                let name = self.all.words.text(name);
                if Self::has_method(known, name) {
                    let given = self.arguments(&[]);
                    return Value::of(self.known(known, name, &given, line));
                }
            }
            if self.all.words.text(name) == "Start" {
                if let Some(process) = self.all.is_process(node) {
                    return self.call(&Value::kind(process), name, types, line);
                }
            }
            node = self.all.places[node as usize].up;
        }
        for using in &self.all.usings[self.file] {
            let (Using::Static(written) | Using::Basic(written)) = using else {
                continue;
            };
            let of = self.all.resolve(self.file, ROOT, written);
            let text = self.all.words.text(name);
            let has = match of.is {
                Is::Known(known) => API.types[known].members.contains_key(text),
                Is::Own(node) => self.all.methods(node, name).is_some(),
                _ => text == "Start" && self.kind(&of) == PROCESS,
            };
            if has {
                return self.call(&Value::kind(of), name, types, line);
            }
        }
        if self.all.files[self.file].basic
            && matches!(self.all.words.text(name), "Shell" | "CreateObject")
        {
            if let Some(interaction) = self.all.words.find(INTERACTION) {
                let owner = Value::kind(Type::of(Is::Outside(interaction)));
                return self.call(&owner, name, types, line);
            }
        }
        self.arguments(&[]);
        Value::unknown()
    }

    /// What a value gives back when it is called itself.
    fn invoked(&self, of: &Type) -> Type {
        let delegate = self.all.own(of);
        let delegate = delegate.and_then(|node| self.all.methods.get(&(node, INVOKE)));
        if let Some(method) = delegate.and_then(|methods| methods.first()) {
            return self.all.part(*method, &self.all.method(*method).gives);
        }
        of.element()
    }

    /// Everything behind a value: `.Name`, `(…)`, `[…]`, `!`.
    fn asked(&mut self, first: Value) -> Value {
        let mut value = first;
        while self.at < self.end {
            if self.all.budget.spend(4).is_none() {
                break;
            }
            match self.what() {
                What::Sign(b'.' | MAYBE | POINTS | SCOPE) => {
                    let What::Name(name) = self.ahead(1) else {
                        break;
                    };
                    let line = self.code.line(self.at + 1);
                    self.at += 2;
                    value = self.member(value, name, line);
                }
                What::Sign(b'(') => {
                    self.arguments(&[]);
                    value = Value::of(self.invoked(&value.of));
                }
                What::Sign(b'[') => {
                    self.arguments(&[]);
                    let each = value.from.text.each();
                    let own = self.all.own(&value.of);
                    let item = self.all.words.find("Item");
                    let own = own.zip(item);
                    let own = own.and_then(|(node, item)| self.all.field(node, item));
                    value = Value::of(match own {
                        Some(field) => self.all.type_of_field(field),
                        None => value.of.element(),
                    });
                    value.from = From::open().told(each);
                }
                // `key!`, and `keys?[0]`.
                What::Sign(b'!') => self.at += 1,
                What::Sign(b'?') if self.is_index() => self.at += 1,
                What::Sign(STEP) => self.at += 1,
                _ => break,
            }
        }
        value
    }

    /// Whether a `?` belongs to the bracket behind it: `a?[0]` and not
    /// `a ? [0] : [1]`.
    fn is_index(&self) -> bool {
        self.ahead(1) == What::Sign(b'[') && !self.code.is(self.code.close(self.at + 1) + 1, b':')
    }

    /// `value.name`, whatever follows it.
    fn member(&mut self, value: Value, name: Word, line: u32) -> Value {
        let mut types = Vec::new();
        if self.is(b'<') {
            if let Some((all, end)) = self.types() {
                (types, self.at) = (all, end);
            }
        }
        let is_call = self.is(b'(');
        if let Some(space) = value.space.filter(|_| !is_call) {
            if let Some(node) = self.all.below(space, name, types.len()) {
                return self.at_node(node);
            }
            if !value.is_type {
                // `System.Net.WebRequest`, of which nothing else is known.
                let text = self.all.words.text(name);
                let visual_basic = self
                    .all
                    .words
                    .find("Microsoft")
                    .and_then(|name| self.all.below(ROOT, name, 0))
                    .zip(self.all.words.find("VisualBasic"))
                    .and_then(|(root, name)| self.all.below(root, name, 0));
                if text == "Interaction" && visual_basic == Some(space) {
                    if let Some(owner) = self.all.words.find(INTERACTION) {
                        return Value::kind(Type::of(Is::Outside(owner)));
                    }
                }
                let is_known = matches!(text, "Uri" | PROCESS | STARTS);
                if !is_known && self.all.files[self.file].basic && self.all.in_cryptography(space) {
                    self.all.basic_unbound.set(true);
                }
                if !is_known && self.all.files[self.file].basic && self.all.words.is_telling(name) {
                    self.untold(&Type::of(Is::Outside(name)), "member", line);
                }
                return match is_known || addresses::is_telling(text) {
                    true => Value::kind(Type::of(Is::Outside(name))),
                    false => Value::unknown(),
                };
            }
        }
        if !is_call {
            return self.member_of(&value, name, line);
        }
        // `Aes Aes { get; }`, where `Aes.Create()` is that of the type.
        self.call(&value, name, &types, line)
    }

    /// A field, property or constant, or a method that is handed on.
    fn member_of(&mut self, on: &Value, name: Word, line: u32) -> Value {
        let (of, is_type) = (&on.of, on.is_type);
        if let Some(node) = self.all.own(of) {
            self.hands_on(node, name);
            if let Some(field) = self.all.field(node, name) {
                return self.field_value(field, of.clone(), name, line);
            }
        }
        if let Some(value) = self.basic_without_arguments(of, name, line) {
            return value;
        }
        let text = self.all.words.text(name);
        self.basic_late(of, text);
        let Some(known) = self.all.known(of) else {
            let (mut from, mut slot) = (From::open(), None);
            let goes_on = self.is(CHANGES) && self.kind(of) == STARTS;
            if self.is_set() || goes_on {
                // `client.BaseAddress = …`
                slot = Some(Slot {
                    owner: of.clone(),
                    object: on.from.clone(),
                    name,
                    line,
                });
            } else if let Some(value) = self.made_ready(of, &on.from, name) {
                return value;
            } else if text == "Start" && self.kind(of) == PROCESS {
                // `Func<string, string, Process> start = Process.Start;`
                self.noted(on, text, &Given::default(), line);
            } else if !is_type && text.starts_with("Add") && on.from.text.is_told() {
                // `more.ForEach(words.Add)` puts who knows what into it.
                self.noted(on, "Insert", &Given::default(), line);
            } else if is_type {
                from = match (self.kind(of), text) {
                    ("Uri", "UriSchemeHttps") => From::scheme(),
                    ("String", "Empty") => From::text(""),
                    _ => from,
                };
            } else if addresses::gives(self.kind(of), &format!("get_{text}"), 1).is_some() {
                from = on.from.clone().told(Text::Open);
            }
            let of = match (of.is, text) {
                // `Lazy<RSA>`, `RSA?`, `Task<RSA>`
                (Is::Outside(_), "Value" | "Result" | "Current" | "Target") if !is_type => {
                    of.element()
                }
                (Is::Outside(_), "Values") if !is_type => self.all.holding(of.element()),
                (Is::Outside(_), "Key") if of.arguments.len() == 2 => of.arguments[0].clone(),
                (Is::Outside(_), "Keys") if of.arguments.len() == 2 => {
                    self.all.holding(of.arguments[0].clone())
                }
                _ => Type::unknown(),
            };
            return Value {
                from,
                slot,
                ..Value::of(of)
            };
        };
        let line_of = || API.line(known).map(|at| &API.types[at]);
        if let Some(constant) = line_of().find_map(|of| of.constants.get(text)) {
            return match constant {
                Constant::Number(number) => Value::number(*number, of.clone()),
                Constant::Text(constant) => {
                    if let Some(reader) = &mut self.reader {
                        reader.place.line = Some(line);
                        reader.says(constant);
                    }
                    Value {
                        text: self.all.words.find(constant),
                        from: From::text(constant),
                        ..Value::of(Type::of(Is::Outside(STRING)))
                    }
                }
            };
        }
        let slot = Some(Slot {
            owner: of.clone(),
            object: From::open(),
            name,
            line,
        });
        if self.is_set() {
            return Value {
                slot,
                ..Value::of(self.type_of_member(of, name))
            };
        }
        let given = Given::default();
        let gets = format!("get_{text}");
        let is_method = line_of().any(|of| of.members.contains_key(text));
        let gives = match is_method {
            // `keys.Select(SHA256.HashData)`
            true => {
                self.known(known, text, &given, line);
                Type::unknown()
            }
            false => self.known(known, &gets, &given, line),
        };
        Value {
            slot,
            text: (is_type && API.types[known].name == "HashAlgorithmName" && hash(text).is_some())
                .then_some(name),
            ..Value::of(gives)
        }
    }

    /// `of.name(…)`, from the bracket on.
    fn call(&mut self, on: &Value, name: Word, types: &[Type], line: u32) -> Value {
        let of = &on.of;
        let all = self.all;
        let text = all.words.text(name);
        self.basic_late(of, text);
        if let Some(node) = all.own(of) {
            if let Some((node, methods)) = all.methods(node, name) {
                let given = self.arguments(methods);
                self.makes_cipher(node, name, false, line);
                let method = self.gives_to(methods, None, &given, line);
                return self.back(method, line);
            }
            if let Some(field) = all.field(node, name) {
                self.arguments(&[]);
                return Value::of(self.invoked(&all.type_of_field(field)));
            }
        }
        if let Some(known) = all.known(of) {
            if Self::has_method(known, text) {
                let given = self.arguments(&[]);
                return Value::of(self.known(known, text, &given, line));
            }
        }
        // `certificate.GetRSAPrivateKey()`
        if let Some(extends) = all.extensions.get(&name) {
            let given = self.arguments(&[]);
            let method = self.gives_to(extends, Some(on), &given, line);
            if let Some(method) = method {
                let node = all.nodes[method.0][all.method(method).kind as usize];
                self.makes_cipher(node, name, false, line);
            }
            return self.back(method, line);
        }
        if let Some(extends) = API.extensions.get(text) {
            let given = self.arguments(&[]);
            return Value::of(self.known(*extends, text, &given, line));
        }
        // A name can also name a class with a member the local's type lacks.
        if let Some(local) = on.local.filter(|_| {
            !(all.files[self.file].basic && of.is == Is::Outside(OBJECT) && of.arrays == 0)
        }) {
            if let Some(node) = all
                .find(self.file, self.node, local, 0, 0)
                .filter(|&node| all.is_type(node))
            {
                let owner = all.type_of(node);
                let has = all
                    .own(&owner)
                    .is_some_and(|node| all.methods(node, name).is_some())
                    || all
                        .known(&owner)
                        .is_some_and(|known| Self::has_method(known, text));
                if has {
                    return self.call(&Value::kind(owner), name, types, line);
                }
            }
        }
        // `keys.Select(key => key.SignData(…))`
        let element = one_of(of);
        let function =
            all.with_arguments(Type::of(Is::Outside(DELEGATE)), [element.clone(), element]);
        let given = self.arguments_for(|_| Some(function.clone()));
        let noted = self.noted(on, text, &given, line);
        if let Some(value) = self.outside(on, text, &given, line) {
            return Value {
                from: value.from.told(noted),
                ..value
            };
        }
        if of.arguments.is_empty() {
            self.untold(of, text, line);
        }
        let element = || of.element();
        let of = match text {
            "Select" | "SelectMany" | "ConvertAll" | "Run" | "FromResult" | "StartNew"
            | "ContinueWith" | "ToDictionary" | "AsTask" => {
                let last = given.values.last().map(|value| value.of.clone());
                let last = last.unwrap_or_else(Type::unknown);
                self.all.holding(match last.is {
                    Is::Outside(DELEGATE) => last.element(),
                    _ => last,
                })
            }
            "ConfigureAwait" | "GetAwaiter" | "ToList" | "ToArray" | "Where" | "OrderBy"
            | "AsReadOnly" | "Reverse" | "Take" | "Skip" | "Concat" | "WaitAsync" => of.clone(),
            "GetResult" | "First" | "FirstOrDefault" | "Single" | "SingleOrDefault" | "Last"
            | "LastOrDefault" | "Invoke" | "Rent" | "Peek" | "Pop" | "Dequeue" | "GetOrAdd"
            | "GetValueOrDefault" | "ElementAt" | "Find" | "Get" => element(),
            "GetService" | "GetRequiredService" | "CreateInstance" | "Resolve" | "Cast"
            | "OfType" => match types {
                [only] => only.clone(),
                _ => Type::unknown(),
            },
            _ => Type::unknown(),
        };
        Value {
            from: From::open().told(noted),
            ..Value::of(of)
        }
    }

    fn basic_late(&mut self, of: &Type, name: &str) {
        if matches!(
            name,
            "ToString" | "GetType" | "GetHashCode" | "Equals" | "ReferenceEquals"
        ) {
            return;
        }
        if of.arrays == 0
            && self.all.files[self.file].basic
            && matches!(of.is, Is::Outside(word) if self.all.words.text(word) == basic::GENERIC_PARAMETER)
        {
            if let Some(reader) = &mut self.reader {
                reader.into.missed(
                    &reader.place.location,
                    "has a Visual Basic member on a type parameter that is not resolved",
                );
            }
            return;
        }
        if self.all.files[self.file].basic && of.is == Is::Outside(OBJECT) && of.arrays == 0 {
            if let Some(reader) = &mut self.reader {
                reader.into.missed(
                    &reader.place.location,
                    "has a late-bound Visual Basic member",
                );
            }
        }
    }

    /// VB permits omission of parentheses for a procedure with no arguments.
    /// Apply that rule only after looking up the method on its actual owner.
    fn basic_without_arguments(&mut self, of: &Type, name: Word, line: u32) -> Option<Value> {
        if !self.all.files[self.file].basic || self.is_set() {
            return None;
        }
        let all = self.all;
        if let Some((node, methods)) = all.own(of).and_then(|node| all.methods(node, name)) {
            if self.qualifying {
                return Some(Value::unknown());
            }
            let called = self.gives_to(methods, None, &Given::default(), line)?;
            self.makes_cipher(node, name, false, line);
            return Some(self.back(Some(called), line));
        }
        let known = all.known(of)?;
        let name = all.words.text(name);
        all.budget.spend(16)?;
        if API.line(known).any(|at| {
            API.types[at]
                .members
                .get(name)
                .is_some_and(|overloads| overloads.iter().any(|overload| overload.takes.is_empty()))
        }) {
            return Some(Value::of(self.known(known, name, &Given::default(), line)));
        }
        None
    }

    /// Whether it is of interest what is in something of this type.
    fn follows(&self, of: &Type) -> bool {
        let is_list = of.arrays == 1 && of.is == Is::Outside(STRING);
        is_followed(of) || is_list && self.all.addresses.borrow().notes.is_on
    }

    fn taken(&self, place: Taker) -> From {
        self.all.addresses.borrow_mut().value(place)
    }

    /// A method that is named and not called can be called by anyone.
    fn hands_on(&self, node: Node, name: Word) {
        if self.reader.is_none() || self.all.words.text(name).len() > 1 << 10 {
            return;
        }
        if let Some((_, methods)) = self.all.methods(node, name) {
            if self.all.budget.spend(8 * methods.len()).is_some() {
                self.all.reached.borrow_mut().extend(methods);
            }
        }
    }

    /// What is put into a variable can be there wherever it is used, also above
    /// that, in a loop.
    fn keeps(&self, value: &mut Value) {
        if self.reader.is_some() && self.follows(&value.of) && !value.from.is_open() {
            let mut program = self.all.addresses.borrow_mut();
            value.from = program.fresh(&value.from, How::Same);
        }
    }

    fn puts(&self, place: Taker, from: &From) {
        // What only looks for ciphers comes by here too.
        if self.reader.is_some() {
            self.all.addresses.borrow_mut().puts(place, from);
        }
    }

    fn returns(&self, value: &Value) {
        if let Some(place) = self.returned {
            self.puts(place, &value.from);
        }
    }

    /// Give a method of the checkout its arguments, and say which one it is.
    fn gives_to(
        &mut self,
        methods: &[At],
        on: Option<&Value>,
        given: &Given,
        line: u32,
    ) -> Option<At> {
        let mut all: Vec<&Value> = on.into_iter().chain(&given.values).collect();
        let at = self.all.fitting(methods, all.len())?;
        let method = self.all.method(at);
        if !self.agrees_with(at.0, line) {
            self.reads_value(at.0, line);
            return None;
        }
        let takes = &method.takes;
        // `Run("openssl", "dgst", "-md5")`, for one that takes `params string[]`.
        let rest;
        if let (true, Some(last)) = (method.is_open, takes.len().checked_sub(1)) {
            let is_one =
                |value: &&Value| value.of.arrays == 0 && value.of.is == Is::Outside(STRING);
            if all.len() > takes.len() || all.get(last).is_some_and(is_one) {
                let line = self.line();
                let list = self.object(line);
                let values: Vec<Value> = all.drain(last..).cloned().collect();
                self.puts_in(&list, &values, &[]);
                rest = Value {
                    from: list,
                    ..Value::unknown()
                };
                all.push(&rest);
            }
        }
        self.all.budget.spend(4 * takes.len())?;
        let open = From::open();
        for index in 0..takes.len() {
            let place = Taker::Taken(at, index);
            if !given.named.is_empty() {
                self.all.budget.spend(all.len())?;
                all.iter().for_each(|value| self.puts(place, &value.from));
            } else {
                // What isn't given is what the method says itself.
                self.puts(place, all.get(index).map_or(&open, |value| &value.from));
            }
        }
        Some(at)
    }

    /// What a method of the checkout gives back.
    fn back(&self, method: Option<At>, line: u32) -> Value {
        let Some(at) = method else {
            return Value::unknown();
        };
        let gives = &self.all.method(at).gives;
        if gives.path.as_slice() != [VOID] {
            self.reads_value(at.0, line);
        }
        Value {
            from: self.taken(Taker::Given(at)),
            ..Value::of(self.all.part(at, gives))
        }
    }

    /// The name of a type that is from elsewhere.
    fn kind(&self, of: &Type) -> &'a str {
        match of.is {
            _ if of.arrays > 0 => "[]",
            Is::Outside(STRING) => "String",
            Is::Outside(word) => self.all.words.text(word),
            Is::Unknown => "",
            Is::Known(_) | Is::Own(_) => "[]",
        }
    }

    /// Something that isn't in the checkout is called. Gives what is known of
    /// what it gives back.
    fn outside(&mut self, on: &Value, name: &str, given: &Given, line: u32) -> Option<Value> {
        let kind = self.kind(&on.of);
        if (kind, name) == (INTERACTION, "CreateObject") {
            if let Some(reader) = &mut self.reader {
                reader.into.missed(
                    &reader.place.location,
                    "has a Visual Basic runtime-bound object",
                );
            }
        }
        let mut all = Vec::new();
        if !on.is_type {
            all.push(on);
        }
        all.extend(&given.values);
        self.all.budget.spend(16)?;
        let opened = addresses::opened_by(kind, name);
        if let Some(opens) = opened.and_then(|index| all.get(index)) {
            let kind = if kind.is_empty() { "HttpClient" } else { kind };
            self.opens(&format!("{kind}.{name}"), &opens.from, line);
        }
        if (kind, name) == ("Uri", "TryCreate") {
            let local = given.values.last().and_then(|value| value.local);
            if let Some(local) = local.and_then(|name| self.locals.get_mut(&name)) {
                let mut program = self.all.addresses.borrow_mut();
                local.from = program.fresh(&all[0].from, How::Same);
                local.of = on.of.clone();
            }
            return None;
        }
        // `Factory` can be a property of what isn't in the checkout.
        if name == "CreateClient" && (kind.is_empty() || kind.ends_with("Factory")) {
            let client = self.all.words.find("HttpClient");
            return Some(Value::of(Type::of(client.map_or(Is::Unknown, Is::Outside))));
        }
        if let (Some(how), false) = (addresses::changes(kind, name), all.is_empty()) {
            let open = From::open();
            let value = how.and_then(|_| all.get(1));
            let value = value.map_or(&open, |value| &value.from);
            let mut program = self.all.addresses.borrow_mut();
            program.adds(&all[0].from, value, how.unwrap_or(How::Same));
        }
        let from = match addresses::gives(kind, name, all.len().max(1))? {
            // These can get more, or something else, once they are made.
            Gives::Same(index)
                if name == ".ctor" && matches!(kind, "StringBuilder" | "UriBuilder") =>
            {
                let given = &all.get(index)?.from;
                self.all.addresses.borrow_mut().fresh(given, How::Same)
            }
            Gives::Changed(index) => {
                let given = &all.get(index)?.from;
                self.all.addresses.borrow_mut().fresh(given, How::Changed)
            }
            Gives::Same(index) => all.get(index)?.from.clone(),
            Gives::Begins(index) => {
                let is_text = |at: usize| {
                    let value: Option<&&Value> = all.get(at);
                    value.is_some_and(|value| value.of.is == Is::Outside(STRING))
                };
                // `Format(culture, text, …)`, and `Join` has what is between.
                let is_later = match name {
                    "Join" => true,
                    "Format" => !is_text(0) && is_text(1),
                    _ => false,
                };
                let first = all.get(index + usize::from(is_later))?;
                let how = match name {
                    "Format" => How::Format,
                    _ => How::Piece,
                };
                self.all.addresses.borrow_mut().fresh(&first.from, how)
            }
        };
        let of = match (kind, name) {
            ("StringBuilder", "Append" | "Insert" | "Replace" | ".ctor") => on.of.clone(),
            _ => Type::of(Is::Outside(STRING)),
        };
        Some(Value {
            from,
            ..Value::of(of)
        })
    }

    /// Something connects to this address.
    fn opens(&mut self, symbol: &str, from: &From, line: u32) {
        let Some(reader) = &self.reader else { return };
        let mut place = reader.place.clone();
        (place.line, place.symbol) = (Some(line), short(symbol));
        let size = place.location.len() + place.caller.as_ref().map_or(0, String::len);
        if self.all.budget.spend(64 + size).is_some() {
            self.all.addresses.borrow_mut().keeps_opening();
            self.all.openings.borrow_mut().push((place, from.clone()));
        }
    }

    /// `new ServiceClient("https://…")`, of a library that isn't here.
    fn handed(&mut self, of: &Type, given: &Given) {
        let kind = self.kind(of);
        if !addresses::may_connect(kind)
            || addresses::opened_by(kind, ".ctor").is_some()
            || !given.values.iter().any(|value| {
                let program = self.all.addresses.borrow();
                program.is_tls(&value.from)
            })
        {
            return;
        }
        if let Some(reader) = &mut self.reader {
            reader.into.missed(&reader.place.location, HANDED);
        }
    }

    /// Something is asked to sign, and nothing says what it is.
    fn untold(&mut self, of: &Type, name: &str, line: u32) {
        let is_telling = api::TELLING.contains(&name);
        let Some(reader) = &mut self.reader else {
            return;
        };
        reader.place.line = Some(line);
        let words = self.all.words;
        let path = &reader.place.location;
        match of.is {
            // `SHA256.HashData(data)` without a using that explains it.
            Is::Outside(word) if super::algorithm(words.text(word), "").is_some() => {
                let kind = short(words.text(word));
                let reason = format!("uses {kind} without saying where it is from");
                reader.into.missed(path, reason);
            }
            Is::Outside(word) if is_telling => {
                let kind = short(words.text(word));
                let reason = format!("calls {name} of {kind}, and what that is isn't told");
                reader.into.missed(path, reason);
            }
            Is::Unknown if is_telling => {
                let reason = format!("calls {name} of something that isn't told");
                reader.into.missed(path, reason);
            }
            _ => {}
        }
    }

    /// Uses a member of .NET. Gives the type that it gives back.
    fn known(&mut self, of: usize, name: &str, given: &Given, line: u32) -> Type {
        let mut kinds = API
            .line(of)
            .take(if name == ".ctor" { 1 } else { MAX_LINE });
        self.all.budget.spend(16);
        let count = given.values.len();
        let mut any: Option<(usize, &Overload)> = None;
        let mut best: Option<(usize, &Overload)> = None;
        for at in kinds.by_ref() {
            let Some(all) = API.types[at].members.get(name) else {
                continue;
            };
            self.all.budget.spend(all.len());
            any = any.or(all.first().map(|first| (at, first)));
            let fits = all.iter().filter(|overload| {
                overload.takes.len() == count + usize::from(overload.extends)
                    // Handed on, and not called.
                    || count == 0 && !name.starts_with("get_") && name != ".ctor" && all.len() == 1
            });
            let mut score = i32::MIN;
            for overload in fits {
                let takes = overload.takes.iter().skip(usize::from(overload.extends));
                let each = takes
                    .zip(&given.values)
                    .map(|(take, value)| fit(take, value));
                let sum = each.sum();
                if sum > score {
                    score = sum;
                    best = Some((at, overload));
                }
            }
            if score > i32::MIN {
                break;
            }
        }
        let Some((at, overload)) = best.or(any) else {
            return Type::unknown();
        };
        let of = &API.types[at];
        if of.space == CRYPTOGRAPHY && matches!(name, "Create" | ".ctor") {
            self.made.extend(cipher(of.name));
        }
        let member = Member {
            namespace: of.space.to_owned(),
            kind: of.name.to_owned(),
            name: name.to_owned(),
            arguments: Some(count),
            ends_with_choice: overload.takes.last() == Some(&"bool"),
            takes_value_type: overload.has_value,
        };
        if let Some(reader) = &mut self.reader {
            if of.space == CRYPTOGRAPHY {
                let mut hashed = self.all.hashed.borrow_mut();
                let (first, uses) = hashed
                    .entry(self.kind)
                    .or_insert_with(|| (line, <_>::default()));
                if !uses.has_hash() {
                    *first = line;
                }
                uses.member(of.name, name);
            }
            reader.place.line = Some(line);
            let last = given.values.last();
            let number = last.and_then(|last| i32::try_from(last.number?).ok());
            let text = given.values.iter().rev().find_map(|value| value.text);
            let text = text.map(|text| self.all.words.shared(text));
            let bits = last.map_or(0, |last| last.bits);
            let iterations = given.iterations.or_else(|| {
                given.named.is_empty().then_some(
                    if name == ".ctor" || overload.takes.get(2) == Some(&"int") {
                        2
                    } else {
                        3
                    },
                )
            });
            let iterations = iterations
                .and_then(|at| given.values.get(at))
                .filter(|value| !value.is_choice)
                .and_then(|value| value.number)
                .and_then(int32);
            let work = password_work(&member, iterations, None);
            reader.member(&member, number, bits, text.as_deref(), work);
            if super::takes_signature_hash(&member) {
                let argument = if let Some(index) = super::legacy_signature_index(&member) {
                    let parameter = if name.ends_with("Hash") {
                        "str"
                    } else {
                        "halg"
                    };
                    let basic = self.all.files[self.file].basic;
                    let named = given.named.iter().find_map(|&(at, word)| {
                        let actual = self.all.words.text(word);
                        (actual == parameter || basic && actual.eq_ignore_ascii_case(parameter))
                            .then_some(at)
                    });
                    named
                        .or_else(|| {
                            given
                                .named
                                .iter()
                                .all(|&(at, _)| at != index)
                                .then_some(index)
                        })
                        .and_then(|at| given.values.get(at))
                } else {
                    given.values.iter().find(|value| {
                        self.all
                            .known(&value.of)
                            .is_some_and(|kind| API.types[kind].name == "HashAlgorithmName")
                    })
                };
                let digest = argument
                    .and_then(|value| value.text)
                    .map(|word| self.all.words.text(word));
                let mut place = reader.place.clone();
                place.symbol = format!("{}.{}", member.kind, member.name);
                super::signature_hash(reader.into, place, digest);
            }
        }
        given_back(overload.gives)
    }
}

fn int32(number: i64) -> Option<i64> {
    i32::try_from(number).ok().map(i64::from)
}

/// What a value is as a text or list, for a command.
fn said(value: &Value) -> Text {
    match value.number {
        Some(number) if !value.is_choice && !value.from.text.is_told() => {
            Text::whole(&number.to_string())
        }
        _ => value.from.text.clone(),
    }
}

/// One of all that are in a list.
fn one_in(all: &Value, of: Type) -> Value {
    Value {
        from: From::open().told(all.from.text.each()),
        ..Value::of(of)
    }
}

/// Whether something of this type can be an address.
fn is_followed(of: &Type) -> bool {
    let is_outside = matches!(of.is, Is::Unknown | Is::Outside(_));
    is_outside && of.arrays == 0 && !matches!(of.is, Is::Outside(BOOL | INT | BYTE | CHAR))
}

/// What goes through all of something gets this of it.
fn one_of(all: &Type) -> Type {
    // `KeyValuePair<string, RSA>`, whose value is the last too.
    match all.arrays == 0 && all.arguments.len() == 2 {
        true => all.clone(),
        false => all.element(),
    }
}

/// Words of queries: `from key in keys where … select key`.
fn is_query(word: Word) -> bool {
    matches!(
        word,
        FROM | SELECT | WHERE | LET | ORDERBY | JOIN | GROUP | BY | ON | EQUALS | INTO
    )
}

fn either(one: Value, other: Value) -> Value {
    let of = match (one.of.is, other.of.is) {
        (Is::Unknown | Is::Outside(_), Is::Known(_) | Is::Own(_)) | (Is::Unknown, _) => other.of,
        _ => one.of,
    };
    let mut from = one.from;
    from.merge(&other.from);
    Value {
        bits: one.bits | other.bits,
        from,
        ..Value::of(of)
    }
}

/// How well a value suits what a method takes.
fn fit(take: &str, value: &Value) -> i32 {
    let is_number = value.number.is_some() && !value.is_choice;
    let takes = |is: bool| if is { 2 } else { -5 };
    match take {
        "bool" => match value.of.is {
            Is::Outside(BOOL) => 2,
            Is::Unknown => 0,
            _ => -5,
        },
        "string" => match value.of.is {
            Is::Outside(STRING) => 2,
            Is::Unknown => 0,
            _ => takes(value.text.is_some()),
        },
        "int" => match value.of.is {
            Is::Outside(INT) => 2,
            Is::Known(_) | Is::Own(_) => -5,
            _ if value.is_choice || value.text.is_some() || value.of.arrays > 0 => -5,
            _ => i32::from(is_number),
        },
        "byte[]" => match value.of.is {
            Is::Outside(BYTE) if value.of.arrays == 1 => 2,
            Is::Unknown => 1,
            Is::Outside(BOOL | INT | STRING) | Is::Known(_) => -5,
            _ => 0,
        },
        "?" => 0,
        _ => match &value.of {
            Type {
                is: Is::Known(known),
                arrays: 0,
                ..
            } => {
                let path = api::whole(take);
                takes(API.line(*known).any(|at| API.types[at].path == path))
            }
            Type {
                is: Is::Unknown, ..
            } => 0,
            _ => -2,
        },
    }
}

/// The type of what a member of .NET gives back.
fn given_back(name: &str) -> Type {
    let built_in = |word: Word| Type::of(Is::Outside(word));
    match name {
        "" | "?" => Type::unknown(),
        "bool" => built_in(BOOL),
        "string" => built_in(STRING),
        "int" => built_in(INT),
        "byte[]" => Type {
            arrays: 1,
            ..built_in(BYTE)
        },
        _ => match API.by_path.get(&api::whole(name)) {
            Some(known) => Type::of(Is::Known(*known)),
            None => Type::unknown(),
        },
    }
}
