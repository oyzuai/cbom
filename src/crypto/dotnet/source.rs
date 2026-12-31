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
    declare::{
        declared, Body, Code, Form, Made, Method, Root, Span, Unit, Using, Written, MAX_TYPES,
    },
    derives, implements, libraries, numbers, pages, password_work,
    tokens::*,
    Member, Reader, CRYPTOGRAPHY, OWN,
};
use crate::{
    crypto::{
        address::{Address, ADDRESS, HANDED},
        algorithms::{hash, tls, Algorithm},
        derivations, name as short, rust, settings, Cryptography, Evidence, File, Occurrence,
        WorkValue, LIBRARY, MAX_KEPT, MORE_PLACES,
    },
    join::within,
    Budget, SPENT,
};
use std::{
    borrow::Cow,
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    io::Read,
    rc::Rc,
    sync::Arc,
};

/// How deep expressions may go. People write a tenth of it.
const MAX_DEPTH: usize = 150;
/// How many types can be above each other, and how deep constants can be made
/// of others.
const MAX_LINE: usize = 64;
const MAX_CONSTANTS: usize = 8;
const MAX_LOOKUP_VARIANTS: usize = 16;
/// What all files may take once they are known, beside what their size allows.
const WORK: u64 = 1 << 27;
const WORK_PER_BYTE: u64 = 8;
const MAX_DEFERRED: usize = 16 << 20;

/// What starts a program, and what says how.
const PROCESS: &str = "Process";
const STARTS: &str = "ProcessStartInfo";

/// The names that BCrypt.Net has had. Its calls are read, and other ways to use it not.
const BCRYPT: [&str; 2] = ["BCrypt.Net", "BCryptNet"];
const PROJECT_MEMBERSHIP: &str = "has C# project membership that could not be read";
const PROJECT_IMPORTS: &str = "has C# project imports whose conditions are not evaluated";

/// What was read of a checkout until all of it is known.
#[derive(Default)]
pub(in crate::crypto) struct Files {
    words: Words,
    sources: Vec<Source>,
    basic_variants: Vec<(usize, Vec<Source>)>,
    deferred_bytes: usize,
    /// The folders that have a project in them.
    projects: BTreeSet<String>,
    compile: BTreeMap<String, CompileItems>,
    unread_inputs: BTreeSet<String>,
    unread_inputs_full: bool,
    directory_build: [BTreeMap<String, BuildFile>; 2],
    directory_build_full: bool,
    globals: Vec<ProjectUsing>,
    web_projects: BTreeMap<String, u8>,
    directory_targets: BTreeMap<String, u8>,
    directory_props: BTreeMap<String, u8>,
    basic_names: basic::Names,
    basic_projects: BTreeMap<String, BasicProject>,
}

#[derive(Default)]
struct CompileItems {
    path: String,
    files: BTreeMap<String, CompileFile>,
    no_defaults: [bool; 2],
    sdk_defaults: bool,
    default_extension_unknown: bool,
    unsure: bool,
    imports_unsure: bool,
    import_limit: Cell<Option<&'static str>>,
    target_discovery: TargetDiscovery,
    build_paths_unknown: [bool; 2],
}

#[derive(Clone, Copy)]
enum BuildKind {
    Props = 0,
    Targets = 1,
}

impl BuildKind {
    fn of(name: &str) -> Option<Self> {
        if name.eq_ignore_ascii_case("Directory.Build.props") {
            Some(Self::Props)
        } else if name.eq_ignore_ascii_case("Directory.Build.targets") {
            Some(Self::Targets)
        } else {
            None
        }
    }

    fn canonical(self, name: &str) -> bool {
        name == match self {
            Self::Props => "Directory.Build.props",
            Self::Targets => "Directory.Build.targets",
        }
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum TargetDiscovery {
    #[default]
    Default,
    Enabled,
    Disabled,
    Unknown,
}

struct BuildFile {
    canonical: bool,
    ambiguous_case: bool,
    membership_unsure: bool,
    imports_unsure: bool,
    target_discovery: TargetDiscovery,
    targets_path_unknown: bool,
    default_extension_unknown: bool,
}

#[derive(Default)]
struct BuildImports<'a> {
    folders: [Option<&'a str>; 2],
    membership_unsure: bool,
    imports_unsure: bool,
    default_extension_unknown: bool,
}

enum CompileFile {
    Included,
    Removed,
    Uncertain {
        removal: Option<Arc<CompileCondition>>,
        needs_default: bool,
    },
}

impl CompileFile {
    fn condition_bytes(&self) -> usize {
        match self {
            Self::Uncertain {
                removal: Some(guard),
                ..
            } => {
                size_of::<CompileCondition>()
                    + 2 * size_of::<usize>()
                    + guard.property.capacity()
                    + guard.value.capacity()
            }
            _ => 0,
        }
    }
}

impl CompileItems {
    fn has_default(&self, project: &str, path: &str) -> bool {
        if !self.sdk_defaults || self.default_extension_unknown || self.no_defaults.contains(&true)
        {
            return false;
        }
        let relative = path
            .strip_prefix(project)
            .unwrap_or(path)
            .trim_start_matches('/');
        if let Some((directories, _)) = relative.rsplit_once('/') {
            let first = directories.split('/').next().unwrap_or_default();
            if first.eq_ignore_ascii_case("bin")
                || first.eq_ignore_ascii_case("obj")
                || directories.split('/').any(|part| part.starts_with('.'))
            {
                return false;
            }
        }
        true
    }
}

struct CompileCondition {
    property: String,
    value: String,
    equal: bool,
}

impl CompileCondition {
    fn read(text: &str) -> Option<Self> {
        if text.len() > 256 {
            return None;
        }
        let (left, right, equal) = if let Some((left, right)) = text.split_once("==") {
            (left, right, true)
        } else {
            let (left, right) = text.split_once("!=")?;
            (left, right, false)
        };
        fn unquote(text: &str) -> Option<&str> {
            let text = text.trim();
            let quote = text.chars().next().filter(|c| matches!(*c, '\'' | '"'))?;
            text.strip_prefix(quote)?.strip_suffix(quote)
        }
        let property = unquote(left)?.strip_prefix("$(")?.strip_suffix(')')?;
        let value = unquote(right)?.to_ascii_lowercase();
        let plain = |text: &str| {
            text.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        };
        let label = value.is_empty()
            || value
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphabetic)
                && plain(&value)
                && !matches!(
                    value.as_str(),
                    "true" | "false" | "on" | "off" | "yes" | "no" | "nan" | "infinity"
                );
        (!property.is_empty() && plain(property) && label).then(|| Self {
            property: property.to_ascii_lowercase(),
            value,
            equal,
        })
    }
}

struct ProjectUsing {
    folder: String,
    from_project: bool,
    directory_build: Option<BuildKind>,
    using: Using,
}

impl Files {
    pub(in crate::crypto) fn cacheable(&self) -> bool {
        self.words.is_pristine()
            && self.sources.is_empty()
            && self.basic_variants.is_empty()
            && self.projects.is_empty()
            && self.compile.is_empty()
            && self.unread_inputs.is_empty()
            && !self.unread_inputs_full
            && self.directory_build.iter().all(BTreeMap::is_empty)
            && !self.directory_build_full
            && self.web_projects.is_empty()
            && self.directory_targets.is_empty()
            && self.directory_props.is_empty()
            && self.globals.is_empty()
            && self.basic_names.is_pristine()
            && self.basic_projects.is_empty()
    }

    pub(in crate::crypto) fn absorb(&mut self, other: Self) -> Option<()> {
        let Self {
            words,
            sources,
            basic_variants,
            deferred_bytes: _,
            projects,
            compile,
            unread_inputs,
            unread_inputs_full,
            directory_build,
            directory_build_full,
            web_projects,
            directory_targets,
            directory_props,
            globals,
            basic_names,
            basic_projects,
        } = other;
        // C# and Visual Basic source shares the checkout's parser and word table.
        if !sources.is_empty()
            || !basic_variants.is_empty()
            || !globals.is_empty()
            || !compile.is_empty()
            || !unread_inputs.is_empty()
            || unread_inputs_full
            || directory_build.iter().any(|files| !files.is_empty())
            || directory_build_full
            || !words.is_pristine()
            || !basic_names.is_pristine()
            || !basic_projects.is_empty()
        {
            return None;
        }
        self.projects.extend(projects);
        for (folders, entries) in [
            (&mut self.web_projects, web_projects),
            (&mut self.directory_targets, directory_targets),
            (&mut self.directory_props, directory_props),
        ] {
            for (folder, imports) in entries {
                folders
                    .entry(folder)
                    .and_modify(|same| *same &= imports)
                    .or_insert(imports);
            }
        }
        Some(())
    }

    pub(in crate::crypto) fn make_room(&mut self, kept: &mut usize, size: usize) {
        if self.deferred_bytes != 0 && kept.saturating_add(size) > MAX_KEPT {
            for body in self
                .sources
                .iter_mut()
                .filter_map(|source| source.deferred.as_mut())
            {
                *kept -= body.discard();
            }
            self.deferred_bytes = 0;
        }
    }

    pub(in crate::crypto) fn deferred_bytes(&self) -> usize {
        self.deferred_bytes
    }
}

struct Source {
    path: String,
    unit: Unit,
    basic: bool,
    configuration: basic::Configuration,
    format: DotnetSource,
    razor: Option<Razor>,
    deferred: Option<Deferred>,
}

struct Deferred {
    text: Option<Box<[u8]>>,
    length: usize,
    expanded_size: usize,
}

impl Deferred {
    fn discard(&mut self) -> usize {
        self.text
            .take()
            .map_or(0, |packed| packed.len() + size_of::<String>())
    }

    fn unpack(
        &self,
        into: &Cryptography,
        compact_size: usize,
        budget: &Budget,
    ) -> Result<String, &'static str> {
        let expanded = self.expanded_size.saturating_sub(compact_size);
        let packed = self
            .text
            .as_deref()
            .filter(|_| into.has_room(expanded + self.length + size_of::<String>()))
            .ok_or(MORE_PLACES)?;
        budget.begin(self.length);
        budget.spend(self.length).ok_or(SPENT)?;
        let decoder = flate2::read::DeflateDecoder::new(packed);
        let mut text = String::with_capacity(self.length);
        if decoder
            .take(self.length as u64 + 1)
            .read_to_string(&mut text)
            .ok()
            != Some(self.length)
        {
            return Err(NOT_WHOLE);
        }
        Ok(text)
    }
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
    if is_new && (file.bytes.len() > 4 << 20 || !into.make_room(0)) {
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
    for (index, unit) in units.into_iter().enumerate() {
        let source = source_of(
            into,
            file,
            source,
            unit,
            basic,
            &text,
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
    (mut unit, configuration): (Unit, basic::Configuration),
    basic: bool,
    text: &str,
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
        unread_input(into, file.path);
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
    let mut deferred = None;
    if matches!(source, DotnetSource::Csharp) && !unit.read_bodies {
        if !unit.bodies.is_empty() {
            deferred = Some(Deferred {
                text: None,
                length: text.len(),
                expanded_size: unit.size(),
            });
        }
        unit.compact()?;
    }
    if !into.keep(file.path.len() + kept + unit.size() + size_of::<basic::Configuration>()) {
        return Err(MORE_PLACES);
    }
    if let Some(body) = &mut deferred {
        let room = MAX_DEFERRED - into.dotnet.deferred_bytes;
        let overhead = size_of::<String>();
        if room > overhead && body.length <= MAX_DEFERRED {
            let mut packed = Vec::new();
            let encoder =
                flate2::read::DeflateEncoder::new(text.as_bytes(), flate2::Compression::fast());
            if encoder
                .take((room - overhead) as u64 + 1)
                .read_to_end(&mut packed)
                .is_ok()
                && packed.len() + overhead <= room
                && into.has_room(packed.len() + overhead)
            {
                into.keep(packed.len());
                into.dotnet.deferred_bytes += packed.len() + overhead;
                body.text = Some(packed.into_boxed_slice());
            }
        }
    }
    Ok(Some(Source {
        path: file.path.to_owned(),
        unit,
        basic,
        configuration,
        format: source,
        deferred,
        razor: matches!(source, DotnetSource::Razor).then_some(
            if file.name().to_ascii_lowercase().ends_with(".razor") {
                Razor::Component
            } else {
                Razor::View
            },
        ),
    }))
}

pub(in crate::crypto) fn unread_input(into: &mut Cryptography, path: &str) {
    if !into.is_source {
        return;
    }
    let name = path.rsplit('/').next().unwrap_or(path);
    if let Some(kind) = BuildKind::of(name) {
        let folder = folder(path);
        let canonical = kind.canonical(name);
        if !canonical
            || !into.dotnet.directory_build[kind as usize]
                .get(folder)
                .is_some_and(|file| file.canonical)
        {
            keep_build_file(
                into,
                kind,
                folder,
                BuildFile {
                    canonical,
                    ambiguous_case: !canonical,
                    membership_unsure: true,
                    imports_unsure: true,
                    target_discovery: TargetDiscovery::Unknown,
                    targets_path_unknown: true,
                    default_extension_unknown: true,
                },
            );
        }
    }
    if (!matches!(DotnetSource::of(path), Some(DotnetSource::Csharp)) && !is_csharp_project(path))
        || into.dotnet.unread_inputs_full
        || into.dotnet.unread_inputs.contains(path)
    {
        return;
    }
    let bytes = path.len() + 64;
    if into.has_room(bytes) {
        into.kept += bytes;
        into.dotnet.unread_inputs.insert(path.to_owned());
    } else {
        into.dotnet.unread_inputs_full = true;
    }
}

fn is_csharp_project(path: &str) -> bool {
    path.rsplit_once('.')
        .is_some_and(|(_, extension)| extension.eq_ignore_ascii_case("csproj"))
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

fn different_lookup_inputs(left: &Unit, right: &Unit) -> bool {
    left.usings != right.usings
        || left.globals != right.globals
        || different_declarations(left, right)
        || !left
            .fields
            .iter()
            .map(|field| field.constant.is_some())
            .eq(right.fields.iter().map(|field| field.constant.is_some()))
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
pub(super) fn lines(text: Cow<'_, str>) -> Cow<'_, str> {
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

fn archive_folder(path: &str) -> &str {
    path.rfind("!/").map_or("", |end| &path[..=end])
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
    if file.bytes.len() > 256 << 10 || !into.make_room(0) {
        return Err(MORE_PLACES);
    }
    let text = decoded(file.bytes).ok_or(basic::PROJECT)?;
    let before = into.dotnet.words.kept + into.dotnet.basic_names.kept;
    let project = read_basic_project(&text, &mut into.dotnet, file);
    let kept = into.dotnet.words.kept + into.dotnet.basic_names.kept - before;
    let folder = folder(file.path);
    if !into.keep(kept + file.path.len() + file.bytes.len() + folder.len()) {
        return Err(MORE_PLACES);
    }
    into.dotnet.projects.insert(folder.to_owned());
    let (project, incomplete) = project?;
    if incomplete {
        into.missed(file.path, basic::PROJECT);
    }
    match into.dotnet.basic_projects.entry(folder.to_owned()) {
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
    let folder = folder(file.path);
    let from_project = is_csharp_project(file.name());
    let directory_build = BuildKind::of(file.name());
    let kept = from_project && into.keep(file.path.len() + folder.len() * 2 + 64);
    if kept {
        into.dotnet.projects.insert(folder.to_owned());
    }
    let text = std::str::from_utf8(file.bytes);
    use settings::WebImportFile;
    let imports = match file.name() {
        _ if kept => Some(WebImportFile::Project),
        "Directory.Build.targets" => Some(WebImportFile::Targets),
        "Directory.Build.props" => Some(WebImportFile::Props),
        _ => None,
    };
    if let Some(kind) = imports.filter(|_| into.keep(folder.len() + 24)) {
        let mask = text
            .as_ref()
            .ok()
            .and_then(|text| settings::web_implicit_usings(text, file.budget, kind))
            .unwrap_or_default();
        let folders = match kind {
            WebImportFile::Project => &mut into.dotnet.web_projects,
            WebImportFile::Targets => &mut into.dotnet.directory_targets,
            WebImportFile::Props => &mut into.dotnet.directory_props,
        };
        folders
            .entry(folder.to_owned())
            .and_modify(|same| *same &= mask)
            .or_insert(mask);
    }
    let mut compile = CompileItems {
        path: if kept {
            file.path.to_owned()
        } else {
            String::new()
        },
        ..CompileItems::default()
    };
    if let Ok(text) = text {
        let project_items: &[&[u8]] = &[
            b"<Using",
            b"<Compile",
            b"<EnableDefault",
            b"<DefaultItemExcludes",
            b"<DefaultExcludesInProjectFolder",
        ];
        if from_project
            || directory_build.is_some()
            || project_items.iter().any(|tag| {
                text.as_bytes()
                    .windows(tag.len())
                    .any(|part| part.eq_ignore_ascii_case(tag))
            })
        {
            if let Err(reason) =
                project_usings(into, file, folder, from_project, text, &mut compile)
            {
                compile.unsure = true;
                into.missed(file.path, reason);
            }
        }
    } else {
        compile.unsure = true;
    }
    if let Some(kind) = directory_build {
        keep_build_file(
            into,
            kind,
            folder,
            BuildFile {
                canonical: kind.canonical(file.name()),
                ambiguous_case: !kind.canonical(file.name()),
                membership_unsure: compile.unsure || compile.no_defaults.contains(&true),
                imports_unsure: compile.imports_unsure,
                target_discovery: compile.target_discovery,
                targets_path_unknown: compile.build_paths_unknown[BuildKind::Targets as usize],
                default_extension_unknown: compile.default_extension_unknown,
            },
        );
    }
    if kept {
        compile.unsure |= into.dotnet.compile.contains_key(folder);
        if compile.unsure {
            into.missed(file.path, PROJECT_MEMBERSHIP);
        }
        into.dotnet.compile.insert(folder.to_owned(), compile);
    } else if !from_project
        && (compile.unsure
            || compile.imports_unsure
            || !compile.files.is_empty()
            || compile.no_defaults.contains(&true))
    {
        into.missed(file.path, PROJECT_MEMBERSHIP);
    }
    let Ok(text) = text else { return false };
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

fn keep_build_file(into: &mut Cryptography, kind: BuildKind, folder: &str, mut file: BuildFile) {
    if let Some(saved) = into.dotnet.directory_build[kind as usize].get_mut(folder) {
        if file.canonical {
            file.ambiguous_case |= saved.ambiguous_case;
            *saved = file;
        } else {
            saved.ambiguous_case = true;
        }
        return;
    }
    let bytes = folder.len() + 64;
    if into.has_room(bytes) {
        into.kept += bytes;
        into.dotnet.directory_build[kind as usize].insert(folder.to_owned(), file);
    } else {
        into.dotnet.directory_build_full = true;
    }
}

fn build_imports<'a>(
    directories: &'a [BTreeMap<String, BuildFile>; 2],
    untracked: bool,
    owner: &str,
    root: &str,
    items: &CompileItems,
) -> BuildImports<'a> {
    if untracked {
        return BuildImports {
            membership_unsure: true,
            ..BuildImports::default()
        };
    }
    let closest = |kind: BuildKind| {
        let files = &directories[kind as usize];
        if files.is_empty() {
            return (None, false);
        }
        let mut ambiguous = false;
        let mut outside = false;
        let mut at = owner;
        loop {
            if let Some(entry @ (_, file)) = files.get_key_value(at) {
                if outside {
                    return (None, true);
                }
                ambiguous |= file.ambiguous_case;
                if file.canonical {
                    return (Some(entry), ambiguous);
                }
            }
            if at.is_empty() {
                return (None, ambiguous);
            }
            outside |= at == root;
            at = folder(at);
        }
    };
    let props_unknown = items.build_paths_unknown[BuildKind::Props as usize];
    let (props, props_ambiguous) = if props_unknown {
        (None, false)
    } else {
        closest(BuildKind::Props)
    };
    let discovery = match items.target_discovery {
        TargetDiscovery::Default if props_unknown => TargetDiscovery::Unknown,
        TargetDiscovery::Default => props.map_or(TargetDiscovery::Default, |(_, file)| {
            if file.membership_unsure {
                TargetDiscovery::Unknown
            } else {
                file.target_discovery
            }
        }),
        specified => specified,
    };
    let targets_unknown = discovery != TargetDiscovery::Disabled
        && (discovery == TargetDiscovery::Unknown
            || items.build_paths_unknown[BuildKind::Targets as usize]
            || props.is_some_and(|(_, file)| file.targets_path_unknown));
    let (targets, targets_ambiguous) = if targets_unknown || discovery == TargetDiscovery::Disabled
    {
        (None, false)
    } else {
        closest(BuildKind::Targets)
    };
    let selected = [props, targets];
    BuildImports {
        folders: selected.map(|file| file.map(|(path, _)| path.as_str())),
        membership_unsure: props_unknown
            || targets_unknown
            || props_ambiguous
            || targets_ambiguous
            || selected
                .iter()
                .flatten()
                .any(|(_, file)| file.membership_unsure),
        imports_unsure: selected
            .iter()
            .flatten()
            .any(|(_, file)| file.imports_unsure),
        default_extension_unknown: selected
            .iter()
            .flatten()
            .any(|(_, file)| file.default_extension_unknown),
    }
}

fn source_build_imports<'a>(
    projects: &BTreeSet<String>,
    compile: &BTreeMap<String, CompileItems>,
    directories: &'a [BTreeMap<String, BuildFile>; 2],
    untracked: bool,
    path: &str,
    owner: Option<&str>,
) -> BuildImports<'a> {
    if let Some((owner, items)) =
        owner.and_then(|owner| compile.get(owner).map(|items| (owner, items)))
    {
        return build_imports(
            directories,
            untracked,
            owner,
            archive_folder(&items.path),
            items,
        );
    }
    if projects.contains(project_folder(projects, path)) {
        return BuildImports::default();
    }
    let mut build = build_imports(
        directories,
        untracked,
        folder(path),
        archive_folder(path),
        &CompileItems::default(),
    );
    build.membership_unsure |= build.folders.iter().any(Option::is_some);
    build
}

fn project_usings(
    into: &mut Cryptography,
    file: &File,
    folder: &str,
    from_project: bool,
    text: &str,
    compile: &mut CompileItems,
) -> Result<(), &'static str> {
    use settings::xml::{Event, Xml};

    struct Item {
        path: String,
        alias: String,
        static_value: String,
        conditional: bool,
    }

    const UNREAD: &str = "has C# project imports that could not be read";
    file.budget
        .spend(text.len().saturating_mul(2))
        .ok_or(SPENT)?;
    let mut elements: Vec<(&str, bool, Option<Arc<CompileCondition>>, bool)> = Vec::new();
    let mut imports = Vec::new();
    let mut item: Option<(usize, Item)> = None;
    for event in Xml::new(text) {
        file.budget.spend(16).ok_or(SPENT)?;
        match event.map_err(|_| UNREAD)? {
            Event::Open {
                name, attributes, ..
            } => {
                if elements.len() >= 64 {
                    return Err(SPENT);
                }
                let value = |key: &str| {
                    attributes
                        .iter()
                        .find(|attr| attr.name.eq_ignore_ascii_case(key))
                };
                let condition = value("Condition");
                let disabled = condition
                    .is_some_and(|test| test.value.trim().eq_ignore_ascii_case("false"))
                    || elements.last().is_some_and(|&(_, _, _, disabled)| disabled);
                let condition =
                    condition.filter(|test| !test.value.trim().eq_ignore_ascii_case("true"));
                let branch =
                    name.eq_ignore_ascii_case("Choose") || name.eq_ignore_ascii_case("Target");
                let inherited = elements
                    .last()
                    .is_some_and(|&(_, conditional, _, _)| conditional);
                let guard = match (branch, inherited, condition) {
                    (false, false, Some(condition)) => {
                        CompileCondition::read(&condition.value).map(Arc::new)
                    }
                    (false, true, None) => {
                        elements.last().and_then(|(_, _, guard, _)| guard.clone())
                    }
                    _ => None,
                };
                let conditional = branch || inherited || condition.is_some();
                let parent = elements.last().map(|&(name, _, _, _)| name);
                elements.push((name, conditional, guard.clone(), disabled));
                if disabled {
                    continue;
                }
                if parent.is_none() && name.eq_ignore_ascii_case("Project") {
                    if let Some(sdk) = value("Sdk") {
                        const STANDARD_SDK: &str = "Microsoft.NET.Sdk";
                        let name = sdk.value.split('/').next().unwrap_or_default();
                        compile.sdk_defaults = !sdk.value.contains(';')
                            && (name.eq_ignore_ascii_case(STANDARD_SDK)
                                || name.split_at_checked(STANDARD_SDK.len()).is_some_and(
                                    |(prefix, suffix)| {
                                        prefix.eq_ignore_ascii_case(STANDARD_SDK)
                                            && suffix.starts_with('.')
                                    },
                                ));
                        compile.unsure |= !compile.sdk_defaults || conditional;
                    }
                }
                if [
                    "Import",
                    "Sdk",
                    "BaseOutputPath",
                    "BaseIntermediateOutputPath",
                    "PublishDir",
                    "DefaultItemExcludes",
                    "DefaultItemExcludesInProjectFolder",
                    "DefaultExcludesInProjectFolder",
                    "DisableDefaultItemsInProjectFolder",
                    "UsingNETSdkDefaults",
                ]
                .iter()
                .any(|tag| name.eq_ignore_ascii_case(tag))
                {
                    compile.unsure = true;
                }
                if name.eq_ignore_ascii_case("DirectoryBuildPropsPath") {
                    compile.build_paths_unknown[BuildKind::Props as usize] = true;
                } else if name.eq_ignore_ascii_case("DirectoryBuildTargetsPath") {
                    compile.build_paths_unknown[BuildKind::Targets as usize] = true;
                } else if name.eq_ignore_ascii_case("DefaultLanguageSourceExtension") {
                    compile.default_extension_unknown = true;
                    compile.unsure = true;
                } else if name.eq_ignore_ascii_case("ImportDirectoryBuildTargets") {
                    compile.target_discovery = if conditional {
                        TargetDiscovery::Unknown
                    } else {
                        TargetDiscovery::Enabled
                    };
                }
                if name.eq_ignore_ascii_case("Compile")
                    && parent.is_some_and(|name| name.eq_ignore_ascii_case("ItemGroup"))
                {
                    let include = value("Include");
                    let remove = value("Remove");
                    if let Some(paths) = include.or(remove) {
                        let exclude = value("Exclude");
                        if !from_project
                            || include.is_some() && remove.is_some()
                            || remove.is_some() && exclude.is_some()
                            || value("MatchOnMetadata").is_some()
                        {
                            compile.unsure = true;
                            continue;
                        }
                        let files = compile_paths(file.path, &paths.value);
                        let excluded = exclude.map_or(Some(Vec::new()), |attr| {
                            compile_paths(file.path, &attr.value)
                        });
                        if let (Some(files), Some(excluded)) = (files, excluded) {
                            for path in files {
                                if excluded.contains(&path) {
                                    continue;
                                }
                                let included = include.is_some();
                                let previous = compile.files.get(&path);
                                let member = match (conditional, included, previous) {
                                    (false, true, _) | (_, true, Some(CompileFile::Included)) => {
                                        CompileFile::Included
                                    }
                                    (false, false, _) | (_, false, Some(CompileFile::Removed)) => {
                                        CompileFile::Removed
                                    }
                                    (true, false, None | Some(CompileFile::Included)) => {
                                        CompileFile::Uncertain {
                                            removal: guard.clone(),
                                            needs_default: previous.is_none(),
                                        }
                                    }
                                    _ => CompileFile::Uncertain {
                                        removal: None,
                                        needs_default: !included
                                            && matches!(
                                                previous,
                                                Some(CompileFile::Uncertain {
                                                    needs_default: true,
                                                    ..
                                                })
                                            ),
                                    },
                                };
                                let old = previous.map_or(0, CompileFile::condition_bytes);
                                let entry = if previous.is_none() {
                                    path.len() + 64 + size_of::<String>()
                                } else {
                                    0
                                };
                                let new = entry + member.condition_bytes();
                                if new > old && !into.make_room(new - old) {
                                    return Err(MORE_PLACES);
                                }
                                into.kept = into.kept - old + new;
                                compile.files.insert(path, member);
                            }
                        } else {
                            compile.unsure = true;
                        }
                    }
                } else if name.eq_ignore_ascii_case("Using") {
                    if item.is_some()
                        || ["Remove", "Update", "Exclude"]
                            .iter()
                            .any(|key| value(key).is_some())
                    {
                        return Err(UNREAD);
                    }
                    if let Some(include) = value("Include") {
                        let metadata =
                            |key| value(key).map_or_else(String::new, |attr| attr.value.clone());
                        item = Some((
                            elements.len(),
                            Item {
                                path: include.value.clone(),
                                alias: metadata("Alias"),
                                static_value: metadata("Static"),
                                conditional,
                            },
                        ));
                    }
                } else if let Some((depth, import)) = &mut item {
                    if elements.len() == *depth + 1
                        && (name.eq_ignore_ascii_case("Alias")
                            || name.eq_ignore_ascii_case("Static"))
                    {
                        import.conditional |= conditional;
                    }
                }
            }
            Event::Text(text, _) => {
                if let Some(&(tag, conditional, _, disabled)) = elements.last() {
                    if disabled {
                        continue;
                    }
                    if let Some(index) = ["EnableDefaultItems", "EnableDefaultCompileItems"]
                        .iter()
                        .position(|name| tag.eq_ignore_ascii_case(name))
                    {
                        let value = text.trim();
                        let off = value.eq_ignore_ascii_case("false");
                        if conditional || !off && !value.eq_ignore_ascii_case("true") {
                            compile.unsure = true;
                        } else {
                            compile.no_defaults[index] = off;
                        }
                    }
                    if tag.eq_ignore_ascii_case("ImportDirectoryBuildTargets") {
                        compile.target_discovery = if conditional {
                            TargetDiscovery::Unknown
                        } else if text.trim().eq_ignore_ascii_case("false") {
                            TargetDiscovery::Disabled
                        } else if text.trim().is_empty() || text.trim().eq_ignore_ascii_case("true")
                        {
                            TargetDiscovery::Enabled
                        } else {
                            TargetDiscovery::Unknown
                        };
                    } else if tag.eq_ignore_ascii_case("ImportDirectoryBuildProps")
                        && (conditional || !text.trim().eq_ignore_ascii_case("true"))
                    {
                        compile.build_paths_unknown[BuildKind::Props as usize] = true;
                    }
                }
                if let Some((depth, import)) = &mut item {
                    if let Some(&(tag, _, _, _)) = elements
                        .get(*depth)
                        .filter(|_| elements.len() == *depth + 1)
                    {
                        if tag.eq_ignore_ascii_case("Alias") {
                            import.alias = text.trim().to_owned();
                        } else if tag.eq_ignore_ascii_case("Static") {
                            import.static_value = text.trim().to_owned();
                        }
                    }
                }
            }
            Event::Close => {
                if item
                    .as_ref()
                    .is_some_and(|(depth, _)| *depth == elements.len())
                {
                    let (_, import) = item.take().expect("the import is closing");
                    let path = import.path.trim();
                    if [path, import.alias.as_str(), import.static_value.as_str()]
                        .into_iter()
                        .any(|value| {
                            value.contains(['$', '%', '*', '?', ';']) || value.contains("@(")
                        })
                    {
                        return Err(UNREAD);
                    }
                    if import.conditional {
                        if !compile.imports_unsure {
                            into.missed(file.path, PROJECT_IMPORTS);
                        }
                        compile.imports_unsure = true;
                    } else if path.len() + import.alias.len() + import.static_value.len() > 1 << 10
                    {
                        return Err(UNREAD);
                    } else {
                        imports.push(import);
                    }
                }
                elements.pop();
            }
        }
    }
    let directory_build = BuildKind::of(file.name()).filter(|kind| kind.canonical(file.name()));
    if !from_project && directory_build.is_none() {
        return Ok(());
    }
    for import in imports {
        if !into.keep(folder.len() + 64) {
            return Err(MORE_PLACES);
        }
        let words = &mut into.dotnet.words;
        let written = Written {
            path: import
                .path
                .trim()
                .split('.')
                .map(|part| words.number(part.trim()))
                .collect(),
            root: Root::Global,
            ..Written::default()
        };
        let using = if !import.alias.is_empty() {
            Using::Alias(words.number(import.alias.trim()), written)
        } else if import.static_value.trim().eq_ignore_ascii_case("true") {
            Using::Static(written)
        } else {
            Using::Space(written)
        };
        into.dotnet.globals.push(ProjectUsing {
            folder: folder.to_owned(),
            from_project,
            directory_build,
            using,
        });
    }
    Ok(())
}

fn compile_paths(project: &str, items: &str) -> Option<Vec<String>> {
    if project.len() + items.len() > 1 << 10 {
        return None;
    }
    let root = archive_folder(project);
    let directory = folder(project);
    let relative = directory.strip_prefix(root)?.trim_start_matches('/');
    let floor = usize::from(root.is_empty() && !relative.is_empty());
    items
        .split(';')
        .map(str::trim)
        .filter(|path| !path.is_empty())
        .map(|path| {
            if path.starts_with(['/', '\\']) || path.contains([':', '$', '@', '%', '*', '?', '!']) {
                return None;
            }
            let mut parts: Vec<_> = relative
                .split('/')
                .filter(|part| !part.is_empty())
                .collect();
            for part in path.split(['/', '\\']) {
                match part {
                    "" | "." => {}
                    ".." if parts.len() > floor => {
                        parts.pop();
                    }
                    ".." => return None,
                    name => parts.push(name),
                }
            }
            if root.is_empty() {
                Some(parts.join("/"))
            } else {
                Some(format!("{root}/{}", parts.join("/")))
            }
        })
        .collect()
}

/// A namespace or type, by its number.
type Node = u32;
const ROOT: Node = 0;

/// Something in a file, by its number there.
type At = (usize, usize);

#[derive(Clone, Default)]
struct Place {
    up: Node,
    word: Word,
    /// The type of .NET that it is.
    known: Option<usize>,
    namespace: bool,
    local: bool,
    /// Where the checkout declares it, which can be in several files.
    kinds: Vec<At>,
}

struct PlatformNames {
    places: Vec<Place>,
    below: HashMap<(Node, Word), Node>,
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
    external: Option<Rc<str>>,
    reference: Option<Word>,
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
            external: None,
            reference: None,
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
    constant_number: bool,
    is_choice: bool,
    text: Option<Word>,
    /// The bits that can be set in it.
    bits: i32,
    /// It is the type itself, or a namespace.
    is_type: bool,
    space: Option<Node>,
    /// A dotted path whose owner is missing from the type index.
    qualified: Vec<Word>,
    slot: Option<Slot>,
    local: Option<Word>,
}

impl Value {
    fn of(of: Type) -> Self {
        Self {
            of,
            from: From::open(),
            number: None,
            constant_number: false,
            is_choice: false,
            text: None,
            bits: 0,
            is_type: false,
            space: None,
            qualified: Vec::new(),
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
            constant_number: true,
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

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum BindingCheck {
    Complete,
    Limited,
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
    read_bodies: Vec<bool>,
    imported: BTreeMap<&'static str, LibraryImport>,
    bound: RefCell<BTreeSet<&'static str>>,
    fields: HashMap<(Node, Word), At>,
    methods: HashMap<(Node, Word), Vec<At>>,
    extensions: HashMap<Word, Vec<At>>,
    budget: Rc<Budget>,
    above: RefCell<HashMap<Node, Rc<[Type]>>>,
    /// The names of types that take others, as they are declared.
    generic: RefCell<HashMap<(Word, usize), Option<Word>>>,
    constants: RefCell<HashMap<At, Value>>,
    invariant_constants: RefCell<HashMap<At, Option<BindingCheck>>>,
    inherited_constants: RefCell<HashMap<(Node, At), Option<BindingCheck>>>,
    constant_readers: Option<&'a RefCell<BTreeMap<(usize, usize), u32>>>,
    imports: SourceImports<'a>,
    platform: &'a PlatformNames,
    conditional_reads: RefCell<BTreeMap<(usize, bool), u32>>,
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
    /// Whether a call of BCrypt.Net was seen in the file that is read.
    has_bcrypt: Cell<bool>,
    open_bcrypt: Cell<bool>,
    basic_unbound: Cell<bool>,
}

#[derive(Default)]
struct LibraryImport {
    is_static: bool,
    needs_use: bool,
}

type ProjectSource<'a> = (&'a Source, Option<&'a str>);

pub(in crate::crypto) fn follow(into: &mut Cryptography) {
    let mut all = std::mem::take(&mut into.dotnet);
    if all.sources.is_empty() {
        return;
    }
    for (project, items) in &mut all.compile {
        let build = build_imports(
            &all.directory_build,
            all.directory_build_full,
            project,
            archive_folder(&items.path),
            items,
        );
        items.default_extension_unknown |= build.default_extension_unknown;
        if build.membership_unsure {
            items.unsure = true;
            into.missed(&items.path, PROJECT_MEMBERSHIP);
        }
    }
    all.add_web_imports(into);
    all.activate_bodies(into);
    let mut unread_projects = BTreeSet::new();
    let mut unread_fallbacks = BTreeSet::new();
    for path in &all.unread_inputs {
        if is_csharp_project(path) {
            into.missed(path, PROJECT_MEMBERSHIP);
            unread_projects.insert(folder(path));
        } else {
            let scope = project_folder(&all.projects, path);
            if !all.projects.contains(scope) {
                unread_fallbacks.insert(scope);
            }
        }
    }
    let might_have_unread_project = |scope: &str| {
        !unread_projects.is_empty()
            && std::iter::successors(Some(scope), |&at| (!at.is_empty()).then(|| folder(at)))
                .any(|at| unread_projects.contains(at))
    };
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
    let primary_sources: Vec<_> = all.sources.iter().collect();
    let mut sources = primary_sources.clone();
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
    let owners = ProjectOwners::new(&all.projects, &all.compile);
    let incomplete_projects = owners.incomplete_projects(&all, into);
    let mut primary_owners = Vec::with_capacity(sources.len());
    let mut linked: BTreeMap<&str, Vec<ProjectSource<'_>>> = BTreeMap::new();
    for &source in &sources {
        let membership = owners.membership(source);
        if membership.unsure
            || matches!(source.format, DotnetSource::Csharp | DotnetSource::Razor)
                && (all.unread_inputs_full || might_have_unread_project(folder(&source.path)))
            || membership.projects().any(|owner| {
                incomplete_projects.contains(owner)
                    || unread_fallbacks.contains(owner)
                    || might_have_unread_project(owner)
            })
        {
            into.missed(&source.path, PROJECT_MEMBERSHIP);
        }
        let mut projects = membership.projects();
        primary_owners.push(projects.next());
        for owner in projects {
            linked.entry(owner).or_default().push((source, Some(owner)));
        }
    }
    for (&source, &owner) in sources.iter().zip(&primary_owners) {
        if let Some(group) = owner.and_then(|owner| linked.get_mut(owner)) {
            group.push((source, owner));
        }
    }
    let mut words = std::mem::take(&mut all.words);
    let budget = Rc::new(Budget::new(work.saturating_add(WORK)));
    let before = into.kept;
    let scoped = ProjectImports::new(&all, &owners, &budget, into);
    let import_bytes = into.kept - before;
    let imports = SourceImports {
        all: &all,
        imports: &scoped,
        basic_membership: &basic_membership,
        owners: &primary_owners,
        primary_sources: &primary_sources,
        basic_variants: &all.basic_variants,
    };
    let constant_readers = RefCell::new(BTreeMap::new());
    let mut budget = follow_sources(
        into,
        &sources,
        &mut words,
        &imports,
        &(0..sources.len()).collect::<Vec<_>>(),
        budget,
        (!all.basic_variants.is_empty()).then_some(&constant_readers),
    );
    for members in linked.into_values() {
        let (files, owners): (Vec<_>, Vec<_>) = members.into_iter().unzip();
        let imports = SourceImports {
            basic_membership: &vec![None; files.len()],
            owners: &owners,
            primary_sources: &files,
            basic_variants: &[],
            ..imports
        };
        follow_sources(
            into,
            &files,
            &mut words,
            &imports,
            &(0..files.len()).collect::<Vec<_>>(),
            Rc::clone(&budget),
            None,
        );
    }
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
                &mut words,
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
    into.kept -= import_bytes;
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

#[derive(Clone, Copy)]
struct SourceImports<'a> {
    all: &'a Files,
    imports: &'a ProjectImports<'a>,
    basic_membership: &'a [Option<&'a BasicProject>],
    owners: &'a [Option<&'a str>],
    primary_sources: &'a [&'a Source],
    basic_variants: &'a [(usize, Vec<Source>)],
}

fn follow_sources(
    into: &mut Cryptography,
    sources: &[&Source],
    words: &mut Words,
    imports: &SourceImports<'_>,
    selected: &[usize],
    budget: Rc<Budget>,
    constant_readers: Option<&RefCell<BTreeMap<(usize, usize), u32>>>,
) -> Rc<Budget> {
    budget.begin(0);
    if budget.spend(sources.len() + API.types.len()).is_none() {
        for &at in selected {
            into.missed(&sources[at].path, SPENT);
        }
        return budget;
    }
    let has = |name| words.find(name).is_some();
    let basic_commands = sources.iter().any(|source| source.basic) && has("Shell");
    let basic_interaction = basic_commands || has("CreateObject");
    let is_started = basic_commands || has("Diagnostics") && (has(PROCESS) || has(STARTS));
    for id in libraries::signing_constants() {
        words.number(id);
    }
    let mut places = vec![Place::default()];
    let mut below = HashMap::new();
    if basic_interaction {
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
            places[node as usize].namespace |= !known.library;
        }
        places[node as usize].known = Some(at);
    }
    for library in libraries::spaces() {
        let mut node = ROOT;
        for part in library.split('.') {
            let word = words.number(part);
            node = place(&mut places, &mut below, node, word);
        }
    }
    let platform = PlatformNames { places, below };
    let mut follower = Follower::new(
        sources,
        words,
        *imports,
        &platform,
        budget,
        constant_readers,
    );
    follower.addresses.get_mut().notes.is_on = is_started;
    let before = into.kept;
    if !follower.declare(Some(into)) {
        into.kept = before;
        for &at in selected {
            into.missed(&sources[at].path, SPENT);
        }
        return follower.budget;
    }
    let using_bytes = into.kept - before;
    let mut is_spent = vec![false; selected.len()];
    let mut unbound = vec![false; selected.len()];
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
    for (&(file, limited), &line) in follower.conditional_reads.get_mut().iter() {
        let reason = if limited {
            "conditional lookup exceeded its variant limit"
        } else {
            "conditional value not resolved"
        };
        into.missed(&sources[file].path, format!("{reason} at line {line}"));
    }
    follower.connections(into);
    into.kept -= using_bytes;
    follower.budget
}

fn same_project(left: Option<&BasicProject>, right: Option<&BasicProject>) -> bool {
    left.map(std::ptr::from_ref) == right.map(std::ptr::from_ref)
}

fn project_folder<'a>(projects: &BTreeSet<String>, path: &'a str) -> &'a str {
    let root = archive_folder(path);
    let mut at = folder(path);
    while at != root && !projects.contains(at) {
        at = folder(at);
    }
    at
}

struct ProjectOwners<'a> {
    folders: &'a BTreeSet<String>,
    compile: &'a BTreeMap<String, CompileItems>,
    explicit: BTreeMap<&'a str, Vec<&'a str>>,
    possible: BTreeMap<&'a str, Vec<(&'a str, Option<&'a CompileCondition>)>>,
}

struct Membership<'a> {
    nearest: Option<&'a str>,
    explicit: &'a [&'a str],
    unsure: bool,
}

impl<'a> Membership<'a> {
    fn projects(&self) -> impl Iterator<Item = &'a str> + '_ {
        self.nearest.into_iter().chain(
            self.explicit
                .iter()
                .copied()
                .filter(|&owner| self.nearest != Some(owner)),
        )
    }
}

impl<'a> ProjectOwners<'a> {
    fn new(folders: &'a BTreeSet<String>, compile: &'a BTreeMap<String, CompileItems>) -> Self {
        let mut explicit: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        let mut possible: BTreeMap<&str, Vec<(&str, Option<&CompileCondition>)>> = BTreeMap::new();
        for (folder, items) in compile {
            for (path, included) in &items.files {
                match included {
                    CompileFile::Included => explicit.entry(path).or_default().push(folder),
                    CompileFile::Uncertain {
                        removal,
                        needs_default,
                    } if !items.unsure
                        && (!needs_default
                            || project_folder(folders, path) == folder
                                && items.has_default(folder, path)) =>
                    {
                        possible
                            .entry(path)
                            .or_default()
                            .push((folder, removal.as_deref()));
                    }
                    _ => {}
                }
            }
        }
        Self {
            folders,
            compile,
            explicit,
            possible,
        }
    }

    fn incomplete_projects(&self, all: &Files, into: &mut Cryptography) -> BTreeSet<&'a str> {
        let seen: HashSet<&str> = all
            .sources
            .iter()
            .filter(|source| matches!(source.format, DotnetSource::Csharp))
            .map(|source| source.path.as_str())
            .filter(|path| self.explicit.contains_key(path) || self.possible.contains_key(path))
            .collect();
        let mut incomplete: BTreeSet<_> = self
            .compile
            .iter()
            .filter_map(|(project, items)| {
                let missing = !items.unsure
                    && items.files.iter().any(|(path, item)| {
                        matches!(
                            item,
                            CompileFile::Included
                                | CompileFile::Uncertain {
                                    needs_default: false,
                                    ..
                                }
                        ) && !seen.contains(path.as_str())
                    });
                if missing || all.unread_inputs_full {
                    into.missed(&items.path, PROJECT_MEMBERSHIP);
                }
                (missing || items.unsure || all.unread_inputs_full).then_some(project.as_str())
            })
            .collect();
        let mut mark_incomplete = |owner: &'a str| {
            if incomplete.insert(owner) {
                into.missed(&self.compile[owner].path, PROJECT_MEMBERSHIP);
            }
        };
        let unread = all
            .unread_inputs
            .iter()
            .map(String::as_str)
            .filter(|path| !is_csharp_project(path))
            .chain(
                all.sources
                    .iter()
                    .filter(|source| {
                        matches!(source.format, DotnetSource::Csharp)
                            && source.unit.left_out.is_some()
                    })
                    .map(|source| source.path.as_str()),
            );
        for path in unread {
            for &owner in self.explicit.get(path).into_iter().flatten() {
                mark_incomplete(owner);
            }
            for &(owner, _) in self.possible.get(path).into_iter().flatten() {
                mark_incomplete(owner);
            }
            for (owner, _) in self.default_projects(path) {
                mark_incomplete(owner);
            }
        }
        for source in all
            .sources
            .iter()
            .filter(|source| matches!(source.format, DotnetSource::Csharp))
        {
            let path = &source.path;
            let nearest = project_folder(self.folders, path);
            let mut unexamined = false;
            for (project, items) in self.default_projects(path) {
                if project != nearest
                    && !matches!(items.files.get(path), Some(CompileFile::Included))
                {
                    if incomplete.insert(project) {
                        into.missed(&items.path, PROJECT_MEMBERSHIP);
                    }
                    unexamined = true;
                }
            }
            if unexamined {
                into.missed(path, PROJECT_MEMBERSHIP);
            }
        }
        incomplete
    }

    fn default_projects<'b>(
        &'b self,
        path: &'b str,
    ) -> impl Iterator<Item = (&'a str, &'a CompileItems)> + 'b {
        // The reported path alone may not identify the archive boundary. Include
        // outer scopes in coverage checks without assigning them source ownership.
        std::iter::successors(Some(folder(path)), |at| {
            (!at.is_empty()).then(|| folder(at))
        })
        .filter_map(|at| self.compile.get_key_value(at))
        .filter(|(project, items)| {
            items.has_default(project, path)
                && !matches!(items.files.get(path), Some(CompileFile::Removed))
        })
        .map(|(project, items)| (project.as_str(), items))
    }

    fn membership<'b>(&'b self, source: &'b Source) -> Membership<'b> {
        let path = source.path.as_str();
        let nearest = project_folder(self.folders, path);
        if !matches!(source.format, DotnetSource::Csharp) {
            return Membership {
                nearest: (!source.basic).then_some(nearest),
                explicit: &[],
                unsure: false,
            };
        }
        let items = self.compile.get(nearest);
        let explicit = self.explicit.get(path).map_or(&[][..], Vec::as_slice);
        let excluded = items.is_some_and(|items| {
            items.no_defaults.contains(&true)
                || matches!(items.files.get(path), Some(CompileFile::Removed))
        });
        let possible = self.possible.get(path);
        let uncertain_item = possible
            .is_some_and(|owners| owners.iter().any(|&(owner, _)| owner == nearest))
            || items.is_some_and(|items| {
                items.unsure && matches!(items.files.get(path), Some(CompileFile::Uncertain { .. }))
            });
        let use_nearest = !excluded
            && !uncertain_item
            && items.is_none_or(|items| items.has_default(nearest, path))
            && (items.is_some() || explicit.is_empty());
        let other = use_nearest && explicit.iter().any(|&owner| owner != nearest);
        let unknown_default = items.is_some_and(|items| !items.sdk_defaults) && explicit.is_empty();
        Membership {
            nearest: use_nearest.then_some(nearest),
            explicit,
            unsure: uncertain_item
                || unknown_default
                || items.is_some_and(|items| items.unsure)
                || possible.is_some()
                || excluded && explicit.is_empty()
                || other
                || explicit.len() > 1,
        }
    }
}

#[derive(Default)]
struct DeclaredUsings<'a> {
    known: Vec<&'a Using>,
    unresolved: Vec<Using>,
    unsure: bool,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum GlobalName<'a> {
    Alias(Word),
    Space(&'a [Word]),
    Static(&'a [Word]),
    Basic(&'a [Word]),
}

impl<'a> GlobalName<'a> {
    fn of(using: &'a Using) -> Self {
        match using {
            Using::Alias(name, _) => Self::Alias(*name),
            Using::Space(written) => Self::Space(&written.path),
            Using::Static(written) => Self::Static(&written.path),
            Using::Basic(written) => Self::Basic(&written.path),
        }
    }
}

fn using_target(using: &Using) -> &Written {
    match using {
        Using::Alias(_, written)
        | Using::Space(written)
        | Using::Static(written)
        | Using::Basic(written) => written,
    }
}

type ConditionalImport<'a> = (&'a Using, Option<&'a CompileCondition>);

fn always_imported(candidates: &[ConditionalImport<'_>]) -> bool {
    let mut seen: BTreeMap<&str, (Option<&str>, BTreeSet<&str>)> = BTreeMap::new();
    // If two removals cannot happen together, at least one declaration stays.
    for condition in candidates.iter().filter_map(|&(_, condition)| condition) {
        let (equal, unequal) = seen.entry(&condition.property).or_default();
        let value = condition.value.as_str();
        if condition.equal {
            if equal.is_some_and(|other| other != value) || unequal.contains(value) {
                return true;
            }
            *equal = Some(value);
        } else if *equal == Some(value) {
            return true;
        } else {
            unequal.insert(value);
        }
    }
    false
}

struct ProjectImports<'a> {
    shared: BTreeMap<&'a str, Vec<&'a ProjectUsing>>,
    declared: BTreeMap<&'a str, DeclaredUsings<'a>>,
    limited: Option<&'static str>,
}

impl<'a> ProjectImports<'a> {
    fn new(
        all: &'a Files,
        owners: &'a ProjectOwners<'_>,
        budget: &Budget,
        into: &mut Cryptography,
    ) -> Self {
        // Allow for tree nodes with spare slots and for vector growth.
        const INDEX_NODE_BYTES: usize = 1024;
        let fallback_limit = Cell::new(None);
        let scope_limit = |owner: &str| {
            owners
                .compile
                .get(owner)
                .and_then(|items| items.import_limit.get())
        };
        let mut reserve = |owner: Option<&str>, work, bytes| {
            if budget.unpack(work).is_none() {
                fallback_limit.set(Some(SPENT));
            } else if into.has_room(bytes) {
                into.kept += bytes;
                return true;
            } else if let Some(items) = owner.and_then(|owner| owners.compile.get(owner)) {
                items.import_limit.set(Some(MORE_PLACES));
            } else {
                fallback_limit.set(Some(MORE_PLACES));
            }
            false
        };
        let mut shared: BTreeMap<&str, Vec<&ProjectUsing>> = BTreeMap::new();
        for import in &all.globals {
            if budget.is_over() {
                break;
            }
            let node = usize::from(!shared.contains_key(import.folder.as_str()));
            let owner = import.from_project.then_some(import.folder.as_str());
            if !reserve(
                owner,
                1,
                node * INDEX_NODE_BYTES + 8 * size_of::<&ProjectUsing>(),
            ) {
                continue;
            }
            shared.entry(&import.folder).or_default().push(import);
        }
        let mut declared: BTreeMap<&str, DeclaredUsings<'_>> = BTreeMap::new();
        let mut conditional: BTreeMap<(&str, GlobalName<'_>), Vec<ConditionalImport<'_>>> =
            BTreeMap::new();
        for source in all
            .sources
            .iter()
            .filter(|source| !source.unit.globals.is_empty())
        {
            if budget.is_over() {
                break;
            }
            if !matches!(source.format, DotnetSource::Csharp) {
                continue;
            }
            let members = owners.membership(source);
            let definite = members.projects().map(|owner| (owner, None, true));
            let possible = owners
                .possible
                .get(source.path.as_str())
                .into_iter()
                .flatten()
                .map(|&(owner, condition)| (owner, condition, false));
            for (owner, removal, member_is_definite) in definite.chain(possible) {
                if budget.is_over() {
                    break;
                }
                if scope_limit(owner).is_some() {
                    continue;
                }
                for global in &source.unit.globals {
                    let using = &global.using;
                    if member_is_definite && !global.conditional {
                        let node = usize::from(!declared.contains_key(owner));
                        if !reserve(
                            Some(owner),
                            8,
                            node * INDEX_NODE_BYTES + 8 * size_of::<&Using>(),
                        ) {
                            break;
                        }
                        declared.entry(owner).or_default().known.push(using);
                    } else {
                        let key = (owner, GlobalName::of(using));
                        let nodes = if conditional.contains_key(&key) { 1 } else { 3 };
                        if !reserve(
                            Some(owner),
                            16,
                            nodes * INDEX_NODE_BYTES
                                + 8 * (size_of::<ConditionalImport<'_>>() + size_of::<Using>()),
                        ) {
                            break;
                        }
                        let removal = removal.filter(|_| !global.conditional);
                        conditional.entry(key).or_default().push((using, removal));
                    }
                }
            }
        }
        if !conditional.is_empty() && !budget.is_over() {
            let mut guaranteed = BTreeMap::new();
            for (&owner, scope) in &declared {
                for &using in &scope.known {
                    if scope_limit(owner).is_some() || !reserve(Some(owner), 1, INDEX_NODE_BYTES) {
                        break;
                    }
                    guaranteed.insert((owner, GlobalName::of(using)), using);
                }
            }
            for import in shared
                .values()
                .flatten()
                .copied()
                .filter(|import| import.from_project)
            {
                let owner = import.folder.as_str();
                if scope_limit(owner).is_some() || !reserve(Some(owner), 1, INDEX_NODE_BYTES) {
                    continue;
                }
                guaranteed.insert(
                    (import.folder.as_str(), GlobalName::of(&import.using)),
                    &import.using,
                );
            }
            for ((owner, name), candidates) in conditional {
                if fallback_limit.get().is_some() || scope_limit(owner).is_some() {
                    continue;
                }
                let scope = declared.entry(owner).or_default();
                let key = (owner, name);
                let definite = guaranteed.get(&key).copied();
                let expected = definite.unwrap_or(candidates[0].0);
                let agree = candidates
                    .iter()
                    .all(|&(using, _)| using_target(using) == using_target(expected));
                if agree && definite.is_some() {
                    continue;
                }
                if agree && always_imported(&candidates) {
                    scope.known.push(expected);
                } else {
                    scope.unsure = true;
                    if definite.is_none() {
                        if let GlobalName::Alias(alias) = key.1 {
                            scope
                                .unresolved
                                .push(Using::Alias(alias, Written::default()));
                        }
                    }
                }
            }
        }
        Self {
            shared,
            declared,
            limited: fallback_limit.get(),
        }
    }
}

fn import_folder<'a>(
    path: &'a str,
    owner: Option<&'a str>,
    projects: &BTreeSet<String>,
) -> &'a str {
    owner
        .filter(|owner| *owner != project_folder(projects, path))
        .unwrap_or_else(|| folder(path))
}

impl Files {
    fn add_web_imports(&mut self, into: &mut Cryptography) {
        for (project, imports) in std::mem::take(&mut self.web_projects) {
            let inherited = |files: &BTreeMap<String, u8>| {
                let root = archive_folder(&project);
                std::iter::successors(Some(project.as_str()), |&path| {
                    (path != root && !path.is_empty()).then(|| folder(path))
                })
                .find_map(|path| files.get(path).copied())
                .unwrap_or(u8::MAX)
            };
            let imports =
                imports & inherited(&self.directory_targets) & inherited(&self.directory_props);
            for (index, path) in settings::WEB_USINGS.iter().enumerate() {
                if imports & (1 << index) != 0 && into.keep(project.len() + 64) {
                    let path = path
                        .split('.')
                        .map(|part| self.words.number(part))
                        .collect();
                    self.globals.push(ProjectUsing {
                        folder: project.clone(),
                        from_project: true,
                        directory_build: None,
                        using: Using::Space(Written {
                            path,
                            ..Written::default()
                        }),
                    });
                }
            }
        }
    }

    fn activate_bodies(&mut self, into: &mut Cryptography) {
        let owners = ProjectOwners::new(&self.projects, &self.compile);
        let interesting = |using: &Using| {
            let written = using_target(using);
            matches!(written.root, Root::External(_))
                || written.path.iter().any(|&word| self.words.is_telling(word))
        };
        let mut build_folders = [BTreeSet::new(), BTreeSet::new()];
        let mut declared_projects = BTreeSet::new();
        for import in self
            .globals
            .iter()
            .filter(|import| interesting(&import.using))
        {
            if import.from_project {
                declared_projects.insert(import.folder.clone());
            } else if let Some(kind) = import.directory_build {
                build_folders[kind as usize].insert(import.folder.as_str());
            }
        }
        for source in &self.sources {
            if matches!(source.format, DotnetSource::Csharp)
                && source
                    .unit
                    .globals
                    .iter()
                    .any(|global| interesting(&global.using))
            {
                declared_projects.extend(owners.membership(source).projects().map(str::to_owned));
                if let Some(possible) = owners.possible.get(source.path.as_str()) {
                    declared_projects.extend(possible.iter().map(|&(owner, _)| owner.to_owned()));
                }
            }
        }
        for source in self
            .sources
            .iter_mut()
            .filter(|source| source.deferred.is_some())
        {
            let membership = owners.membership(source);
            let mut projects = membership.projects().peekable();
            let fallback = projects.peek().is_none().then_some(None);
            let imports = projects.map(Some).chain(fallback).any(|owner| {
                owner.is_some_and(|owner| declared_projects.contains(owner))
                    || source_build_imports(
                        &self.projects,
                        &self.compile,
                        &self.directory_build,
                        self.directory_build_full,
                        &source.path,
                        owner,
                    )
                    .folders
                    .into_iter()
                    .zip(&build_folders)
                    .any(|(folder, interesting)| {
                        folder.is_some_and(|folder| interesting.contains(folder))
                    })
            });
            if !imports {
                if let Some(mut body) = source.deferred.take() {
                    into.kept -= body.discard();
                }
            }
        }
        let budget = Budget::new(WORK + MAX_DEFERRED as u64 * WORK_PER_BYTE);
        for source in &mut self.sources {
            let Some(mut body) = source.deferred.take() else {
                continue;
            };
            let text = body.unpack(into, source.unit.size(), &budget);
            into.kept -= body.discard();
            let text = match text {
                Ok(text) => text,
                Err(reason) => {
                    into.missed(&source.path, reason);
                    continue;
                }
            };
            let before = self.words.kept;
            match declared(&text, &mut self.words, &budget) {
                Ok(mut unit) => {
                    let kept =
                        self.words.kept - before + unit.size().saturating_sub(source.unit.size());
                    if !into.keep(kept) {
                        into.missed(&source.path, MORE_PLACES);
                        continue;
                    }
                    unit.read_bodies = true;
                    source.unit = unit;
                }
                Err(reason) => into.missed(&source.path, reason),
            }
        }
        self.deferred_bytes = 0;
    }
}

fn basic_project_of<'a>(
    projects: &'a BTreeMap<String, BasicProject>,
    path: &str,
) -> Option<&'a BasicProject> {
    let root = archive_folder(path);
    let mut at = folder(path);
    loop {
        if let Some(project) = projects.get(at) {
            return Some(project);
        }
        if at == root {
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
            word,
            ..Place::default()
        });
        places.len() as Node - 1
    })
}

fn untold_library(name: &str) -> String {
    format!("uses {name}, and what that does is not told from source yet")
}

impl<'a> Follower<'a> {
    fn keep_usings(
        &self,
        into: Option<&mut Cryptography>,
        path: &str,
        usings: &mut Vec<&'a Using>,
        count: usize,
        imports: impl IntoIterator<Item = &'a Using>,
    ) -> bool {
        let Some(into) = into else {
            // A conditional lookup uses a temporary declaration scope only.
            if self.budget.spend(count * size_of::<&Using>()).is_none() {
                return false;
            }
            usings.extend(imports);
            return true;
        };
        let needs = usings.len() + count;
        let before = usings.capacity();
        if needs > before {
            let bytes = |capacity| (capacity - before) * size_of::<&Using>();
            let grown = needs.max(before * 2);
            let capacity = if into.has_room(bytes(grown)) {
                grown
            } else {
                needs
            };
            if !into.has_room(bytes(capacity))
                || usings.try_reserve_exact(capacity - usings.len()).is_err()
            {
                into.missed(path, MORE_PLACES);
                return false;
            }
            let retained = bytes(usings.capacity());
            if !into.has_room(retained) {
                *usings = Vec::new();
                into.kept -= before * size_of::<&Using>();
                into.missed(path, MORE_PLACES);
                return false;
            }
            into.kept += retained;
        }
        usings.extend(imports);
        true
    }

    fn new(
        files: &'a [&'a Source],
        words: &'a Words,
        imports: SourceImports<'a>,
        platform: &'a PlatformNames,
        budget: Rc<Budget>,
        constant_readers: Option<&'a RefCell<BTreeMap<(usize, usize), u32>>>,
    ) -> Self {
        Self {
            files,
            words,
            places: platform.places.clone(),
            below: platform.below.clone(),
            nodes: Vec::new(),
            usings: Vec::new(),
            read_bodies: Vec::new(),
            imported: BTreeMap::new(),
            bound: RefCell::default(),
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
            imports,
            platform,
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
            has_bcrypt: Cell::new(false),
            open_bcrypt: Cell::new(false),
            basic_unbound: Cell::new(false),
        }
    }

    fn usings(&self, file: usize, at: u32) -> impl Iterator<Item = (&'a [Word], &'a Using)> + '_ {
        self.unit(file)
            .scoped_usings
            .iter()
            .rev()
            .map(move |import| {
                (
                    import.scope.contains(&at),
                    import.namespace.as_slice(),
                    &import.using,
                )
            })
            .chain(
                self.usings[file]
                    .iter()
                    .map(|&using| (true, &[][..], using)),
            )
            .scan((), |_, (in_scope, namespace, using)| {
                self.budget.spend(8)?;
                Some(in_scope.then_some((namespace, using)))
            })
            .flatten()
    }

    /// An import names a dependency even when no call to it could be bound.
    fn libraries(
        &self,
        into: &mut Cryptography,
        file: usize,
    ) -> BTreeMap<&'static str, LibraryImport> {
        let source = &self.files[file];
        let mut imported: BTreeMap<_, LibraryImport> = BTreeMap::new();
        let scoped = source
            .unit
            .scoped_usings
            .iter()
            .map(|import| (import.namespace.as_slice(), &import.using));
        for (namespace, using) in self.usings[file]
            .iter()
            .map(|&using| (&[][..], using))
            .chain(scoped)
        {
            if self.budget.spend(4).is_none() {
                break;
            }
            let path = match using {
                Using::Space(written) | Using::Basic(written) => {
                    let Some(name) = self.path_name(&written.path) else {
                        continue;
                    };
                    if let Some(library) = libraries::catalog(&name) {
                        let local = !matches!(written.root, Root::External(_))
                            && self
                                .import_target(file, namespace, written, 1)
                                .is_some_and(|(node, _)| self.places[node as usize].local);
                        imported.entry(library).or_default().needs_use |= !local;
                        continue;
                    }
                    if !libraries::unlisted(&name)
                        || self.space(ROOT, &written.path).flatten().is_some()
                    {
                        continue;
                    }
                    name
                }
                Using::Static(written) | Using::Alias(_, written) => {
                    let Some(name) = self.external_path(&written.path, false) else {
                        continue;
                    };
                    let target = self
                        .import_target(file, namespace, written, 1)
                        .map(|(node, _)| node);
                    if let Some(library) = libraries::catalog(&name) {
                        if target.is_none_or(|node| {
                            self.own(&self.type_of(node)).is_none() || !self.is_type(node)
                        }) {
                            let is_static = matches!(using, Using::Static(_));
                            let import = imported.entry(library).or_default();
                            import.is_static |= is_static;
                            import.needs_use = true;
                        }
                        continue;
                    }
                    if target.is_some() {
                        continue;
                    }
                    name
                }
            };
            into.missed(&source.path, libraries::reason(&path));
        }
        imported
    }

    fn path_name(&self, path: &[Word]) -> Option<String> {
        let mut name = String::new();
        for word in path {
            let part = self.words.text(*word);
            self.budget.spend(4 + part.len())?;
            if name.len() + part.len() >= 1 << 10 {
                self.is_deep.set(true);
                return None;
            }
            if !name.is_empty() {
                name.push('.');
            }
            name.push_str(part);
        }
        (!name.is_empty()).then_some(name)
    }

    /// A fully qualified name can name an external type under a local namespace.
    fn external_path(&self, path: &[Word], inferred: bool) -> Option<String> {
        let name = self.path_name(path)?;
        let known = libraries::known(&name);
        (known || (!inferred || path.len() >= 3) && libraries::unlisted(&name)).then_some(name)
    }

    fn path_to(&self, mut node: Node) -> Option<Vec<Word>> {
        let mut path = Vec::new();
        while node != ROOT {
            self.budget.spend(4)?;
            if path.len() == MAX_LINE {
                self.is_deep.set(true);
                return None;
            }
            let place = &self.places[node as usize];
            path.push(place.word);
            node = place.up;
        }
        path.reverse();
        Some(path)
    }

    fn unresolved(&self, file: usize, path: &[Word], root: Root, at: u32) -> Option<Rc<str>> {
        let [word] = path else {
            return self.external_path(path, false).map(Rc::from);
        };
        if root != Root::Relative {
            return None;
        }
        let written = self.alias_target(file, *word, at)?;
        self.external_path(&written.path, false).map(Rc::from)
    }

    fn bind(&self, of: &Type) {
        if self.imported.is_empty() || self.budget.spend(4).is_none() {
            return;
        }
        if let Is::Known(known) = of.is {
            self.bind_owner(known);
        }
        for argument in of.arguments.iter() {
            self.bind(argument);
        }
    }

    fn bind_owner(&self, known: usize) {
        if let Some(library) = libraries::catalog(&API.types[known].path) {
            self.bound.borrow_mut().insert(library);
        }
    }

    fn path(&self, name: &str) -> Option<Vec<Word>> {
        name.split('.').map(|part| self.words.find(part)).collect()
    }

    /// Say that a file names BCrypt.Net when its uses cannot all be resolved.
    fn bcrypt(&self, into: &mut Cryptography, file: usize) {
        if self.has_bcrypt.get() && !self.open_bcrypt.get() {
            return;
        }
        for library in BCRYPT {
            let Some(path) = self.path(library) else {
                continue;
            };
            let node = path
                .iter()
                .copied()
                .chain(self.words.find("BCrypt"))
                .try_fold(ROOT, |node, word| self.below.get(&(node, word)).copied());
            let is_own = node.is_some_and(|node| !self.places[node as usize].kinds.is_empty());
            let usings = self.usings[file].iter().copied().chain(
                self.unit(file)
                    .scoped_usings
                    .iter()
                    .map(|import| &import.using),
            );
            if !is_own
                && usings
                    .into_iter()
                    .any(|using| using.path().starts_with(&path))
            {
                into.missed(&self.files[file].path, untold_library(library));
            }
        }
    }

    fn unit(&self, file: usize) -> &'a Unit {
        &self.files[file].unit
    }

    /// Give everything that is declared its place.
    fn declare(&mut self, mut into: Option<&mut Cryptography>) -> bool {
        let SourceImports {
            all,
            imports,
            owners,
            ..
        } = self.imports;
        let mut razor_imports = [BTreeMap::new(), BTreeMap::new()];
        for source in self.files {
            if let Some(razor) = source.razor {
                let name = source.path.rsplit('/').next().unwrap_or_default();
                if name.eq_ignore_ascii_case(razor.imports()) {
                    razor_imports[razor.index()].insert(folder(&source.path), &source.unit.usings);
                }
            }
        }
        for (file, (&source, &owner)) in self.files.iter().zip(owners).enumerate() {
            let unit = &source.unit;
            self.budget.begin(unit.size());
            if self
                .budget
                .spend(1 + unit.fields.len() + unit.methods.len())
                .is_none()
            {
                return false;
            }
            let mut usings = Vec::new();
            self.keep_usings(
                into.as_deref_mut(),
                &source.path,
                &mut usings,
                unit.usings.len(),
                &unit.usings,
            );
            if source.basic {
                if let Some(project) = basic_project_of(&all.basic_projects, &source.path) {
                    if self.budget.spend(project.imports.len() * 8).is_some() {
                        self.keep_usings(
                            into.as_deref_mut(),
                            &source.path,
                            &mut usings,
                            project.imports.len(),
                            &project.imports,
                        );
                    }
                }
            }
            let mut read_bodies = unit.read_bodies;
            let project =
                owner.and_then(|owner| all.compile.get(owner).map(|items| (owner, items)));
            let build = source_build_imports(
                &all.projects,
                &all.compile,
                &all.directory_build,
                all.directory_build_full,
                &source.path,
                owner,
            );
            if matches!(source.format, DotnetSource::Csharp | DotnetSource::Razor) && !source.basic
            {
                if project.is_none() && build.membership_unsure {
                    if let Some(into) = &mut into {
                        into.missed(&source.path, PROJECT_MEMBERSHIP);
                    }
                }
                if build.imports_unsure
                    || project.is_some_and(|(_, project)| project.imports_unsure)
                {
                    if let Some(into) = &mut into {
                        into.missed(&source.path, PROJECT_IMPORTS);
                    }
                }
                if let Some(reason) = imports
                    .limited
                    .or_else(|| project.and_then(|(_, project)| project.import_limit.get()))
                {
                    if let Some(into) = &mut into {
                        into.missed(&source.path, reason);
                    }
                }
                if let Some(globals) = owner.and_then(|owner| imports.declared.get(owner)) {
                    let count = globals.known.len() + globals.unresolved.len();
                    if globals.unsure {
                        if let Some(into) = &mut into {
                            into.missed(&source.path, PROJECT_MEMBERSHIP);
                        }
                    }
                    if self.budget.spend(count).is_some() {
                        let scoped = globals.known.iter().copied().chain(&globals.unresolved);
                        read_bodies |= count != 0
                            && self.keep_usings(
                                into.as_deref_mut(),
                                &source.path,
                                &mut usings,
                                count,
                                scoped,
                            );
                    } else {
                        if let Some(into) = &mut into {
                            into.missed(&source.path, SPENT);
                        }
                    }
                }
            }
            let mut at = import_folder(&source.path, owner, &all.projects);
            let root = archive_folder(&source.path);
            loop {
                let all = imports.shared.get(at).map_or(&[][..], Vec::as_slice);
                let razor = source
                    .razor
                    .and_then(|razor| razor_imports[razor.index()].get(at))
                    .map_or(&[][..], |imports| imports.as_slice());
                if self.budget.spend(8 + all.len() + razor.len()).is_none() {
                    let Some(into) = &mut into else {
                        return false;
                    };
                    into.missed(&source.path, SPENT);
                    break;
                }
                let includes_project = owner == Some(at);
                let shared = all
                    .iter()
                    .filter_map(|import| {
                        (if import.from_project {
                            includes_project
                        } else {
                            import
                                .directory_build
                                .is_some_and(|kind| build.folders[kind as usize] == Some(at))
                        })
                        .then_some(&import.using)
                    })
                    .chain(razor);
                let count = shared.clone().count();
                read_bodies |= count != 0
                    && self.keep_usings(
                        into.as_deref_mut(),
                        &source.path,
                        &mut usings,
                        count,
                        shared,
                    );
                if at == root {
                    break;
                }
                at = folder(at);
            }
            self.usings.push(usings);
            self.read_bodies.push(read_bodies);
            let mut nodes = Vec::new();
            for (number, kind) in unit.kinds.iter().enumerate() {
                let mut node = ROOT;
                if self.budget.spend(kind.path.len() * 4).is_none() {
                    return false;
                }
                for word in &kind.path {
                    node = place(&mut self.places, &mut self.below, node, *word);
                    self.places[node as usize].namespace = true;
                    self.places[node as usize].local = true;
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
            Some(known) if !API.types[known].library || place.kinds.is_empty() => {
                Type::of(Is::Known(known))
            }
            _ => Type::of(Is::Own(node)),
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
        offset: u32,
    ) -> Option<(Node, Option<Word>)> {
        self.budget.spend(8)?;
        let scoped = !self.files[file].basic && !self.unit(file).scoped_usings.is_empty();
        let mut at = node;
        let mut catalog = None;
        loop {
            if let Some(found) = self.below(at, name, count) {
                if self.is_type(found) || self.places[found as usize].namespace {
                    return Some((found, None));
                }
                catalog.get_or_insert(found);
            }
            if !self.places[at as usize].kinds.is_empty() && depth == 0 {
                for above in self.line(at).iter() {
                    self.budget.spend(4)?;
                    if let Is::Own(above) = above.is {
                        if let Some(found) = self.below(above, name, count) {
                            return Some((found, None));
                        }
                    }
                }
            }
            if at == ROOT {
                break;
            }
            if scoped && depth < 4 && self.places[at as usize].kinds.is_empty() {
                let scope = self.path_to(at)?;
                let mut found = None;
                let mut ambiguous = false;
                for (namespace, using) in self.usings(file, offset) {
                    if namespace != scope.as_slice() {
                        continue;
                    }
                    if let Using::Alias(alias, written) = using {
                        if *alias == name {
                            return self.walk_binding(file, at, written, depth + 1);
                        }
                    }
                    if depth == 0 {
                        if let Some(target) =
                            self.imported_type(file, at, using, name, count, depth)
                        {
                            ambiguous |= found.is_some_and(|previous| previous != target);
                            found = Some(target);
                        }
                    }
                }
                if ambiguous {
                    return None;
                }
                if found.is_some() {
                    return found;
                }
            }
            self.budget.spend(4)?;
            at = self.places[at as usize].up;
        }
        if depth < 4 {
            for &using in &self.usings[file] {
                self.budget.spend(8)?;
                if let Using::Alias(alias, written) = using {
                    if *alias == name {
                        return self.walk_binding(file, ROOT, written, depth + 1);
                    }
                }
            }
        }
        if let Some(namespace) = catalog {
            let path = self.path_to(namespace)?;
            let imported = self.usings(file, offset).any(|(_, using)| {
                let written = match using {
                    Using::Space(written)
                    | Using::Basic(written)
                    | Using::Static(written)
                    | Using::Alias(_, written) => written,
                };
                !matches!(written.root, Root::External(_)) && written.path.starts_with(&path)
            });
            if imported {
                return Some((namespace, None));
            }
        }
        for (namespace, using) in self.usings(file, offset) {
            if scoped && !namespace.is_empty() {
                continue;
            }
            let found = if let Using::Basic(written) = using {
                self.space(node, &written.path)?
                    .and_then(|space| self.below(space, name, count))
                    .filter(|found| self.files[file].basic || self.is_type(*found))
                    .map(|node| (node, None))
            } else {
                self.space(ROOT, namespace)
                    .flatten()
                    .and_then(|owner| self.imported_type(file, owner, using, name, count, depth))
            };
            if found.is_some() {
                return found;
            }
        }
        catalog.map(|node| (node, None))
    }

    fn imported_type(
        &self,
        file: usize,
        scope: Node,
        using: &Using,
        name: Word,
        count: usize,
        depth: usize,
    ) -> Option<(Node, Option<Word>)> {
        let (written, is_static) = match using {
            Using::Space(written) if depth == 0 => (written, false),
            Using::Static(written) if depth < 4 => (written, true),
            _ => return None,
        };
        let (owner, reference) = self.walk_binding(file, scope, written, depth + 1)?;
        if is_static != self.is_type(owner) {
            return None;
        }
        let node = self.below(owner, name, count)?;
        (self.is_type(node) && (reference.is_none() || self.in_reference(node)))
            .then_some((node, reference))
    }

    fn in_reference(&self, node: Node) -> bool {
        self.places[node as usize].kinds.is_empty()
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
        self.walk_binding(file, node, written, depth)
            .map(|(node, _)| node)
    }

    fn import_target(
        &self,
        file: usize,
        namespace: &[Word],
        written: &Written,
        depth: usize,
    ) -> Option<(Node, Option<Word>)> {
        let node = self.space(ROOT, namespace)??;
        self.walk_binding(file, node, written, depth)
    }

    fn walk_binding(
        &self,
        file: usize,
        node: Node,
        written: &Written,
        depth: usize,
    ) -> Option<(Node, Option<Word>)> {
        let (first, rest) = written.path.split_first()?;
        let count = |at: usize| match at + 1 == written.path.len() {
            true => written.arguments.len(),
            false => 0,
        };
        if written.root != Root::Relative {
            let reference = match written.root {
                Root::External(word) => Some(word),
                _ => None,
            };
            let found = self.below(ROOT, *first, count(0))?;
            return Some((
                self.path_after(found, rest, count, reference.is_some())?,
                reference,
            ));
        }
        let found = self
            .find(file, node, *first, count(0), depth, written.at)
            .and_then(|(found, reference)| {
                Some((
                    self.path_after(found, rest, count, reference.is_some())?,
                    reference,
                ))
            });
        if found.is_some() || !self.files[file].basic || rest.is_empty() {
            return found;
        }
        for (_, using) in self.usings(file, written.at) {
            let Using::Basic(import) = using else {
                continue;
            };
            let Some(namespace) = self.space(node, &import.path)? else {
                continue;
            };
            if let Some(found) = self
                .below(namespace, *first, count(0))
                .and_then(|found| self.path_after(found, rest, count, false))
            {
                return Some((found, None));
            }
        }
        None
    }

    fn path_after(
        &self,
        mut found: Node,
        rest: &[Word],
        count: impl Fn(usize) -> usize,
        external: bool,
    ) -> Option<Node> {
        if external && !self.in_reference(found) {
            return None;
        }
        for (at, word) in (1..).zip(rest) {
            self.budget.spend(4)?;
            found = self.below(found, *word, count(at))?;
            if external && !self.in_reference(found) {
                return None;
            }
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
                    1 if written.root == Root::Relative => self.alias(file, *last, written.at),
                    _ => *last,
                }))
            }
        };
        if found.is_none() && !is_built_in(*last) {
            out.external = self.unresolved(file, &written.path, written.root, written.at);
            let root = match (written.root, written.path.first()) {
                (Root::Relative, Some(name)) => self
                    .alias_target(file, *name, written.at)
                    .map_or(Root::Relative, |alias| alias.root),
                (root, _) => root,
            };
            if let Root::External(reference) = root {
                out.reference = Some(reference);
            }
        }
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
    fn alias_target(&self, file: usize, name: Word, at: u32) -> Option<&'a Written> {
        self.usings(file, at).find_map(|(_, using)| match using {
            Using::Alias(alias, written) if *alias == name => Some(written),
            _ => None,
        })
    }

    fn alias(&self, file: usize, name: Word, at: u32) -> Word {
        self.alias_target(file, name, at)
            .and_then(|written| written.path.last().copied())
            .unwrap_or(name)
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
        self.imports
            .basic_variants
            .binary_search_by_key(&file, |(file, _)| *file)
            .ok()
            .map_or(&[], |index| self.imports.basic_variants[index].1.as_slice())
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
            constant_number: value.constant_number,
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

    fn constant_stays(&self, field: At) -> Option<BindingCheck> {
        if let Some(&stays) = self.invariant_constants.borrow().get(&field) {
            return stays;
        }
        let stays = self.invariant_constant(field, 0);
        if !self.budget.is_spent() {
            self.invariant_constants.borrow_mut().insert(field, stays);
        }
        stays
    }

    fn inherited_constant_stays(&self, node: Node, name: Word, field: At) -> Option<BindingCheck> {
        if let Some(&stays) = self.inherited_constants.borrow().get(&(node, field)) {
            return stays;
        }
        let stays = self.constant_stays(field).and_then(|value| {
            let &(file, kind) = self.places[node as usize].kinds.first()?;
            let path = &self.unit(file).kinds[kind].path;
            let binding = self.same_binding_in_variants(field, |variant| {
                variant.field(variant.path_after(ROOT, path, |_| 0, false)?, name)
            })?;
            Some(value.max(binding))
        });
        if !self.budget.is_spent() {
            self.inherited_constants
                .borrow_mut()
                .insert((node, field), stays);
        }
        stays
    }

    fn invariant_constant(&self, (file, member): At, depth: usize) -> Option<BindingCheck> {
        if depth >= MAX_CONSTANTS {
            return None;
        }
        let unit = self.unit(file);
        let field = &unit.fields[member];
        let span = field.constant?;
        let owner = &unit.kinds[field.kind as usize];
        if !matches!(field.of.path.as_slice(), [word] if is_built_in(*word))
            || field.of.arrays != 0
            || !field.of.arguments.is_empty()
        {
            return None;
        }
        let tokens = || constant_tokens(unit, span);
        for source in
            std::iter::once(self.imports.primary_sources[file]).chain(self.variants_of(file))
        {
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
        let mut check = BindingCheck::Complete;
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
                    let mut count = 1;
                    while matches!(tokens.peek(), Some((_, What::Sign(b'.' | SCOPE)))) {
                        if count == MAX_LINE {
                            return None;
                        }
                        tokens.next();
                        let (position, What::Name(_)) = tokens.next()? else {
                            return None;
                        };
                        count += 1;
                        last = position;
                    }
                    if matches!(tokens.peek(), Some((_, What::Sign(b'(')))) {
                        return None;
                    }
                    let (dependency, binding) =
                        self.constant_dependency((file, member), (at - span.0, last + 1 - span.0))?;
                    check = check
                        .max(binding)
                        .max(self.invariant_constant(dependency, depth + 1)?);
                }
                _ => return None,
            }
        }
        Some(check)
    }

    fn constant_dependency(&self, initializer: At, reference: Span) -> Option<(At, BindingCheck)> {
        let (path, field_name) = self.field_name(initializer);
        let field = self.reference_field(initializer, reference)?;
        let check = self.same_binding_in_variants(field, |variant| {
            let scope = variant.path_after(ROOT, path, |_| 0, false)?;
            let origin = *variant.fields.get(&(scope, field_name))?;
            if origin.0 != initializer.0 {
                return None;
            }
            variant.reference_field(origin, reference)
        })?;
        Some((field, check))
    }

    fn reference_field(&self, (file, member): At, reference: Span) -> Option<At> {
        let field = &self.unit(file).fields[member];
        let (start, end) = field.constant?;
        let stop = start.checked_add(reference.1)?;
        if stop > end {
            return None;
        }
        let mut walker = Walker::new(self, file, field.kind, (start + reference.0, stop));
        walker.qualifying = true;
        walker.expression(None);
        (walker.at == stop as usize)
            .then_some(walker.binding)
            .flatten()
    }

    fn field_name(&self, (file, member): At) -> (&[Word], Word) {
        let unit = self.unit(file);
        let field = &unit.fields[member];
        (&unit.kinds[field.kind as usize].path, field.name)
    }

    fn same_binding_in_variants(
        &self,
        field: At,
        lookup: impl Fn(&Follower<'_>) -> Option<At>,
    ) -> Option<BindingCheck> {
        let mut variations = Vec::new();
        let mut count: usize = 1;
        for (file, alternatives) in self.imports.basic_variants {
            let mut choices = vec![self.files[*file]];
            for source in std::iter::once(self.imports.primary_sources[*file]).chain(alternatives) {
                if source.unit.left_out.is_some() {
                    return None;
                }
                if choices.iter().any(|&choice| std::ptr::eq(source, choice)) {
                    continue;
                }
                let mut different = true;
                for choice in &choices {
                    self.budget
                        .spend(choice.unit.size().saturating_add(source.unit.size()))?;
                    if !different_lookup_inputs(&choice.unit, &source.unit) {
                        different = false;
                        break;
                    }
                }
                if different {
                    choices.push(source);
                }
            }
            if choices.len() > 1 {
                if choices.len() > MAX_LOOKUP_VARIANTS / count {
                    return Some(BindingCheck::Limited);
                }
                count *= choices.len();
                variations.push((*file, choices));
            }
        }
        if count == 1 {
            return Some(BindingCheck::Complete);
        }

        let mut sources = self.files.to_vec();
        // Replay declaration lookup in the other distinct source configurations.
        for mut version in 1..count {
            for (file, choices) in &variations {
                sources[*file] = choices[version % choices.len()];
                version /= choices.len();
            }
            self.same_binding(&sources, field, &lookup)?;
        }
        Some(BindingCheck::Complete)
    }

    fn same_binding(
        &self,
        sources: &[&Source],
        field: At,
        lookup: impl Fn(&Follower<'_>) -> Option<At>,
    ) -> Option<()> {
        self.budget
            .spend(sources.len() + self.platform.places.len())?;
        let allowance = self.budget.of_file();
        let mut alternate = Follower::new(
            sources,
            self.words,
            self.imports,
            self.platform,
            Rc::new(Budget::of(allowance)),
            None,
        );
        let same = if alternate.declare(None) && !alternate.budget.is_spent() {
            alternate.budget.begin(0);
            lookup(&alternate).is_some_and(|found| {
                found.0 == field.0 && alternate.field_name(found) == self.field_name(field)
            })
        } else {
            false
        };
        self.budget
            .spend(allowance - alternate.budget.left() as usize)?;
        (same && !alternate.budget.is_spent()).then_some(())
    }

    /// Which methods make one kind of cipher and give it back.
    fn ciphers(&mut self, _: &mut Cryptography, file: usize) {
        if !self.read_bodies[file] {
            return;
        }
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
                settings: [],
            };
            settings::started(into, &budget, place, Some((*start).clone()));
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
        self.has_bcrypt.set(false);
        self.open_bcrypt.set(false);
        self.bound.get_mut().clear();
        self.imported = self.libraries(into, file);
        let unit = self.unit(file);
        if self.read_bodies[file] && !self.imported.is_empty() {
            for field in &unit.fields {
                self.bind(&self.resolve(file, self.nodes[file][field.kind as usize], &field.of));
            }
            for method in &unit.methods {
                let node = self.nodes[file][method.kind as usize];
                for written in method.takes.iter().chain([&method.gives]) {
                    self.bind(&self.resolve(file, node, written));
                }
            }
        }
        let mut gaps = libraries::Gaps::default();
        self.read_uses(into, file, &mut gaps);
        for (&library, import) in &self.imported {
            if import.needs_use && !self.bound.borrow().contains(library) {
                gaps.add(library, || libraries::reason(library));
            }
        }
        gaps.report(into, &self.files[file].path);
        self.imported.clear();
        self.bcrypt(into, file);
    }

    fn read_uses(&mut self, into: &mut Cryptography, file: usize, gaps: &mut libraries::Gaps) {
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
        let alias = |using: &'a Using| match using {
            Using::Alias(name, of) => Some((*name, of)),
            _ => None,
        };
        let names = checks::Names::new(
            self.words,
            self.usings[file].iter().copied().filter_map(alias),
        );
        self.hashed.borrow_mut().clear();
        self.inner.borrow_mut().clear();
        for body in unit.bodies.iter().filter(|_| self.read_bodies[file]) {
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
                library_gaps: gaps,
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
            let scoped = (!unit.scoped_usings.is_empty()).then(|| {
                checks::Names::new(
                    self.words,
                    self.usings(file, body.code.0)
                        .filter_map(|(_, using)| alias(using)),
                )
            });
            let unchecked = checks::written(
                scoped.as_ref().unwrap_or(&names),
                body,
                code,
                self.words,
                &self.budget,
            );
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
                code: (kind.at as u32, kind.at as u32),
                is_value: false,
                field: None,
                makes: Some(Made::Plain),
            };
            let mut reader = Reader {
                into,
                library_gaps: gaps,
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
            let mut walker = Walker::new(self, file, number, body.code);
            walker.reader = Some(&mut reader);
            walker.body(&body);
        }
    }
}

/// What a call is given.
#[derive(Default)]
struct Given {
    values: Vec<Value>,
    method_group: bool,
    /// Those that are lists, of which all is given: `[..words]`.
    spread: Vec<usize>,
    /// Some say which argument they are, and can come in another order.
    named: Vec<(usize, Word)>,
    iterations: Option<usize>,
    work_factor: Option<usize>,
    enhanced_entropy: Option<usize>,
    prf: Option<usize>,
}

impl Given {
    fn ssl_protocols(&self, words: &Words, method: &str, overload: &Overload) -> Option<i32> {
        if overload.takes.get(2) != Some(&"System.Security.Authentication.SslProtocols")
            || self.values.len() != 4
        {
            return None;
        }
        let mut parameter_names = [
            "targetHost",
            "clientCertificates",
            "enabledSslProtocols",
            "checkCertificateRevocation",
        ];
        if method.starts_with("AuthenticateAsServer") {
            parameter_names[0] = "serverCertificate";
            parameter_names[1] = "clientCertificateRequired";
        }
        let mut named = self.named.iter().peekable();
        let mut bound = [None; 4];
        let mut in_order = true;
        for (index, value) in self.values.iter().enumerate() {
            let position = if let Some((_, name)) = named.next_if(|(at, _)| *at == index) {
                let position = parameter_names
                    .iter()
                    .position(|name_at| *name_at == words.text(*name))?;
                in_order &= position == index;
                position
            } else if in_order {
                index
            } else {
                return None;
            };
            if bound[position].replace(value).is_some() {
                return None;
            }
        }
        let value = bound[2].filter(|value| value.constant_number)?;
        i32::try_from(value.number?).ok()
    }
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
    binding: Option<At>,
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
            binding: None,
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
        let of = self.all.resolve(self.file, self.node, written);
        self.all.bind(&of);
        of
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
            // `class OldBox : Box<DESCryptoServiceProvider>`
            self.names(&line_above[0].arguments, line);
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
        let is_const = self.at > 0 && self.code.is_word(self.at - 1, CONST);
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
                        constant_number: is_const && value.constant_number,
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
        let left = self.operand(wanted);
        let value = self.binary_tail(least, wanted, left);
        self.depth -= 1;
        value
    }

    // Keep temporary values for operators off the stack while reading the
    // first operand, which can itself contain a function and its body.
    #[inline(never)]
    fn binary_tail(&mut self, least: u8, wanted: Option<&Type>, mut left: Value) -> Value {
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
            constant_number: left.constant_number && right.constant_number,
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
        value.constant_number &= sign == b'=';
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
        let mut is_complement = false;
        let mut negated = false;
        let (mut waits, mut is_out, mut is_lent) = (false, false, false);
        loop {
            match self.what() {
                What::Sign(b'-') => is_less = !is_less,
                What::Sign(b'~') => is_complement = !is_complement,
                What::Sign(b'!') => negated = !negated,
                What::Sign(b'+' | b'&' | b'*' | b'^' | STEP | RANGE) => {}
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
        if is_complement {
            value.number = value.number.map(|number| !number);
            value.bits = value.number.map_or(0, |number| number as i32);
        }
        if negated {
            value.number = if value.is_choice && value.of.is == Is::Outside(BOOL) {
                value.number.map(|number| i64::from(number == 0))
            } else {
                None
            };
            value.bits = value.number.unwrap_or_default() as i32;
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
            What::Name(TYPEOF) if self.ahead(1) == What::Sign(b'(') => {
                self.at += 1;
                let close = self.close();
                self.at += 1;
                if let Some((written, end)) = self.written(false) {
                    if end == close {
                        let of = self.resolve(&written);
                        if self.all.known(&of).is_some_and(|known| {
                            let ty = &API.types[known];
                            super::bcrypt_type(ty.space, ty.name)
                        }) {
                            self.bcrypt_reference();
                        }
                        self.names(&[of], line);
                    }
                }
                self.at = close + 1;
                Value::of(given_back("System.Type"))
            }
            What::Name(SIZEOF | NAMEOF) if self.ahead(1) == What::Sign(b'(') => {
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
            What::Name(_)
                if self.ahead(1) == What::Sign(SCOPE)
                    && self.code.root(self.at) != Root::Relative =>
            {
                let root = self.code.root(self.at);
                self.at += 1;
                Self::root_value(root)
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
        self.external_use(&object, line);
        match of.is {
            Is::Known(known) => {
                self.known(known, ".ctor", &given, line);
            }
            Is::Own(node) => {
                self.names(&of.arguments, line);
                self.own_algorithm(node, line);
            }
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
                let name = self.all.words.text(word);
                if name.eq_ignore_ascii_case("iterations") {
                    given.iterations = Some(given.values.len());
                } else if name.eq_ignore_ascii_case("enhancedEntropy") {
                    given.enhanced_entropy = Some(given.values.len());
                } else if name == "workFactor" {
                    given.work_factor = Some(given.values.len());
                } else if name.eq_ignore_ascii_case("prf") {
                    given.prf = Some(given.values.len());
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

    /// Types that are named for others to make one.
    fn names(&mut self, types: &[Type], line: u32) {
        let Some(reader) = &mut self.reader else {
            return;
        };
        for known in types.iter().filter_map(|of| of.clone().known()) {
            let of = &API.types[known];
            if of.space == CRYPTOGRAPHY {
                reader.place.line = Some(line);
                reader.names(of.name);
            }
        }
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
            self.names(&arguments, line);
            return self.called(name, &arguments, line);
        }
        if let Some(local) = self.locals.get(&name) {
            return Value {
                local: Some(name),
                ..local.clone()
            };
        }
        let basic = self.all.files[self.file].basic;
        if !basic && self.inner.contains_key(&name) {
            return Value::unknown();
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
            if !basic && self.all.methods(node, name).is_some() {
                return Value::unknown();
            }
            node = self.all.places[node as usize].up;
        }
        let count = arguments.len();
        if self.is(b'.') {
            let root = self.code.root(self.at.saturating_sub(1));
            if root != Root::Relative {
                return Self::root_value(root);
            }
        }
        if self.all.files[self.file].basic && self.is(b'.') {
            if let Some(value) = self.basic_qualified(name) {
                return value;
            }
        }
        let at = self.at as u32;
        if let Some((found, reference)) = self.all.find(self.file, self.node, name, count, 0, at) {
            let mut value = self.at_node(found);
            value.of.reference = reference;
            return value;
        }
        for (namespace, using) in self.all.usings(self.file, at) {
            let (Using::Static(written) | Using::Basic(written)) = using else {
                continue;
            };
            let node = self.all.space(ROOT, namespace).flatten().unwrap_or(ROOT);
            let of = self.all.resolve(self.file, node, written);
            let has = match of.is {
                Is::Known(known) => {
                    self.has(known, name)
                        || !basic
                            && API.types[known]
                                .members
                                .contains_key(self.all.words.text(name))
                }
                Is::Own(node) => {
                    self.all.field(node, name).is_some()
                        || !basic && self.all.methods.contains_key(&(node, name))
                }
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
        let mut of = Type::of(Is::Outside(self.all.alias(self.file, name, at)));
        of.external = self.all.unresolved(self.file, &[name], Root::Relative, at);
        if let Some(Written {
            root: Root::External(reference),
            ..
        }) = self.all.alias_target(self.file, name, at)
        {
            of.reference = Some(*reference);
        }
        let qualified = if self.is(b'.') || self.is(SCOPE) {
            vec![name]
        } else {
            Vec::new()
        };
        Value {
            // A type that isn't known, or a name of the namespace it is in.
            is_type: true,
            qualified,
            ..Value::of(of)
        }
    }

    fn root_value(root: Root) -> Value {
        let mut of = Type::unknown();
        if let Root::External(reference) = root {
            of.reference = Some(reference);
        }
        Value {
            space: Some(ROOT),
            ..Value::of(of)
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
            true => {
                let of = self.all.type_of(node);
                self.all.bind(&of);
                Value {
                    is_type: true,
                    // It can have others in it.
                    space: Some(node),
                    ..Value::of(of)
                }
            }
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
        let membership = self.all.imports.basic_membership;
        provider == self.file
            || (membership[provider].is_some()
                && membership[self.file].is_some()
                && !same_project(membership[provider], membership[self.file]))
            || self.all.files[self.file]
                .configuration
                .agrees(self.all.files[provider].configuration)
    }

    fn unresolved_binding(&self, line: u32) {
        self.note_binding(line, false);
    }

    fn note_binding(&self, line: u32, limited: bool) {
        self.all
            .conditional_reads
            .borrow_mut()
            .entry((self.file, limited))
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
        if found && !agrees {
            match self.all.inherited_constant_stays(node, name, field) {
                Some(BindingCheck::Complete) => return true,
                Some(BindingCheck::Limited) => {
                    self.note_binding(line, true);
                    return false;
                }
                None => {}
            }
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
            if self.at == self.end {
                self.binding = Some(field);
            }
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
        if !agrees {
            match self.all.constant_stays(field) {
                Some(BindingCheck::Complete) => {}
                Some(BindingCheck::Limited) => {
                    self.note_binding(line, true);
                    return Value::unknown();
                }
                None => {
                    self.unresolved_binding(line);
                    self.reads_value(field.0, line);
                    return Value::unknown();
                }
            }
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

    fn bcrypt_reference(&mut self) {
        if let Some(reader) = &mut self.reader {
            self.all.open_bcrypt.set(true);
            reader.into.missed(
                &reader.place.location,
                ".NET has a BCrypt reference whose use is not known",
            );
        }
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
        for (namespace, using) in self.all.usings(self.file, self.at as u32) {
            let (Using::Static(written) | Using::Basic(written)) = using else {
                continue;
            };
            let node = self.all.space(ROOT, namespace).flatten().unwrap_or(ROOT);
            let of = self.all.resolve(self.file, node, written);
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
        self.unresolved_imports(true);
        let given = self.arguments(&[]);
        self.unread_option_arguments(&given);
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
    fn member(&mut self, mut value: Value, name: Word, line: u32) -> Value {
        let mut types = Vec::new();
        if self.is(b'<') {
            if let Some((all, end)) = self.types() {
                (types, self.at) = (all, end);
            }
        }
        let is_call = self.is(b'(');
        if is_call
            && !value.is_type
            && value.space.is_some()
            && self.all.words.text(name) == "HashPassword"
            && value.space
                == self
                    .all
                    .words
                    .find("BCrypt")
                    .and_then(|word| self.all.below(ROOT, word, 0))
        {
            if let Some(reader) = &mut self.reader {
                reader.into.missed(
                    &reader.place.location,
                    "calls BCrypt.HashPassword with an unresolved receiver type",
                );
            }
        }
        if let Some(space) = value.space.filter(|_| !is_call) {
            let reference = value.of.reference;
            if let Some(node) = self
                .all
                .below(space, name, types.len())
                .filter(|&node| reference.is_none() || self.all.in_reference(node))
            {
                let mut child = self.at_node(node);
                child.of.reference = reference;
                return child;
            }
            if !value.is_type || reference.is_some() {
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
                let mut qualified = self.all.path_to(space).unwrap_or_default();
                qualified.push(name);
                if reference.is_some() {
                    let mut of = Type::unknown();
                    of.reference = reference;
                    return Value {
                        qualified,
                        ..Value::of(of)
                    };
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
                    false => Value {
                        qualified,
                        ..Value::unknown()
                    },
                };
            }
        }
        if !is_call {
            if !value.qualified.is_empty() && (self.is(b'.') || self.is(SCOPE)) {
                if value.qualified.len() == MAX_LINE {
                    self.all.is_deep.set(true);
                    return Value::unknown();
                }
                value.qualified.push(name);
                return value;
            }
            return self.member_of(&value, name, line);
        }
        // `Activator.CreateInstance<MD5CryptoServiceProvider>()`
        self.names(&types, line);
        if value.is_type && self.all.own(&value.of).is_some() {
            self.names(&value.of.arguments, line);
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
            self.external_use(on, line);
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
        let ty = &API.types[known];
        if super::bcrypt_type(ty.space, ty.name) {
            self.bcrypt_reference();
            return Value::unknown();
        }
        let line_of = || API.line(known).map(|at| &API.types[at]);
        if let Some(constant) = line_of().find_map(|of| of.constants.get(text)) {
            return match constant {
                Constant::Number(number) => {
                    if libraries::class(ty.space, ty.name)
                        .is_some_and(|class| libraries::meaning(class, text).is_some())
                    {
                        self.known(known, &format!("get_{text}"), &Given::default(), line);
                    }
                    Value::number(*number, of.clone())
                }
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
        let gets = format!("get_{text}");
        let is_method = line_of().any(|of| of.members.contains_key(text));
        let given = Given {
            method_group: is_method,
            ..Given::default()
        };
        let gives = match is_method {
            // `keys.Select(SHA256.HashData)`
            true => {
                if super::identity_hasher(ty.space, ty.name, text) {
                    if let Some(reader) = &mut self.reader {
                        reader.into.missed(
                            &reader.place.location,
                            ".NET has an Identity method reference whose invocation is not known",
                        );
                    }
                } else {
                    self.known(known, text, &given, line);
                }
                Type::unknown()
            }
            false => self.known(known, &gets, &given, line),
        };
        let owner = &API.types[known];
        if is_type {
            if let Some(number) = libraries::prf_value(owner.space, owner.name, text) {
                return Value::number(number, of.clone());
            }
            if let Some(id) = libraries::signing_constant(owner.space, owner.name, text) {
                return Value {
                    text: self.all.words.find(id),
                    from: From::text(id),
                    ..Value::of(Type::of(Is::Outside(STRING)))
                };
            }
        }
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
        let known = all.known(of);
        if let [options] = types {
            if text == "Configure" {
                let is_identity = all.known(options).is_some_and(|option| {
                    super::identity_type(
                        API.types[option].space,
                        API.types[option].name,
                        b"PasswordHasherOptions",
                    )
                });
                let is_service_collection = known.is_some_and(|known| {
                    let ty = &API.types[known];
                    ty.space == settings::DEPENDENCY_INJECTION && ty.name == "IServiceCollection"
                });
                let has_import = is_identity
                    && is_service_collection
                    && all
                        .path(settings::DEPENDENCY_INJECTION)
                        .is_some_and(|path| {
                            all.usings(self.file, self.at as u32).any(|(_, using)| {
                                matches!(using, Using::Space(_) | Using::Basic(_))
                                    && using.path() == path
                            })
                        });
                if has_import {
                    let mut argument = self.at + 1;
                    if self.code.name(argument).is_some() && self.code.is(argument + 1, b':') {
                        argument += 2;
                    }
                    let inline = match self.code.what(argument) {
                        What::Name(DELEGATE) => true,
                        What::Name(_) => self.code.is(argument + 1, ARROW),
                        What::Sign(b'(') => self.code.is(self.code.close(argument) + 1, ARROW),
                        _ => false,
                    };
                    let mut callback = Type::of(Is::Outside(DELEGATE));
                    callback.arguments = Rc::new([options.clone()]);
                    let given = self
                        .arguments_for(|index| (inline && index == 0).then(|| callback.clone()));
                    if !matches!(given.values.as_slice(), [value] if value.of.is == Is::Outside(DELEGATE))
                    {
                        if let Some(reader) = &mut self.reader {
                            reader.into.missed(
                                &reader.place.location,
                                "calls Configure<PasswordHasherOptions> with configuration the reader cannot follow",
                            );
                        }
                    }
                    return Value::of(of.clone());
                }
                if is_identity
                    && (is_service_collection || matches!(of.is, Is::Unknown | Is::Outside(_)))
                {
                    if let Some(reader) = &mut self.reader {
                        reader.into.missed(
                            &reader.place.location,
                            "calls Configure<PasswordHasherOptions> without a resolved extension method",
                        );
                    }
                }
            }
        }
        if let Some(known) = known {
            let ty = &API.types[known];
            if Self::has_method(known, text) || super::bcrypt_type(ty.space, ty.name) {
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
        let external = self.external_use(on, line);
        if let Some(extends) = API
            .extensions
            .get(text)
            .filter(|_| !external || !on.is_type && of.reference.is_none())
        {
            let given = self.arguments(&[]);
            return Value::of(self.known(*extends, text, &given, line));
        }
        let generic = match (text, types) {
            (
                "GetService" | "GetRequiredService" | "CreateInstance" | "Resolve" | "Cast"
                | "OfType",
                [only],
            ) => Some(only),
            _ => None,
        };
        // A name can also name a class with a member the local's type lacks.
        if let Some(local) = on.local.filter(|_| {
            !(external
                || all.files[self.file].basic && of.is == Is::Outside(OBJECT) && of.arrays == 0)
        }) {
            if let Some(node) = all
                .find(self.file, self.node, local, 0, 0, self.at as u32)
                .map(|(node, _)| node)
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
        if let Some(known) = all
            .known(of)
            .filter(|known| libraries::known(&API.types[*known].path))
        {
            let given = self.arguments(&[]);
            return Value::of(self.known(known, text, &given, line));
        }
        // `keys.Select(key => key.SignData(…))`
        let element = one_of(of);
        let function =
            all.with_arguments(Type::of(Is::Outside(DELEGATE)), [element.clone(), element]);
        let given = self.arguments_for(|_| Some(function.clone()));
        let noted = if external {
            Text::Open
        } else {
            self.noted(on, text, &given, line)
        };
        if let Some(value) = self.outside(on, text, &given, line) {
            return Value {
                from: value.from.told(noted),
                ..value
            };
        }
        self.unread_option_arguments(&given);
        if !external && of.arguments.is_empty() {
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
            _ => generic.cloned().unwrap_or_else(Type::unknown),
        };
        Value {
            from: From::open().told(noted),
            ..Value::of(of)
        }
    }

    fn unread_option_arguments(&mut self, given: &Given) {
        let Some(reader) = &mut self.reader else {
            return;
        };
        if given.values.iter().any(|value| {
            self.all.known(&value.of).is_some_and(|kind| {
                let ty = &API.types[kind];
                super::identity_type(ty.space, ty.name, b"PasswordHasherOptions")
            })
        }) {
            reader.into.missed(
                &reader.place.location,
                "passes Identity password options to a call the reader cannot follow",
            );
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
        if name == "GetType"
            && (on.is_type && kind == "Type"
                || matches!(&on.qualified[..], [system, ty] if self.all.words.text(*system) == "System" && self.all.words.text(*ty) == "Type"))
        {
            let text = given.values.first().and_then(|value| value.text);
            if let (Some(reader), Some(text)) = (&mut self.reader, text) {
                reader.place.line = Some(line);
                reader.reflected(self.all.words.text(text));
            }
        }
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
        if let Some(opens) = addresses::opened_by(kind, name).and_then(|index| all.get(index)) {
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

    fn external_use(&mut self, on: &Value, line: u32) -> bool {
        let Some(reader) = &mut self.reader else {
            return false;
        };
        let path = if on.qualified.is_empty() {
            None
        } else {
            self.all.external_path(&on.qualified, true)
        };
        let path = path.as_deref().or(on.of.external.as_deref());
        let Some(path) = path else {
            if on.of.reference.is_some() {
                reader.into.missed(
                    &reader.place.location,
                    "uses an unresolved assembly reference",
                );
                return true;
            }
            // A simple name could come from a known import or another reference.
            let unknown_type = matches!(on.of.is, Is::Outside(word) if self.all.words.text(word).starts_with(char::is_uppercase));
            if unknown_type || on.space.is_some_and(|node| node != ROOT && !on.is_type) {
                self.unresolved_imports(false);
            }
            return false;
        };
        reader.place.line = Some(line);
        if let Some(library) = libraries::catalog(path) {
            reader.library_gaps.add(library, || libraries::reason(path));
        } else {
            reader
                .into
                .missed(&reader.place.location, libraries::reason(path));
        }
        true
    }

    fn unresolved_imports(&mut self, static_only: bool) {
        if let Some(reader) = &mut self.reader {
            for (&library, import) in &self.all.imported {
                if self.all.budget.spend(4).is_none() {
                    break;
                }
                if !static_only || import.is_static {
                    reader
                        .library_gaps
                        .add(library, || libraries::reason(library));
                }
            }
        }
    }

    /// Uses a member of .NET. Gives the type that it gives back.
    fn known(&mut self, of: usize, name: &str, given: &Given, line: u32) -> Type {
        self.all.bind_owner(of);
        let mut kinds = API
            .line(of)
            .take(if name == ".ctor" { 1 } else { MAX_LINE });
        self.all.budget.spend(16);
        let ty = &API.types[of];
        if self.reader.is_some() {
            if super::bcrypt_type(ty.space, ty.name) {
                self.all.has_bcrypt.set(true);
            }
            if name == "GetType"
                && matches!(&*ty.path, "System.Type" | "System.Reflection.Assembly")
            {
                if let Some(first) = given.values.first() {
                    let text = first
                        .text
                        .filter(|&word| word != LONG)
                        .map(|word| self.all.words.text(word));
                    if &*ty.path == "System.Type" {
                        if let (Some(reader), Some(text)) = (&mut self.reader, text) {
                            reader.place.line = Some(line);
                            reader.reflected(text);
                        }
                    }
                    if text.is_some_and(|text| {
                        let type_name = text.split(',').next().unwrap_or_default().trim();
                        let Some((space, name)) = type_name.rsplit_once('.') else {
                            return false;
                        };
                        super::bcrypt_type(space, name)
                    }) {
                        self.bcrypt_reference();
                    } else if text.is_none() || !given.named.is_empty() {
                        self.all.open_bcrypt.set(true);
                    }
                }
            }
        }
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
        let resolved = best.is_some();
        let Some((at, overload)) = best.or(any) else {
            let ty = &API.types[of];
            if super::bcrypt_type(ty.space, ty.name) {
                if let Some(reader) = &mut self.reader {
                    self.all.open_bcrypt.set(true);
                    let name = short(name);
                    reader.into.missed(
                        &reader.place.location,
                        format!(".NET's BCrypt.{name} is not told yet"),
                    );
                }
            }
            if let Some(library) = libraries::catalog(&API.types[of].path) {
                if let Some(reader) = &mut self.reader {
                    reader.place.line = Some(line);
                    reader
                        .library_gaps
                        .add(library, || libraries::reason(&API.types[of].path));
                }
            }
            return Type::unknown();
        };
        let of = &API.types[at];
        if of.space == CRYPTOGRAPHY && matches!(name, "Create" | ".ctor") {
            self.made.extend(cipher(of.name));
        }
        let third = |named: Option<usize>| {
            let index = named.or_else(|| {
                given
                    .named
                    .first()
                    .is_none_or(|&(at, _)| at > 2)
                    .then_some(2)
            })?;
            given.values.get(index)
        };
        let library_options_known = if libraries::checks_prf(of.space, of.name, name) {
            third(given.prf).is_some_and(|value| {
                matches!(value.number, Some(0..=2))
                    && self.all.known(&value.of).is_some_and(|ty| {
                        let ty = &API.types[ty];
                        libraries::is_prf(ty.space, ty.name)
                    })
            })
        } else {
            matches!(name, "HashPassword" | "Verify")
                && third(given.enhanced_entropy).is_some_and(|value| {
                    value.is_choice && value.number == Some(0) && value.of.is == Is::Outside(BOOL)
                })
        };
        let member = Member {
            namespace: of.space.to_owned(),
            kind: of.name.to_owned(),
            name: name.to_owned(),
            arguments: (!given.method_group).then_some(count),
            ends_with_choice: overload.takes.last() == Some(&"bool"),
            takes_value_type: overload.has_value,
            protocol_argument: None,
            library_options_known,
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
            if of.space.starts_with(super::BOUNCY_CASTLE) {
                crate::crypto::libraries::resolved_type(
                    reader.into,
                    &self.all.budget,
                    &reader.place,
                    &format!("{}.{name}", of.name),
                    &of.path,
                );
            }
            let last = given.values.last();
            let number = last.and_then(|last| i32::try_from(last.number?).ok());
            let text = given.values.iter().rev().find_map(|value| value.text);
            let text = text.map(|text| self.all.words.shared(text));
            let argument_text = last.and_then(|value| value.text);
            let argument_text = argument_text.map(|text| self.all.words.shared(text));
            let bits = last.map_or(0, |last| last.bits);
            let work = if super::bcrypt_password(&member) {
                let signatures = of.members.get(name).map_or(&[][..], Vec::as_slice);
                let work = bcrypt_work(given, signatures);
                if work.is_none() {
                    self.all.open_bcrypt.set(true);
                    reader.unsure(&member, "has an unresolved overload");
                }
                Some(("cost", work.unwrap_or(WorkValue::AtRuntime)))
            } else {
                let iterations = given.iterations.or_else(|| {
                    (given.named.is_empty()).then_some(if name == "set_IterationCount" {
                        0
                    } else if name == ".ctor" || overload.takes.get(2) == Some(&"int") {
                        2
                    } else {
                        3
                    })
                });
                let iterations = iterations
                    .and_then(|at| given.values.get(at))
                    .filter(|value| !value.is_choice)
                    .and_then(|value| value.number)
                    .and_then(int32);
                password_work(&member, iterations, None)
            };
            if super::is_tls_protocol_setting(&member) || super::is_tls_authentication(&member) {
                let mut place = reader.place.clone();
                place.symbol = format!("{}.{name}", of.name);
                let flags = if super::is_tls_protocol_setting(&member) {
                    last.filter(|value| value.constant_number).and(number)
                } else if resolved && count < 4 {
                    Some(0)
                } else if resolved {
                    given.ssl_protocols(self.all.words, name, overload)
                } else {
                    None
                };
                super::tls_protocols(reader.into, place, flags);
            }
            reader.member(
                &member,
                number,
                bits,
                text.as_deref(),
                argument_text.as_deref(),
                work,
            );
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
                super::signature_hash(reader.into, place, digest, &member);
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

fn bcrypt_work(given: &Given, signatures: &[Overload]) -> Option<WorkValue> {
    if !given.spread.is_empty() || given.named.len() != usize::from(given.work_factor.is_some()) {
        return None;
    }
    let mut candidates = signatures.iter().filter_map(|signature| {
        let takes = &signature.takes;
        if takes.len() != given.values.len() {
            return None;
        }
        let factor = takes.iter().position(|&kind| kind == "int");
        let named = match given.work_factor {
            Some(actual) => Some((actual, factor?)),
            None => None,
        };
        let fits = given.values.iter().enumerate().all(|(index, value)| {
            let parameter = match named {
                Some((actual, parameter)) if index == actual => parameter,
                Some((actual, parameter)) => {
                    let position = index - usize::from(index > actual);
                    position + usize::from(position >= parameter)
                }
                None => index,
            };
            fit(takes[parameter], value) >= 0
        });
        fits.then_some(given.work_factor.or(factor))
    });
    let factor = candidates.next()?;
    if candidates.next().is_some() {
        return None;
    }
    if given.values.len() == 1 {
        return Some(WorkValue::Default);
    }
    let value = factor
        .and_then(|at| given.values.get(at))
        .filter(|value| !value.is_choice)
        .and_then(|value| value.number)
        .and_then(int32);
    Some(WorkValue::number(value))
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
