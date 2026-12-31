//! What a shrinker called each class and method (the mapping file of R8 and
//! ProGuard), to say where something is in the names of the source.

use super::{
    connecting, is_dependency_of_apps, library, opened, Cryptography, Evidence, File, Occurrence,
    MORE_PLACES,
};
use crate::Budget;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;

/// A line that is longer is of a method with more parameters than any has.
const MAX_LINE: usize = 4 << 10;

/// Of one name in one class. Large apps have some hundreds.
const MAX_METHODS: usize = 10_000;

#[derive(Default)]
struct Class {
    name: String,
    /// The file of the source, if it isn't called like the class.
    file: Option<String>,
    /// By what they are called now.
    methods: HashMap<String, Vec<Method>>,
}

struct Method {
    name: String,
    /// The first and last line that the program has, and those of the source.
    lines: Option<[(u32, u32); 2]>,
}

/// The path and text of each mapping, by the folder or archive that it is in.
#[derive(Default, serde::Serialize, serde::Deserialize)]
pub(super) struct Mappings(
    #[serde(with = "crate::wire::path_keys")] BTreeMap<String, (String, String)>,
);

impl Mappings {
    pub(super) fn absorb(&mut self, other: Self) -> Option<()> {
        let Self(mappings) = other;
        if mappings.keys().any(|scope| self.0.contains_key(scope)) {
            return None;
        }
        self.0.extend(mappings);
        Some(())
    }
}

/// Whether this is such a file, whatever it is called. Every line of one has the
/// same form, and no other text does.
pub(in crate::crypto) fn is_mapping(bytes: &[u8]) -> bool {
    let mut has_class = false;
    for line in bytes.split(|byte| *byte == b'\n') {
        let is_member = line.starts_with(b" ") || line.starts_with(b"\t");
        let line = line.trim_ascii();
        if line.is_empty() || line.starts_with(b"#") {
            continue;
        }
        let is_class = !is_member && line.ends_with(b":");
        let has_names = line.windows(4).any(|part| part == b" -> ");
        if !has_names || !is_class && !(is_member && has_class) {
            return false;
        }
        has_class = true;
    }
    has_class
}

/// `12:14:void send(java.lang.String):30:32 -> a`
fn method(line: &str) -> Option<(String, Method)> {
    let (before, now) = line.trim().rsplit_once(" -> ")?;
    let (rest, after) = before.split_once('(')?;
    let mut numbers = rest.split(':');
    let what = numbers.next_back()?;
    let numbers: Vec<u32> = numbers.filter_map(|number| number.parse().ok()).collect();
    // One that was taken from another class has that before its name.
    let name = what.rsplit(' ').next()?.to_owned();
    let source = after.split_once("):").map(|(_, lines)| lines);
    let source = source.and_then(|lines| {
        let mut lines = lines.split(':').map(str::parse);
        let first = lines.next()?.ok()?;
        Some((first, lines.next().and_then(Result::ok).unwrap_or(first)))
    });
    let lines = match numbers[..] {
        [first, last] => Some([(first, last), source.unwrap_or((first, last))]),
        _ => None,
    };
    Some((now.to_owned(), Method { name, lines }))
}

/// Where the files are that a mapping is about: beside it, or in the same bundle.
fn scope(path: &str) -> &str {
    match path.rsplit_once("!/") {
        Some((archive, _)) => archive,
        None => path.rsplit_once('/').map_or("", |(folder, _)| folder),
    }
}

/// Only a few of its names are needed, and which is known at the end.
pub(in crate::crypto) fn read(into: &mut Cryptography, file: &File) {
    if into.java.mappings.0.contains_key(scope(file.path)) {
        into.missed(
            file.path,
            "is a second list of shortened names, and not used",
        );
    } else if into.keep(file.bytes.len() + file.path.len()) {
        let text = String::from_utf8_lossy(file.bytes).into_owned();
        if text.lines().any(|line| line.len() >= MAX_LINE) {
            into.missed(file.path, "has names that are too long to be used");
        }
        let known = &mut into.java.mappings.0;
        let entry = (file.path.to_owned(), text);
        known.insert(scope(file.path).to_owned(), entry);
    } else {
        into.missed(file.path, "is too large to be kept");
    }
}

/// `ex.Vault -> a.b:`
fn class(line: &str) -> Option<(&str, &str)> {
    line.trim_end_matches(':').split_once(" -> ")
}

/// `com.example` of `com.example.net.App`.
fn group(class: &str) -> &str {
    let end = class.match_indices('.').nth(1);
    end.map_or(class, |(end, _)| &class[..end])
}

/// `12:14:` of `12:14:void send(java.lang.String):30:32 -> a`.
fn range(line: &str) -> &str {
    let end = line.match_indices(':').nth(1);
    end.map_or("", |(end, _)| &line[..end])
}

fn is_class(line: &str) -> bool {
    !line.starts_with([' ', '\t']) && !line.starts_with('#')
}

/// What the libraries for cryptography in an app were called, and those that connect
/// to somewhere, of all that a mapping says. It is needed before the classes of the
/// app can be understood.
#[derive(Default)]
pub(super) struct Libraries<'a> {
    /// The number that the shrinker gave to this list.
    id: Option<&'a str>,
    /// By what they are called now.
    classes: HashMap<&'a str, &'a str>,
    /// By the class and what they are called now, unless that is several.
    fields: HashMap<(&'a str, &'a str), Option<&'a str>>,
    methods: HashMap<(&'a str, &'a str), Option<&'a str>>,
    /// The classes whose code was put into each class.
    within: HashMap<&'a str, BTreeSet<&'a str>>,
    /// The classes that code was put into that opens an address.
    connects: HashSet<&'a str>,
    /// What opens an address and is a method of another class now, by that class and
    /// what it is called there.
    moved: HashMap<(&'a str, &'a str), (&'a str, &'a str)>,
}

/// About what one entry of these takes.
const ENTRY: usize = 64;

impl<'a> Libraries<'a> {
    /// `None` when that would be too much to keep.
    fn read(into: &mut Cryptography, text: &'a str) -> Option<Self> {
        let mut known = Self::default();
        // The class that the lines are about, and whether it is of a library.
        let mut now = None;
        let connecting: HashSet<String> = connecting().map(|name| name.replace('/', ".")).collect();
        let is_request = |name: &str| {
            name.starts_with("org.apache.") && opened(&name.replace('.', "/"), "<init>").is_some()
        };
        let mut lines = text.lines().peekable();
        while let Some(line) = lines.next() {
            if let Some(id) = line.strip_prefix("# pg_map_id: ") {
                known.id = Some(id.trim());
            }
            if is_class(line) {
                now = class(line).filter(|_| line.len() < MAX_LINE);
                let named = now.filter(|(name, _)| {
                    library(name).is_some() || connecting.contains(*name) || is_request(name)
                });
                if let Some((name, called)) = named {
                    into.keep(ENTRY).then_some(())?;
                    known.classes.insert(called, name);
                }
                now = now.map(|(name, called)| (if named.is_some() { "" } else { name }, called));
                continue;
            }
            let Some((name, called)) = now else { continue };
            let Some((before, member)) = line.trim().rsplit_once(" -> ") else {
                continue;
            };
            if line.len() >= MAX_LINE {
                continue;
            }
            let (before, is_method) = match before.split_once('(') {
                Some((before, _)) => (before, true),
                None => (before, false),
            };
            let of = before.rsplit([' ', ':']).next()?;
            let whole = of.rsplit_once('.').filter(|_| is_method);
            let opener = whole.filter(|(class, method)| {
                (connecting.contains(*class) || is_request(class))
                    && opened(&class.replace('.', "/"), method).is_some()
            });
            if let Some((class, method)) = opener {
                // Of a method that was put into another, the other one is next.
                let within = lines.peek().is_some_and(|next| {
                    let next = next.trim();
                    next.ends_with(&format!(" -> {member}")) && range(next) == range(line.trim())
                });
                if !within && method != "<init>" {
                    into.keep(ENTRY).then_some(())?;
                    known.moved.insert((called, member), (class, method));
                } else if within && !name.is_empty() && group(class) != group(name) {
                    into.keep(ENTRY).then_some(())?;
                    known.connects.insert(called);
                }
            }
            if name.is_empty() {
                into.keep(ENTRY).then_some(())?;
                let members = match is_method {
                    true => &mut known.methods,
                    false => &mut known.fields,
                };
                let known = members.entry((called, member)).or_insert(Some(of));
                *known = known.filter(|known| *known == of);
            } else if let Some((class, _)) = of.rsplit_once('.') {
                if library(class).is_some() {
                    let within = known.within.entry(called).or_default();
                    if !within.contains(class) {
                        into.keep(ENTRY).then_some(())?;
                        within.insert(class);
                    }
                }
            }
        }
        Some(known)
    }

    /// The name of a class in the source, if it is of a library.
    pub(super) fn class(&self, called: &str) -> Option<String> {
        // Nearly all have none.
        if self.classes.is_empty() {
            return None;
        }
        let name = self.classes.get(&*called.replace('/', "."))?;
        Some(name.replace('.', "/"))
    }

    pub(super) fn field(&self, class: &str, called: &str) -> Option<&'a str> {
        *self.fields.get(&(&*class.replace('/', "."), called))?
    }

    pub(super) fn method(&self, class: &str, called: &str) -> Option<&'a str> {
        *self.methods.get(&(&*class.replace('/', "."), called))?
    }

    /// What opens an address, by the class that has it now.
    pub(super) fn moved(&self, class: &str, called: &str) -> Option<(String, &'a str)> {
        if self.moved.is_empty() {
            return None;
        }
        let now = class.replace('/', ".");
        let (class, name) = self.moved.get(&(&*now, called))?;
        Some((class.replace('.', "/"), name))
    }

    /// Whether code of a library that opens an address is in a class now.
    pub(super) fn connects(&self, class: &str) -> bool {
        !self.connects.is_empty() && self.connects.contains(&*class.replace('/', "."))
    }

    /// The classes of libraries whose code is in a class now.
    pub(super) fn within(&self, class: &str) -> Vec<String> {
        let within = self.within.get(&*class.replace('/', "."));
        let within = within.into_iter().flatten();
        within.map(|name| name.replace('.', "/")).collect()
    }
}

/// An Android file, for what a mapping can say of it.
#[derive(Default)]
pub(super) struct About<'a> {
    /// The numbers of the lists that its shrinkers made.
    pub ids: Vec<&'a str>,
    /// Its classes with names of a few letters.
    pub short: Vec<&'a str>,
    /// The names and types of the methods of some of these, if it has no number.
    pub methods: Vec<(&'a str, Vec<(&'a str, &'a str)>)>,
}

/// So many classes tell whose names they are.
pub(super) const SAMPLE: usize = 200;
/// And so many methods.
const ENOUGH: usize = 30;
/// What a mapping says of one class, unless it is no help here.
const MAX_CLASS: usize = 1 << 20;

/// All classes of a mapping, for a file that doesn't say which one it needs.
#[derive(Default)]
struct Names<'a> {
    /// The lines of each, by what it is called now.
    classes: HashMap<&'a str, &'a str>,
    /// How many of them have another name now.
    renamed: usize,
}

impl<'a> Names<'a> {
    /// `None` when that would be too much to keep.
    fn read(into: &mut Cryptography, text: &'a str) -> Option<Self> {
        let mut names = Self::default();
        let mut now = None;
        let (mut at, mut start) = (0, 0);
        for line in text.split_inclusive('\n') {
            let before = at;
            at += line.len();
            let names_of = is_class(line).then(|| class(line.trim_end()));
            let Some(Some((name, called))) = names_of else {
                continue;
            };
            if let Some(last) = now.replace(called) {
                names.classes.insert(last, &text[start..before]);
            }
            start = at;
            if !names.classes.contains_key(called) {
                into.keep(ENTRY).then_some(())?;
                names.renamed += usize::from(name != called);
            }
        }
        if let Some(last) = now {
            names.classes.insert(last, &text[start..]);
        }
        Some(names)
    }

    /// Whether the classes are those of the file. Shrinkers give every app the
    /// same short names, so these alone say little.
    fn are_of(&self, about: &About, budget: &Budget) -> Option<bool> {
        budget.spend(about.short.len().saturating_mul(16))?;
        let is_here = |name: &&&str| self.classes.contains_key(&*name.replace('/', "."));
        let here: HashSet<_> = about.short.iter().filter(is_here).collect();
        let missing = about.short.iter().filter(|name| !here.contains(name));
        // Tools that come after the shrinker can add a few.
        if missing.count() * 10 > about.short.len() {
            return Some(false);
        }
        let (mut same, mut all) = (0, 0);
        for (class, methods) in &about.methods {
            let Some(lines) = self.classes.get(&*class.replace('/', ".")) else {
                continue;
            };
            if lines.len() > MAX_CLASS {
                continue;
            }
            budget.spend(lines.len().saturating_mul(16))?;
            let known: HashSet<_> = lines.lines().filter_map(shape_of_line).collect();
            let has_name: HashSet<_> = known.iter().map(|(called, _)| *called).collect();
            for (name, kind) in methods {
                budget.spend(16 + kind.len())?;
                // Those that kept their name aren't always listed.
                if name.starts_with('<') || name.len() > 3 && !has_name.contains(name) {
                    continue;
                }
                all += 1;
                same += usize::from(shape(kind).is_some_and(|kind| known.contains(&(name, kind))));
            }
        }
        // Two apps with the same library have most of these in common. A few that
        // fit are no proof, unless there aren't more.
        let is_whole = here.len() * 2 >= self.renamed;
        Some(all > 0 && same * 20 >= all * 19 && (all >= ENOUGH || is_whole))
    }
}

/// What both the program and its mapping say of a type. The mapping has the names
/// of the source for the app's own classes.
fn plain(name: &str) -> &str {
    let is_platform = ["java.", "javax.", "android."]
        .iter()
        .any(|group| name.starts_with(group));
    match is_platform && !name.starts_with("android.support.") {
        true => name,
        false => "?",
    }
}

/// `(int,byte[])void` of `(I[B)V`.
fn shape(kind: &str) -> Option<String> {
    let (parameters, back) = kind.strip_prefix('(')?.split_once(')')?;
    let mut out = String::from("(");
    for (mut rest, end) in [(parameters, ')'), (back, ' ')] {
        while !rest.is_empty() {
            let one = rest.trim_start_matches('[');
            let arrays = rest.len() - one.len();
            let name = match one.chars().next()? {
                'B' => "byte",
                'C' => "char",
                'D' => "double",
                'F' => "float",
                'I' => "int",
                'J' => "long",
                'S' => "short",
                'Z' => "boolean",
                'V' => "void",
                'L' => {
                    let (class, after) = one[1..].split_once(';')?;
                    out += plain(&class.replace('/', "."));
                    out += &"[]".repeat(arrays);
                    out.push(',');
                    rest = after;
                    continue;
                }
                _ => return None,
            };
            out += name;
            out += &"[]".repeat(arrays);
            out.push(',');
            rest = &one[1..];
        }
        out.push(end);
    }
    Some(out)
}

/// The same of `12:14:void send(java.lang.String):30:32 -> a`, with its name.
fn shape_of_line(line: &str) -> Option<(&str, String)> {
    let (before, called) = line.trim().rsplit_once(" -> ")?;
    let (before, after) = before.split_once('(')?;
    let (parameters, _) = after.split_once(')')?;
    let back = before.rsplit(':').next()?.split(' ').next()?;
    if line.len() >= MAX_LINE {
        return None;
    }
    let mut out = String::from("(");
    for (all, end) in [(parameters, ')'), (back, ' ')] {
        for one in all.split(',').filter(|one| !one.is_empty()) {
            let name = one.trim_end_matches("[]");
            let is_primitive = PRIMITIVES.contains(&name);
            out += if is_primitive { name } else { plain(name) };
            out += &one[name.len()..];
            out.push(',');
        }
        out.push(end);
    }
    Some((called, out))
}

const PRIMITIVES: [&str; 9] = [
    "boolean", "byte", "char", "double", "float", "int", "long", "short", "void",
];

/// The folders and archives that a file is in, from the nearest one.
fn scopes(path: &str) -> impl Iterator<Item = &str> {
    let ends = path.rmatch_indices(['/', '!']).map(|(at, _)| at);
    ends.chain([0]).map(|end| &path[..end])
}

/// What is known of all mappings, each read once.
pub(super) struct Known<'a> {
    budget: Rc<Budget>,
    mappings: &'a Mappings,
    libraries: BTreeMap<&'a str, Libraries<'a>>,
    names: BTreeMap<&'a str, Names<'a>>,
    /// The mapping of each Android file that has one, by their paths.
    chosen: BTreeMap<String, &'a str>,
}

pub(super) enum Match {
    /// There is one that is about the file, in this folder or archive.
    About(String),
    /// There is one, of something else.
    Other,
    None,
}

impl<'a> Known<'a> {
    pub(super) fn new(mappings: &'a Mappings, budget: Rc<Budget>) -> Self {
        Self {
            budget,
            mappings,
            libraries: BTreeMap::new(),
            names: BTreeMap::new(),
            chosen: BTreeMap::new(),
        }
    }

    /// The nearest mapping that is about a file. One can lie beside the wrong
    /// app, or be of an older build.
    pub(super) fn choose(&mut self, into: &mut Cryptography, path: &str, about: &About) -> Match {
        let mut found = Match::None;
        for scope in scopes(path) {
            self.budget.begin(path.len());
            if self.budget.spend(1 + scope.len()).is_none() {
                break;
            }
            let Some((scope, (of, text))) = self.mappings.0.get_key_value(scope) else {
                continue;
            };
            if !self.libraries.contains_key(&**scope) {
                let known = Libraries::read(into, text).unwrap_or_else(|| {
                    into.missed(of, "is too large to be kept");
                    Libraries::default()
                });
                self.libraries.insert(scope, known);
            }
            if self.is_about(into, scope, text, about) {
                if into.keep(path.len()) {
                    self.chosen.insert(path.to_owned(), scope);
                }
                return Match::About(scope.clone());
            }
            found = Match::Other;
        }
        found
    }

    fn is_about(
        &mut self,
        into: &mut Cryptography,
        scope: &'a str,
        text: &'a str,
        about: &About,
    ) -> bool {
        // A shrinker that gives numbers writes the same one to both.
        if !about.ids.is_empty() {
            let id = self.libraries.get(scope).and_then(|known| known.id);
            // It was cut to a few letters for some time.
            let is_same = |id: &str, other: &str| {
                id.len().min(other.len()) >= 7 && (id.starts_with(other) || other.starts_with(id))
            };
            return id.is_some_and(|id| about.ids.iter().any(|other| is_same(id, other)));
        }
        if about.short.is_empty() {
            return false;
        }
        self.budget.begin(text.len());
        if !self.names.contains_key(scope) {
            let names = match self.budget.spend(text.len()) {
                Some(()) => Names::read(into, text).unwrap_or_default(),
                None => Names::default(),
            };
            self.names.insert(scope, names);
        }
        let names = &self.names[scope];
        names.are_of(about, &self.budget).unwrap_or(false)
    }

    pub(super) fn libraries(&self, scope: &str) -> Option<&Libraries<'a>> {
        self.libraries.get(scope)
    }
}

/// The classes that are wanted, by what they are called now.
fn classes<'a>(text: &'a str, wanted: &HashSet<&str>) -> HashMap<&'a str, Class> {
    let mut classes: HashMap<&str, Class> = HashMap::new();
    let mut now = None;
    for line in text.lines() {
        let is_about = line.trim_start().starts_with('#');
        if is_class(line) && !is_about {
            let names = class(line).filter(|_| line.len() < MAX_LINE);
            now = names.filter(|(_, called)| wanted.contains(called));
            if let Some((name, called)) = now {
                name.clone_into(&mut classes.entry(called).or_default().name);
            }
            continue;
        }
        let Some(class) = now.and_then(|(_, called)| classes.get_mut(called)) else {
            continue;
        };
        if line.len() >= MAX_LINE {
            continue;
        }
        if is_about {
            if let Some((_, name)) = line.split_once("\"fileName\":\"") {
                class.file = name.split('"').next().map(str::to_owned);
            }
        } else if let Some((called, method)) = method(line) {
            let all = class.methods.entry(called).or_default();
            if all.len() < MAX_METHODS {
                all.push(method);
            }
        }
    }
    classes
}

impl Class {
    fn file(&self) -> String {
        let (folder, name) = self.name.rsplit_once('.').unwrap_or(("", &self.name));
        let file = match &self.file {
            Some(file) => file.clone(),
            None => format!("{}.java", name.split('$').next().unwrap_or(name)),
        };
        match folder {
            "" => file,
            _ => format!("{}/{file}", folder.replace('.', "/")),
        }
    }

    /// The method that a line of the program is from. Those that were put into
    /// it stand before it, and the first is where the code was written.
    fn method(&self, called: &str, line: Option<u32>) -> Option<(&str, Option<u32>)> {
        let all = self.methods.get(called)?;
        let at = line.and_then(|line| {
            all.iter().find_map(|method| {
                let [(first, last), (from, to)] = method.lines?;
                // The program can have more numbers than there are lines.
                let line = (first..=last).contains(&line).then_some(line)?;
                Some((
                    &*method.name,
                    Some(from.saturating_add(line - first).min(to)),
                ))
            })
        });
        // Without a line it has to be the only one.
        let first = &all.first()?.name;
        let is_only = all.iter().all(|method| method.name == *first);
        at.or_else(|| is_only.then_some((&**first, None)))
    }
}

fn is_android(place: &Occurrence) -> bool {
    place.location.ends_with(".dex")
}

/// Give everything in Android files the names of its source, where these are
/// known. A line without them is no line of any source, and is left out.
pub(super) fn apply(into: &mut Cryptography, known: &Known) {
    let mut findings = std::mem::take(&mut into.findings);
    let all = || {
        let places = findings
            .values()
            .flat_map(|finding| finding.places.all.keys());
        places
            .map(|(place, _)| place)
            .filter(|place| is_android(place))
    };
    // A caller is a class, or one of its methods.
    let callers = all().filter_map(|place| place.caller.as_deref());
    let wanted: HashSet<&str> = callers
        .flat_map(|caller| {
            [
                caller,
                caller.rsplit_once('.').map_or("", |(class, _)| class),
            ]
        })
        .collect();
    let used: BTreeSet<_> = known.chosen.values().copied().collect();
    let used = used.into_iter().filter_map(|scope| {
        let (_, text) = known.mappings.0.get(scope)?;
        Some((scope, classes(text, &wanted)))
    });
    let mappings: BTreeMap<_, _> = used.collect();
    let about = |path: &str| mappings.get(known.chosen.get(path)?);
    let mut lost = BTreeSet::new();
    for finding in findings.values_mut() {
        if !finding
            .places
            .all
            .keys()
            .any(|(place, _)| is_android(place))
        {
            continue;
        }
        for ((mut place, work), facts) in std::mem::take(&mut finding.places.all) {
            into.kept = into
                .kept
                .saturating_sub(super::super::Places::size(&place, work.work()));
            if is_android(&place) {
                let line = place.line.take();
                if let Some(classes) = about(&place.location) {
                    rename(&mut place, line, classes);
                }
            }
            let location = place.location.clone();
            if !finding.places.add_with_work(
                place,
                work,
                facts,
                &mut into.kept,
                Some(&mut into.dotnet),
            ) {
                lost.insert(location);
            }
        }
    }
    into.findings = findings;
    for location in lost {
        into.missed(&location, MORE_PLACES);
    }
}

fn rename(place: &mut Occurrence, line: Option<u32>, classes: &HashMap<&str, Class>) {
    let Some(caller) = &place.caller else { return };
    let method = || {
        let (class, method) = caller.rsplit_once('.')?;
        Some((classes.get(class)?, Some(method)))
    };
    let whole = classes.get(caller.as_str()).map(|class| (class, None));
    let Some((class, called)) = whole.or_else(method) else {
        return;
    };
    let mut at = None;
    let name = match called.map(|called| (called, class.method(called, line))) {
        None => class.name.clone(),
        // One that was taken from another class has that in its name.
        Some((_, Some((name, _)))) if name.contains('.') => name.to_owned(),
        Some((_, Some((name, line)))) => {
            at = line;
            format!("{}.{name}", class.name)
        }
        Some((called, None)) => format!("{}.{called}", class.name),
    };
    if place.evidence == Evidence::OwnCall && is_dependency_of_apps(&name.replace('.', "/")) {
        place.evidence = Evidence::DependencyCall;
    }
    if let Some(at) = at {
        place.source = Some(format!("{}:{at}", class.file()));
    }
    place.caller = Some(name);
}

#[cfg(test)]
mod tests {
    use super::method;

    #[test]
    fn a_method_says_its_name_and_lines() {
        let line = "    12:14:void send(java.lang.String,int):30:32 -> a";
        let (now, of) = method(line).unwrap();
        assert_eq!((&*now, &*of.name), ("a", "send"));
        assert_eq!(of.lines, Some([(12, 14), (30, 32)]));
        let (_, of) = method("    byte[] ex.Other.hash() -> b").unwrap();
        assert_eq!((&*of.name, of.lines), ("ex.Other.hash", None));
        // A field.
        assert!(method("    int size -> c").is_none());
    }
}
