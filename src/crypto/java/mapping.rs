//! What a shrinker called each class and method (the mapping file of R8 and
//! ProGuard), to say where something is in the names of the source.

use super::{
    is_dependency_of_apps, library, Cryptography, Evidence, File, Occurrence, MORE_PLACES,
};
use crate::Budget;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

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
#[derive(Default)]
pub(super) struct Mappings(BTreeMap<String, (String, String)>);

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

fn is_class(line: &str) -> bool {
    !line.starts_with([' ', '\t']) && !line.starts_with('#')
}

/// What the cryptography libraries in an app were called, of all that a mapping
/// says. It is needed before the classes of the app can be understood.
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
}

/// About what one entry of these takes.
const ENTRY: usize = 64;

impl<'a> Libraries<'a> {
    /// `None` when that would be too much to keep.
    fn read(into: &mut Cryptography, text: &'a str) -> Option<Self> {
        let mut known = Self::default();
        // The class that the lines are about, and whether it is of a library.
        let mut now = None;
        for line in text.lines() {
            if let Some(id) = line.strip_prefix("# pg_map_id: ") {
                known.id = Some(id.trim());
            }
            if is_class(line) {
                now = class(line).filter(|_| line.len() < MAX_LINE);
                let named = now.filter(|(name, _)| library(name).is_some());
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
}

/// The folders and archives that a file is in, from the nearest one.
fn scopes(path: &str) -> impl Iterator<Item = &str> {
    let ends = path.rmatch_indices(['/', '!']).map(|(at, _)| at);
    ends.chain([0]).map(|end| &path[..end])
}

/// What is known of all mappings, each read once.
pub(super) struct Known<'a> {
    /// Finding the right one is work by itself, and not taken from a file's.
    budget: Budget,
    mappings: &'a Mappings,
    libraries: BTreeMap<&'a str, Libraries<'a>>,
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
    pub(super) fn new(mappings: &'a Mappings, budget: Budget) -> Self {
        Self {
            budget,
            mappings,
            libraries: BTreeMap::new(),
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
            if self.is_about(scope, text, about) {
                if into.keep(path.len()) {
                    self.chosen.insert(path.to_owned(), scope);
                }
                return Match::About(scope.clone());
            }
            found = Match::Other;
        }
        found
    }

    fn is_about(&self, scope: &str, text: &str, about: &About) -> bool {
        if let Some(id) = self.libraries.get(scope).and_then(|known| known.id) {
            if !about.ids.is_empty() {
                // It was cut to a few letters for some time.
                let is_same = |other: &&str| {
                    id.len().min(other.len()) >= 7
                        && (id.starts_with(*other) || other.starts_with(id))
                };
                return about.ids.iter().any(is_same);
            }
        }
        // Without a number, it has to have the names. It is read once for each file.
        self.budget.begin(text.len());
        if about.short.is_empty()
            || self
                .budget
                .spend(text.len() / 4 + about.short.len())
                .is_none()
        {
            return false;
        }
        let mut short: HashSet<String> = about.short.iter().map(|n| n.replace('/', ".")).collect();
        for (_, called) in text.lines().filter(|line| is_class(line)).filter_map(class) {
            short.remove(called);
        }
        // Tools that come after the shrinker can add a few.
        short.len() * 10 <= about.short.len()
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
        let places = findings.values().flat_map(|finding| &finding.places.0);
        places.filter(|place| is_android(place))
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
        if !finding.places.0.iter().any(is_android) {
            continue;
        }
        for mut place in std::mem::take(&mut finding.places.0) {
            into.kept = into.kept.saturating_sub(place.size());
            if is_android(&place) {
                let line = place.line.take();
                if let Some(classes) = about(&place.location) {
                    rename(&mut place, line, classes);
                }
            }
            let location = place.location.clone();
            if !finding.places.add(place, &mut into.kept) {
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
