//! What a shrinker called each class and method (the mapping file of R8 and
//! ProGuard), to say where something is in the names of the source.

use super::{is_dependency_of_apps, Cryptography, Evidence, File, Occurrence, MORE_PLACES};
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

/// The text of each mapping, by the folder or archive that it is in.
#[derive(Default)]
pub(super) struct Mappings(BTreeMap<String, String>);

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
    if into.keep(file.bytes.len()) {
        let text = String::from_utf8_lossy(file.bytes).into_owned();
        let known = &mut into.java.mappings.0;
        known.entry(scope(file.path).to_owned()).or_insert(text);
    } else {
        into.missed(file.path, "is too large to be kept");
    }
}

/// The classes that are wanted, by what they are called now.
fn classes<'a>(text: &'a str, wanted: &HashSet<&str>) -> HashMap<&'a str, Class> {
    let mut classes: HashMap<&str, Class> = HashMap::new();
    let mut now = None;
    for line in text.lines().filter(|line| line.len() < MAX_LINE) {
        let is_about = line.trim_start().starts_with('#');
        if !line.starts_with(' ') && !is_about {
            let names = line.trim_end_matches(':').split_once(" -> ");
            now = names.filter(|(_, called)| wanted.contains(called));
            if let Some((name, called)) = now {
                name.clone_into(&mut classes.entry(called).or_default().name);
            }
            continue;
        }
        let Some(class) = now.and_then(|(_, called)| classes.get_mut(called)) else {
            continue;
        };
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

const SHORT: &str = "has classes with shortened names and no mapping file, so whose code \
    asks for something can't always be told";

/// The classes of each mapping, by the folder or archive that it is in.
type Known<'a> = HashMap<&'a str, HashMap<&'a str, Class>>;

/// The classes of the nearest mapping that is about a file.
fn about<'a>(mappings: &'a Known<'a>, path: &str) -> Option<&'a HashMap<&'a str, Class>> {
    let ends = path.rmatch_indices(['/', '!']).map(|(at, _)| at);
    let mut scopes = ends.chain([0]).map(|end| &path[..end]);
    scopes.find_map(|scope| mappings.get(scope))
}

fn is_android(place: &Occurrence) -> bool {
    place.location.ends_with(".dex")
}

/// Give everything in Android files the names of its source, where these are
/// known. A line without them is no line of any source, and is left out.
pub(super) fn apply(into: &mut Cryptography, mappings: &Mappings, shortened: &[String]) {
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
    let mappings: Known = mappings
        .0
        .iter()
        .map(|(scope, text)| (&**scope, classes(text, &wanted)))
        .collect();
    for path in shortened {
        if about(&mappings, path).is_none() {
            into.missed(path, SHORT);
        }
    }
    let mut lost = BTreeSet::new();
    for finding in findings.values_mut() {
        if !finding.places.0.iter().any(is_android) {
            continue;
        }
        for mut place in std::mem::take(&mut finding.places.0) {
            into.kept = into.kept.saturating_sub(place.size());
            if is_android(&place) {
                let line = place.line.take();
                if let Some(classes) = about(&mappings, &place.location) {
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
