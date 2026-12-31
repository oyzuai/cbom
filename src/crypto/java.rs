//! Java classes, from any language that compiles to them. The platform's
//! cryptography is asked for by name, `Cipher.getInstance("AES/GCM/NoPadding")`,
//! so what matters is which names can get to which call. Each method is followed
//! by itself (`flow`), and then the program as a whole (`program`).

mod checks;
mod class;
pub(super) mod clojure;
mod commands;
pub(super) mod dex;
mod dispatch;
mod flow;
pub(super) mod groovy;
mod kotlin;
mod libraries;
mod mapping;
pub(super) mod names;
mod numbers;
mod parse;
mod password;
mod program;
#[cfg(test)]
mod reachability_trial;
pub(super) mod runtime;
pub(super) mod scala;
mod script;
mod source;

pub(super) use source::read as source;

use super::{
    address::ADDRESS,
    algorithms::{bouncy_castle, curve, named, size, tink, tls, Algorithm},
    archives,
    checks::{Checks, MAYBE},
    derivations,
    marks::{self, Rotations, Table},
    name,
    rust::algorithm,
    settings, shortened, Cryptography, Evidence, File, Occurrence, TlsVersions, WorkValue, LIBRARY,
    MAX_KEPT, MORE_PLACES,
};
use crate::{Budget, SPENT};
use class::{Class, Code, Constant, Member};
pub(super) use mapping::{is_mapping, read as mapping};
use mapping::{About, Known, Libraries, Match};

use flow::{follow, types, ways_past, Call, Flow, Source, Value, Ways};
use names::{asked_of, choice, meaning, padding, says_enough, tink_template};
use program::{Name, Part, Piece, Place, Program, Written, MAX_LENGTH};
use std::{
    borrow::Cow,
    cell::{Cell, OnceCell},
    collections::{BTreeMap, BTreeSet, HashSet},
    rc::Rc,
};

/// These contain every algorithm they offer, which says nothing about use.
pub(super) const LIBRARIES: &[&str] = &[
    "org/bouncycastle/",
    "org/spongycastle/",
    "com/google/crypto/tink/",
    "org/conscrypt/",
    "com/appmattus/crypto/",
    "com/ionspin/kotlin/crypto/",
    "com/soywiz/krypto/",
    "korlibs/crypto/",
    "org/kotlincrypto/",
];

/// What a key derivation takes a hash from.
const HASHES: &[&str] = &["java/security/MessageDigest", MAC];
const MAC: &str = "javax/crypto/Mac";
/// This only compares bytes, without a hash.
const COMPARES: (&str, &str) = ("java/security/MessageDigest", "isEqual");

/// The name that a class of one of these has in its library. Apps and other
/// libraries often have it under a name of their own: `ex/shaded/org/conscrypt/`.
fn library(class: &str) -> Option<&str> {
    let is_same = |(mine, other): (u8, u8)| mine == other || mine == b'.' && other == b'/';
    let starts = class.match_indices(['/', '.']).map(|(at, _)| at + 1);
    std::iter::once(0).chain(starts).find_map(|start| {
        let rest = &class[start..];
        let is_one = LIBRARIES.iter().any(|library| {
            rest.len() > library.len() && rest.bytes().zip(library.bytes()).all(is_same)
        });
        is_one.then_some(rest)
    })
}

/// Android apps have the libraries they use among their own classes. These are
/// the groups that nearly all of them take something from.
const ANDROID: &[&str] = &[
    "android/support/",
    "androidx/",
    "com/bumptech/glide/",
    "com/fasterxml/",
    "com/google/android/exoplayer/",
    "com/google/android/exoplayer2/",
    "com/google/android/gms/",
    "com/google/android/material/",
    "com/google/android/play/",
    "com/google/common/",
    "com/google/firebase/",
    "com/google/gson/",
    "com/google/protobuf/",
    "com/squareup/leakcanary/",
    "com/squareup/moshi/",
    "com/squareup/okhttp/",
    "com/squareup/picasso/",
    "com/squareup/wire/",
    "dagger/",
    "io/grpc/",
    "io/ktor/",
    "io/netty/",
    "io/reactivex/",
    "kotlin/",
    "kotlinx/",
    "okhttp3/",
    "okio/",
    "org/apache/commons/",
    "org/apache/http/",
    "retrofit2/",
];

fn is_dependency_of_apps(class: &str) -> bool {
    ANDROID.iter().any(|group| class.starts_with(group))
}

const DAMAGED: &str = "is not a class that can be read";
const CURVE: &str = "Curve";
const CHOSEN_CURVE: &str = "a curve is chosen when it runs";
const CHOSEN_SIZE: &str = "the size of a key is chosen when it runs";
const CHOSEN: &str = "an algorithm is chosen when it runs";
/// The mode of a key in Android's store, by which kind of key it is for.
const BLOCK: &str = "BlockMode";
const TRIPLE: &str = "TripleBlockMode";
const UNTOLD: &str = "UntoldBlockMode";
const TEXT: &str = "Ljava/lang/String;";
/// What a call asks for that opens an address: how it gets there.
const CONNECTION: &str = "Address";
const TEXTS: &str = "[Ljava/lang/String;";
const SSL_PARAMETERS: &str = "javax/net/ssl/SSLParameters";
const SSL_PARAMETERS_PROTOCOLS: &str = "SSLParameters.<init>";
const GROOVY_ENCODING: &str = "org/codehaus/groovy/runtime/EncodingGroovyMethods";
const FACTORY_KIND: &str = "(Ljava/lang/String;)V";

/// Everything that has to wait until all classes are known.
#[derive(Default, serde::Serialize, serde::Deserialize)]
pub(super) struct Later {
    program: Program,
    /// Calls that take a name from somewhere else.
    asks: Vec<Ask>,
    /// The classes that these are in.
    #[serde(with = "crate::wire::paths")]
    files: Vec<String>,
    /// Where names of algorithms are written.
    origins: Vec<Occurrence>,
    /// The call that the last one of these is for.
    last_call: Option<u32>,
    /// Names of algorithms that each archive's code has, for whatever is asked
    /// for a name that can't be told.
    #[serde(with = "crate::wire::path_keys")]
    choices: BTreeMap<String, BTreeSet<(Algorithm, Name, u32)>>,
    /// Archives with code that asks for a name that can't be told.
    #[serde(with = "crate::wire::paths")]
    open: BTreeSet<String>,
    mappings: mapping::Mappings,
    dexes: Vec<Dex>,
    /// The work that was left for the artifact when the last of these was seen.
    left: u64,
    /// Source, until all types are known.
    #[serde(skip)]
    sources: source::Files,
    /// Classes that are asked for an algorithm by a method that others could
    /// have given them, with the file that does.
    #[serde(with = "crate::wire::path_set_pairs")]
    inherited: BTreeSet<(Name, String)>,
    /// The libraries whose code was seen, and those that other code uses, with
    /// the file that does.
    present: BTreeSet<String>,
    /// The class of a library, and the file that uses it.
    #[serde(with = "crate::wire::path_set_pairs")]
    used: BTreeSet<(String, String)>,
    /// Programs that it starts, until all that their words can be is known.
    commands: Vec<commands::Command>,
    /// The words in arrays that fields are set to, and `None` for those that are set
    /// to something else as well.
    #[serde(with = "crate::wire::pairs")]
    lists: BTreeMap<Place, Option<commands::Command>>,
}

impl Later {
    pub(super) fn cacheable(&self) -> bool {
        self.sources.is_empty() && self.dexes.is_empty()
    }

    pub(super) fn absorb(&mut self, other: Self) -> Option<usize> {
        let Self {
            program,
            asks,
            files,
            origins,
            last_call,
            choices,
            open,
            mappings,
            dexes,
            left,
            sources,
            inherited,
            present,
            used,
            commands,
            lists,
        } = other;
        // Source and deferred Android reading use budgets and tables shared
        // with the original walk.
        if !sources.is_empty() || !dexes.is_empty() || left != 0 {
            return None;
        }
        self.mappings.absorb(mappings)?;
        let first_file = self.files.len();
        let first_origin = u32::try_from(self.origins.len()).ok()?;
        let names = self.program.absorb(program, first_origin)?;
        let mut duplicate = 0;
        for mut ask in asks {
            ask.file += first_file;
            for place in &mut ask.from {
                *place = place.remap(&names);
            }
            self.asks.push(ask);
        }
        if !origins.is_empty() {
            self.last_call = last_call;
        }
        self.files.extend(files);
        self.origins.extend(origins);
        for (archive, choices) in choices {
            let known = self.choices.entry(archive).or_default();
            if known.len() + choices.len() >= MAX_CHOICES {
                return None;
            }
            known.extend(
                choices.into_iter().map(|(algorithm, name, at)| {
                    (algorithm, names[name as usize], at + first_origin)
                }),
            );
        }
        self.open.extend(open);
        self.inherited.extend(
            inherited
                .into_iter()
                .map(|(class, path)| (names[class as usize], path)),
        );
        for class in present {
            if self.present.contains(&class) {
                duplicate += class.len() + 64 + size_of::<String>();
            } else {
                self.present.insert(class);
            }
        }
        for entry in used {
            if self.used.contains(&entry) {
                duplicate += entry.0.len() + entry.1.len() + 64 + size_of::<String>();
            } else {
                self.used.insert(entry);
            }
        }
        self.commands
            .extend(commands.into_iter().map(|mut command| {
                command.remap(&names);
                command
            }));
        for (place, mut command) in lists {
            if let Some(command) = &mut command {
                command.remap(&names);
            }
            self.lists
                .entry(place.remap(&names))
                .and_modify(|known| *known = None)
                .or_insert(command);
        }
        Some(duplicate)
    }
}

/// An Android file, until it is known which mapping is about it.
#[derive(serde::Serialize, serde::Deserialize)]
struct Dex {
    #[serde(with = "crate::wire::path")]
    path: String,
    /// What is in it, if that can't be understood before.
    bytes: Option<Vec<u8>>,
    /// The numbers of its mappings.
    ids: Vec<String>,
}

#[derive(serde::Serialize)]
struct Ask {
    /// The last part of the class that is asked.
    on: &'static str,
    from: Vec<Place>,
    parameters: BTreeSet<&'static str>,
    symbol: &'static str,
    /// The number of the class's path.
    file: usize,
}

impl<'de> serde::Deserialize<'de> for Ask {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use crate::wire::Label;
        #[derive(serde::Deserialize)]
        struct Saved {
            on: Label,
            from: Vec<Place>,
            parameters: Vec<Label>,
            symbol: Label,
            file: usize,
        }
        let Saved {
            on,
            from,
            parameters,
            symbol,
            file,
        } = serde::Deserialize::deserialize(deserializer)?;
        Ok(Self {
            on: on.0,
            from,
            parameters: parameters.into_iter().map(|one| one.0).collect(),
            symbol: symbol.0,
            file,
        })
    }
}

/// So many other texts of two capitals make a list of countries. No list of kinds
/// of keys has as many.
const COUNTRIES: usize = 20;

const MAX_CHOICES: usize = 10_000;
/// How much work the commands of all files may be.
const MAX_STARTED: usize = 64 << 20;
const RUNS: &str = "runs a command that is only known when it runs";

pub(super) fn read(into: &mut Cryptography, file: &File) -> Result<(), &'static str> {
    let class = Class::read(file.bytes, file.budget);
    let class = class.ok_or(if file.budget.is_spent() {
        SPENT
    } else {
        DAMAGED
    })?;
    if library(class.name).is_some() {
        into.missed(file.path, LIBRARY);
        return Ok(());
    }
    let evidence = if into.is_dependency(file.path, class.name) {
        Evidence::DependencyCall
    } else {
        Evidence::OwnCall
    };
    runtime::compiled(into, file);
    let password = PasswordFacts::default();
    let mut reader = Reading::new(file, &class, evidence, None, &password);
    reader.declare(&mut into.java.program);
    let mut recipes = None;
    let mut complete = class.bindings_valid().ok_or(SPENT)?;
    if !complete {
        into.missed(file.path, dispatch::DYNAMIC);
    }
    let mut legacy = dispatch::Legacy::default();
    for method in &class.methods {
        let Some(code) = &method.code else { continue };
        match follow(&class, code, method.is_static(), method.kind, file.budget) {
            Some(flow) => {
                if recipes.is_none() {
                    file.budget.spend(flow.calls.len()).ok_or(SPENT)?;
                    if flow.calls.values().any(|call| reader.needs_recipes(call)) {
                        recipes = Some(reader.recipes());
                    }
                }
                legacy.see(&class, method, &flow).ok_or(SPENT)?;
                let calls = dispatch::Calls::read(into, file, &class, method, &flow, &mut legacy)
                    .ok_or(SPENT)?;
                let flow = calls.apply(flow, file.budget).ok_or(SPENT)?;
                let mut reader = Reading::new(file, &class, evidence, None, &password);
                reader.recipes = recipes.as_deref().unwrap_or_default();
                reader.method = method.name;
                let ways = |stops: &[u32]| ways_past(stops, code, file.budget);
                reader.unchecked(into, method, code, &flow, ways);
                reader.method(into, method, code, &flow).ok_or(SPENT)?;
            }
            None => {
                complete = false;
                into.missed(file.path, "has a method that could not be followed");
            }
        }
    }
    legacy.finish(into, file).ok_or(SPENT)?;
    let table = numbers::of_class(&class, file.budget).ok_or(SPENT)?;
    reader.choices(into);
    reader.classes(into);
    reader.written_out(into, &table).ok_or(SPENT)?;
    reader.derives(into).ok_or(SPENT)?;
    if complete && !file.budget.is_spent() {
        class_read(into, file.path, class.name);
    }
    Ok(())
}

fn class_read(into: &mut Cryptography, path: &str, class: &str) {
    if source::unread_library(class).is_some() && !into.java.present.contains(class) {
        let saved = name(class);
        if saved == class && into.keep(saved.len() + 64) {
            into.java.present.insert(saved);
        } else {
            into.missed(path, MORE_PLACES);
        }
    }
}

const SHORT: &str = "has classes with shortened names and no mapping file, so whose code \
    asks for something, and which libraries it has, can't always be told";

pub(super) fn tasty(file: &File) -> Result<bool, &'static str> {
    class::tasty_names(file.bytes, file.budget).ok_or(if file.budget.is_spent() {
        SPENT
    } else {
        "is not Scala code that can be read"
    })
}
const OTHER: &str = "has classes with shortened names, and the mapping file beside it is about \
    something else, so whose code asks for something, and which libraries it has, can't always be told";
const ALONE: &str = "has classes with shortened names, and is too large to be kept until its \
    mapping file is known";
const GAP: &str = "is never loaded by Android, since the file before it in the row is missing";

fn tables<'a>(file: &'a File) -> Result<dex::Tables<'a>, &'static str> {
    let tables = dex::Tables::read(file.bytes, file.budget);
    tables.map_err(|reason| reason.unwrap_or_else(|| no_dex(file)))
}

fn no_dex(file: &File) -> &'static str {
    if file.budget.is_spent() {
        SPENT
    } else {
        "is not an Android file that can be read"
    }
}

/// The classes with names of a few letters, which a shrinker gives them. Some
/// libraries come with such names, below one that says whose they are.
fn short(names: Vec<&str>) -> Vec<&str> {
    let is_short = |class: &&str| {
        let name = class.rsplit('/').next().unwrap_or_default();
        // Android's own tools make one that is called `R`.
        name.len() < 4 && name != "R" && !is_dependency_of_apps(class)
    };
    names.into_iter().filter(is_short).collect()
}

/// An Android file, with many classes in it. If some have shortened names, these
/// have to be known first, and the list of them can come after it.
pub(super) fn read_dex(into: &mut Cryptography, file: &File) -> Result<(), &'static str> {
    let tables = tables(file)?;
    let is_plain = short(tables.names().ok_or_else(|| no_dex(file))?).is_empty();
    let ids: Vec<String> = tables.ids().into_iter().map(str::to_owned).collect();
    let mut size = file.path.len() + ids.iter().map(String::len).sum::<usize>();
    // What is found needs room too.
    let kept = into.kept - into.dotnet.deferred_bytes();
    let has_room = kept.saturating_add(file.bytes.len()) <= MAX_KEPT / 2;
    let waits = !is_plain && has_room;
    if waits {
        size += file.bytes.len();
    }
    if into.keep(size) {
        into.java.left = file.budget.left();
        into.java.dexes.push(Dex {
            path: file.path.to_owned(),
            bytes: waits.then(|| file.bytes.to_vec()),
            ids,
        });
        if waits {
            return Ok(());
        }
    }
    if !is_plain {
        into.missed(file.path, ALONE);
    }
    read_classes(into, file, &tables, None)
}

/// Android loads `classes.dex`, `classes2.dex` and so on, up to the first that
/// isn't there.
fn gaps(into: &mut Cryptography, dexes: &[Dex]) {
    let mut rows: BTreeMap<&str, BTreeMap<usize, &str>> = BTreeMap::new();
    for dex in dexes {
        let Some((row, name)) = dex.path.rsplit_once('/') else {
            continue;
        };
        // The folder that an app bundle has them in.
        let is_app = row.ends_with(".apk!") || row.contains(".aab!/") && row.ends_with("/dex");
        let number = name.strip_prefix("classes");
        let number = match number.and_then(|name| name.strip_suffix(".dex")) {
            Some("") => Some(1),
            Some(number) => number.parse().ok(),
            None => None,
        };
        if let Some(number) = number.filter(|_| is_app) {
            rows.entry(row).or_default().insert(number, &dex.path);
        }
    }
    for row in rows.values() {
        let loaded = (1..)
            .zip(row.keys())
            .take_while(|(at, number)| at == *number);
        for path in row.values().skip(loaded.count()) {
            into.missed(path, GAP);
        }
    }
}

/// Read the Android files that waited, and say which mapping each has.
fn read_waiting<'a>(into: &mut Cryptography, mappings: &'a mapping::Mappings) -> Known<'a> {
    let budget = Rc::new(Budget::new(into.java.left));
    let mut known = Known::new(mappings, Rc::clone(&budget));
    let dexes = std::mem::take(&mut into.java.dexes);
    gaps(into, &dexes);
    for dex in dexes {
        let bytes = dex.bytes.unwrap_or_default();
        budget.begin(bytes.len());
        let file = &File {
            path: &dex.path,
            bytes: &bytes,
            budget: &budget,
        };
        let ids: Vec<&str> = dex.ids.iter().map(String::as_str).collect();
        if bytes.is_empty() {
            let about = About {
                ids,
                ..About::default()
            };
            known.choose(into, file.path, &about);
            continue;
        }
        let read = read_shortened(into, file, &mut known, ids);
        if let Err(reason) = read {
            into.missed(file.path, reason);
        }
        into.kept = into.kept.saturating_sub(bytes.len());
    }
    known
}

fn read_shortened(
    into: &mut Cryptography,
    file: &File,
    known: &mut Known,
    ids: Vec<&str>,
) -> Result<(), &'static str> {
    let tables = &tables(file)?;
    let names = tables.names().ok_or_else(|| no_dex(file))?;
    let count = names.len();
    let short = short(names.clone());
    // No source has short names for a third of its classes, and no large one for
    // some of a hundred.
    let is_shortened = short.len() > count / 3 || short.len() >= 20 && short.len() > count / 20;
    // Without a number, what is in some of them tells whose names they are.
    let mut methods = Vec::new();
    if ids.is_empty() {
        let is_short: HashSet<&str> = short.iter().copied().collect();
        let some = (0..)
            .zip(&names)
            .filter(|(_, name)| is_short.contains(*name));
        for (index, _) in some.take(mapping::SAMPLE) {
            let (class, _) = tables.read_class(index).ok_or_else(|| no_dex(file))?;
            let of = class
                .methods
                .iter()
                .map(|method| (method.name, method.kind));
            methods.push((class.name, of.collect()));
        }
    }
    let about = About {
        ids,
        short,
        methods,
    };
    let chosen = known.choose(into, file.path, &about);
    file.budget.begin(file.bytes.len());
    match &chosen {
        Match::None if is_shortened => into.missed(file.path, SHORT),
        Match::Other if is_shortened => into.missed(file.path, OTHER),
        _ => {}
    }
    let libraries = match &chosen {
        Match::About(scope) => known.libraries(scope),
        _ => None,
    };
    read_classes(into, file, tables, libraries)
}

fn read_classes(
    into: &mut Cryptography,
    file: &File,
    tables: &dex::Tables,
    libraries: Option<&Libraries>,
) -> Result<(), &'static str> {
    let why = || no_dex(file);
    let mut handles = tables.handles().ok_or_else(why)?;
    let mut has_library = false;
    for index in 0..tables.count() {
        let (mut class, starts) = tables.read_class(index).ok_or_else(why)?;
        let original = libraries.and_then(|libraries| libraries.class(class.name));
        let own = original.as_deref().unwrap_or(class.name);
        if library(own).is_some() {
            has_library = true;
            continue;
        }
        let is_dependency =
            into.is_dependency(file.path, class.name) || is_dependency_of_apps(class.name);
        let evidence = match is_dependency {
            true => Evidence::DependencyCall,
            false => Evidence::OwnCall,
        };
        class.named.handles = std::mem::take(&mut handles);
        let password = PasswordFacts::default();
        let mut reader = Reading::new(file, &class, evidence, libraries, &password);
        reader.declare(&mut into.java.program);
        let mut names = dex::Names::new(libraries);
        let mut complete = true;
        for method in &class.methods {
            let Some(code) = &method.code else { continue };
            let code = &tables.code(code).ok_or_else(why)?;
            reader.method = method.name;
            let is_static = method.is_static();
            match dex::follow(tables, code.bytes, is_static, method.kind, &mut names) {
                Some(flow) => {
                    let ways = |stops: &[u32]| dex::ways_past(stops, tables, code.bytes);
                    reader.unchecked(into, method, code, &flow, ways);
                    reader.method(into, method, code, &flow).ok_or(SPENT)?;
                }
                None if file.budget.is_spent() => return Err(SPENT),
                None => {
                    complete = false;
                    into.missed(file.path, "has a method that could not be followed");
                }
            }
        }
        let (of, code, flow) = dex::starts(class.name, starts, &mut names);
        reader.method = of.name;
        reader.method(into, &of, &code, &flow).ok_or(SPENT)?;
        let texts = names.texts.iter().copied();
        let table = numbers::of_dex(&class, texts, file.budget).ok_or(SPENT)?;
        class.named.texts = names.texts.into_iter().collect();
        class.named.classes = names.classes.into_iter().collect();
        class.named.constants = names.constants.into_iter().collect();
        let mut reader = Reading::new(file, &class, evidence, libraries, &password);
        reader.choices(into);
        reader.classes(into);
        reader.written_out(into, &table).ok_or(SPENT)?;
        reader.derives(into).ok_or(SPENT)?;
        if complete && !file.budget.is_spent() {
            class_read(into, file.path, own);
        }
        // The shrinker puts short methods into those that call them.
        has_library |= libraries.is_some_and(|known| !known.within(class.name).is_empty());
        // The code that opens an address can be among them.
        if libraries.is_some_and(|known| known.connects(class.name)) {
            into.missed(file.path, ADDRESS);
        }
    }
    if has_library {
        into.missed(file.path, LIBRARY);
    }
    Ok(())
}

impl Cryptography {
    /// A jar in a jar holds a dependency. Classes that were copied into the
    /// project's own jar are told apart by the group of a known package.
    fn is_dependency(&self, path: &str, class: &str) -> bool {
        let nested = archives(path, &[".jar", ".war", ".ear"]) > 1;
        let class = class.replace('/', ".").to_lowercase();
        nested
            || self.packages.iter().any(|package| {
                let group = package.split_once(':').map(|(group, _)| group);
                group.is_some_and(|group| {
                    let rest = class.strip_prefix(group);
                    rest.is_some_and(|rest| rest.starts_with('.'))
                })
            })
    }
}

/// Names of algorithms in a part of an app that isn't code. Code asks for its
/// texts by number, which is a name that can't be told.
pub(super) fn choices_outside<'a>(
    into: &mut Cryptography,
    file: &File,
    texts: impl Iterator<Item = &'a str>,
) {
    let class = Class::outside(file.budget);
    let password = PasswordFacts::default();
    let reader = Reading::new(file, &class, Evidence::LibraryName, None, &password);
    for text in texts.filter(|text| text.len() < 64) {
        if !reader.choice(into, text) {
            return;
        }
    }
}

/// The archive a class is in.
fn archive(path: &str) -> &str {
    path.rsplit_once("!/").map_or("", |(archive, _)| archive)
}

/// What a call does with the name it is given.
#[derive(Clone)]
struct Asked {
    on: &'static str,
    /// Which of its arguments the name is, with the object itself as the first.
    argument: usize,
    symbol: &'static str,
}

/// Whether a method gives back what has a name for its algorithm. Classes made
/// from `MessageDigest` have its `getInstance` too, by their own name.
fn gives_factory(kind: &str) -> bool {
    let given = kind
        .rsplit_once(")L")
        .and_then(|(_, kind)| kind.strip_suffix(';'));
    given.is_some_and(|given| asks(given, "getInstance", FACTORY_KIND, 1).is_some())
}

// Others that take a name, by class and method.
const OTHERS: &[(&str, &str, &str, &str)] = &[
    (
        "org/apache/commons/codec/digest/DigestUtils",
        "<init>",
        "MessageDigest",
        "DigestUtils",
    ),
    (
        "org/apache/commons/codec/digest/DigestUtils",
        "getDigest",
        "MessageDigest",
        "DigestUtils.getDigest",
    ),
    (
        "org/apache/commons/codec/digest/HmacUtils",
        "<init>",
        "Mac",
        "HmacUtils",
    ),
    (
        "org/apache/commons/codec/digest/HmacUtils",
        "getInitializedMac",
        "Mac",
        "HmacUtils.getInitializedMac",
    ),
    (
        "java/security/spec/ECGenParameterSpec",
        "<init>",
        CURVE,
        "ECGenParameterSpec",
    ),
    (
        "java/security/spec/NamedParameterSpec",
        "<init>",
        CURVE,
        "NamedParameterSpec",
    ),
    (
        "org/bouncycastle/operator/jcajce/JcaContentSignerBuilder",
        "<init>",
        "Signature",
        "JcaContentSignerBuilder",
    ),
    (
        "javax/net/ssl/SSLSocket",
        "setEnabledProtocols",
        "SSLContext",
        "SSLSocket.setEnabledProtocols",
    ),
    (
        "javax/net/ssl/SSLServerSocket",
        "setEnabledProtocols",
        "SSLContext",
        "SSLServerSocket.setEnabledProtocols",
    ),
    (
        "javax/net/ssl/SSLEngine",
        "setEnabledProtocols",
        "SSLContext",
        "SSLEngine.setEnabledProtocols",
    ),
    (
        "javax/net/ssl/SSLParameters",
        "setProtocols",
        "SSLContext",
        "SSLParameters.setProtocols",
    ),
    (
        "javax/net/ssl/SSLParameters",
        "setNamedGroups",
        "NamedGroup",
        "SSLParameters.setNamedGroups",
    ),
    (
        "com/google/crypto/tink/KeyTemplates",
        "get",
        "Tink",
        "KeyTemplates.get",
    ),
];
// What a key in Android's own store may be used for.
const KEYS: &[(&str, &str, &str)] = &[
    ("setBlockModes", UNTOLD, "KeyGenParameterSpec.setBlockModes"),
    ("setDigests", "Digest", "KeyGenParameterSpec.setDigests"),
    (
        "setEncryptionPaddings",
        "EncryptionPadding",
        "KeyGenParameterSpec.setEncryptionPaddings",
    ),
    (
        "setSignaturePaddings",
        "SignaturePadding",
        "KeyGenParameterSpec.setSignaturePaddings",
    ),
];

/// Whether a call is given the name of an algorithm.
fn asks(owner: &str, name: &str, kind: &str, arguments: usize) -> Option<Asked> {
    if (owner, name, kind)
        == (
            SSL_PARAMETERS,
            "<init>",
            "([Ljava/lang/String;[Ljava/lang/String;)V",
        )
    {
        return Some(Asked {
            on: "SSLContext",
            argument: arguments.checked_sub(1)?,
            symbol: SSL_PARAMETERS_PROTOCOLS,
        });
    }
    if (owner, name) == (GROOVY_ENCODING, "digest") {
        let (types, _) = types(kind)?;
        return matches!(
            types.as_slice(),
            ["[B" | "Ljava/lang/CharSequence;" | TEXT, TEXT]
        )
        .then_some(Asked {
            on: "MessageDigest",
            argument: 1,
            symbol: "EncodingGroovyMethods.digest",
        });
    }
    const FACTORIES: &[(&str, &str, &str)] = &[
        ("javax/crypto/Cipher", "Cipher", "Cipher.getInstance"),
        ("javax/crypto/KDF", "KDF", "KDF.getInstance"),
        ("javax/crypto/KEM", "KEM", "KEM.getInstance"),
        (
            "javax/crypto/KeyAgreement",
            "KeyAgreement",
            "KeyAgreement.getInstance",
        ),
        (
            "javax/crypto/KeyGenerator",
            "KeyGenerator",
            "KeyGenerator.getInstance",
        ),
        ("javax/crypto/Mac", "Mac", "Mac.getInstance"),
        (
            "javax/crypto/SecretKeyFactory",
            "SecretKeyFactory",
            "SecretKeyFactory.getInstance",
        ),
        (
            "javax/net/ssl/SSLContext",
            "SSLContext",
            "SSLContext.getInstance",
        ),
        (
            "java/security/AlgorithmParameterGenerator",
            "AlgorithmParameterGenerator",
            "AlgorithmParameterGenerator.getInstance",
        ),
        (
            "java/security/AlgorithmParameters",
            "AlgorithmParameters",
            "AlgorithmParameters.getInstance",
        ),
        (
            "java/security/KeyFactory",
            "KeyFactory",
            "KeyFactory.getInstance",
        ),
        (
            "java/security/KeyPairGenerator",
            "KeyPairGenerator",
            "KeyPairGenerator.getInstance",
        ),
        (
            "java/security/MessageDigest",
            "MessageDigest",
            "MessageDigest.getInstance",
        ),
        (
            "java/security/SecureRandom",
            "SecureRandom",
            "SecureRandom.getInstance",
        ),
        (
            "java/security/Signature",
            "Signature",
            "Signature.getInstance",
        ),
    ];
    if name == "getInstance" && kind.starts_with("(Ljava/lang/String;") {
        let factory = FACTORIES.iter().find(|(class, ..)| *class == owner);
        return factory.map(|(_, on, symbol)| Asked {
            on,
            argument: 0,
            symbol,
        });
    }
    let other = OTHERS
        .iter()
        .find(|(class, method, ..)| (*class, *method) == (owner, name));
    let key = is_key_builder(owner)
        .then(|| KEYS.iter().find(|(method, ..)| *method == name))
        .flatten();
    let (on, symbol) = match (other, key) {
        (Some((.., on, symbol)), _) | (None, Some((_, on, symbol))) => (*on, *symbol),
        (None, None) => return None,
    };
    let first = kind[1..].starts_with(TEXT) || kind[1..].starts_with(TEXTS);
    first.then_some(Asked {
        on,
        // Behind the object itself, if there is one.
        argument: arguments.checked_sub(types(kind)?.0.len())?,
        symbol,
    })
}

const SECRET_FACTORY: &str = "javax/crypto/SecretKeyFactory";

fn pbe_spec(owner: &str) -> bool {
    static SPEC: [u8; 28] = crate::turned(b"javax/crypto/spec/PBEKeySpec");
    owner.as_bytes() == crate::mark(&SPEC)
}

fn password_derivation(name: &str) -> Option<Algorithm> {
    meaning("SecretKeyFactory", name)
        .into_iter()
        .find(|algorithm| algorithm.name == "PBKDF2")
}

fn password_use(
    into: &mut Cryptography,
    algorithm: Algorithm,
    place: Occurrence,
    rounds: Option<i32>,
) {
    let rounds = WorkValue::number(rounds.map(i64::from));
    into.found_with_work(algorithm, None, place, Box::new([("iterations", rounds)]));
}

/// A call that uses TLS as the platform has it, without a name for it.
fn plain_tls(owner: &str, name: &str) -> Option<&'static str> {
    if owner == "javax/net/ssl/HttpsURLConnection" {
        // The address can be chosen when it runs. This is only for `https:`, and
        // so is what is set for all of them, such as who checks the host's name.
        return Some("HttpsURLConnection");
    }
    default_tls(owner, name)
}

fn default_tls(owner: &str, name: &str) -> Option<&'static str> {
    Some(match (owner, name) {
        ("javax/net/ssl/SSLContext", "getDefault") => "SSLContext.getDefault",
        ("javax/net/ssl/SSLSocketFactory", "getDefault") => "SSLSocketFactory.getDefault",
        ("javax/net/ssl/SSLServerSocketFactory", "getDefault") => {
            "SSLServerSocketFactory.getDefault"
        }
        _ => return None,
    })
}

/// Whether a class has names of keys that Tink makes.
fn is_of_tink(class: &str) -> bool {
    library(class).is_some_and(|class| class.starts_with("com/google/crypto/tink/"))
        || class.starts_with("androidx/security/crypto/")
}

fn is_key_builder(class: &str) -> bool {
    matches!(
        class,
        "android/security/keystore/KeyGenParameterSpec$Builder"
            | "android/security/keystore/KeyProtection$Builder"
    )
}

/// One name for a call, and what it means there. `None` if it means nothing.
fn uses(
    into: &mut Cryptography,
    on: &str,
    name: &str,
    parameters: &BTreeSet<&'static str>,
    at: &Occurrence,
) {
    let mut sizes: Vec<_> = parameters.iter().copied().map(Some).collect();
    if sizes.is_empty() {
        sizes.push(None);
    }
    let algorithms = meaning(on, name);
    let password_scheme = algorithms
        .first()
        .is_some_and(|algorithm| match algorithm.name {
            "PBES1" => algorithms.len() > 1,
            "PBES2" => {
                names::standard_pbes2(on, name)
                    || on == "AlgorithmParameters" && name.eq_ignore_ascii_case("PBES2")
            }
            _ => false,
        });
    for algorithm in algorithms {
        if algorithm.uses_named_parameters() && !parameters.is_empty() {
            into.missed(&at.location, CHOSEN_SIZE);
            into.found(
                algorithm,
                on.ends_with("Generator").then_some("keygen"),
                at.clone(),
            );
            continue;
        }
        for size in &sizes {
            let function = on.ends_with("Generator").then_some("keygen");
            let algorithm = algorithm.with(*size);
            let finding = if matches!(algorithm.name, "PBES1" | "PBES2")
                && password_scheme
                && at.evidence != Evidence::LibraryName
            {
                into.found_password_scheme(algorithm, at.clone())
            } else {
                into.found(algorithm, function, at.clone())
            };
            if on == "Cipher"
                && (matches!(algorithm.name, "PBES1" | "PBES2" | "RSA")
                    || matches!(
                        algorithm.primitive,
                        Some("ae" | "block-cipher" | "key-wrap" | "pke" | "stream-cipher")
                    ))
            {
                finding.paddings.extend(padding(name));
            }
            if on == "SSLContext" {
                finding.versions.extend(version(name));
            }
        }
    }
}

/// The version that the name of a protocol says.
fn version(name: &str) -> Option<&'static str> {
    Some(match name {
        "SSLv3" => "SSL 3.0",
        "TLSv1" => "1.0",
        "TLSv1.1" => "1.1",
        "TLSv1.2" => "1.2",
        "TLSv1.3" => "1.3",
        _ => return None,
    })
}

fn sets_protocols(symbol: &str) -> bool {
    symbol.ends_with(".setEnabledProtocols")
        || matches!(
            symbol,
            "SSLParameters.setProtocols" | SSL_PARAMETERS_PROTOCOLS
        )
}

fn protocol_list(
    into: &mut Cryptography,
    at: &Occurrence,
    versions: impl IntoIterator<Item = Option<&'static str>>,
) {
    let mut read = Vec::new();
    let mut complete = true;
    for version in versions {
        match version {
            Some(version) => read.push(version),
            None => complete = false,
        }
    }
    let facts = if !complete {
        into.missed(
            &at.location,
            "sets a list of TLS protocols that could not be read completely",
        );
        TlsVersions::named(read.iter().copied()).open()
    } else if read.is_empty() {
        TlsVersions::List(0)
    } else {
        TlsVersions::list(read.iter().copied())
    };
    into.found_versions(at.clone(), facts).versions.extend(read);
}

/// Whether a text can only be the name of an algorithm or protocol.
fn is_name(text: &str) -> bool {
    text.len() < 64
        && (!choice(text).is_empty() || version(text).is_some() || matches!(text, "TLS" | "SSL"))
}

/// Whether a text can be a piece of such a name: `cipher + "/" + mode`.
fn is_piece(text: &str) -> bool {
    const PIECES: &[&str] = &[
        "128",
        "192",
        "224",
        "256",
        "384",
        "512",
        "CBC",
        "CCM",
        "CFB",
        "CFB8",
        "CTR",
        "EAX",
        "ECB",
        "GCM",
        "None",
        "NoPadding",
        "OFB",
        "PKCS1Padding",
        "PKCS5Padding",
        "PKCS7Padding",
        "SIC",
    ];
    PIECES.contains(&text)
        || curve(text).is_some()
        || text.len() < 64 && !meaning("Cipher", text).is_empty()
        || names::is_address(text)
}

/// Addresses of what is on the machine already.
fn is_inside(owner: &str, name: &str) -> bool {
    matches!(
        name,
        "getResource" | "getResources" | "getSystemResource" | "getSystemResources"
    ) && !owner.starts_with("javax/servlet/")
        || matches!(
            (owner, name),
            ("java/io/File", "toURI" | "toURL")
                | ("java/nio/file/Path", "toUri")
                | (
                    "java/net/URLClassLoader" | "java/lang/ClassLoader",
                    "findResource"
                )
                | ("java/security/CodeSource", "getLocation")
        )
}

/// Calls that open an address, and which of their arguments it is, with the
/// object itself as the first.
const OPEN: &[(&str, &[&str], usize)] = &[
    (
        "java/net/URL",
        &[
            "URL.getContent",
            "URL.openConnection",
            "URL.openStream",
            // Kotlin adds these.
            "URL.readBytes",
            "URL.readText",
        ],
        0,
    ),
    ("java/net/http/HttpRequest", &["HttpRequest.newBuilder"], 0),
    ("java/net/http/HttpRequest$Builder", &["HttpRequest.uri"], 1),
    (
        "java/net/http/WebSocket$Builder",
        &["WebSocket.buildAsync"],
        1,
    ),
    (
        "android/app/DownloadManager$Request",
        &["Request.<init>"],
        1,
    ),
    (
        "android/webkit/WebView",
        &["WebView.loadUrl", "WebView.postUrl"],
        1,
    ),
    ("com/android/volley/Request", &["Request.<init>"], 1),
    (
        "com/android/volley/toolbox/ImageRequest",
        &["ImageRequest.<init>"],
        1,
    ),
    (
        "com/android/volley/toolbox/JsonArrayRequest",
        &["JsonArrayRequest.<init>"],
        1,
    ),
    (
        "com/android/volley/toolbox/JsonObjectRequest",
        &["JsonObjectRequest.<init>"],
        1,
    ),
    (
        "com/android/volley/toolbox/JsonRequest",
        &["JsonRequest.<init>"],
        1,
    ),
    (
        "com/android/volley/toolbox/StringRequest",
        &["StringRequest.<init>"],
        1,
    ),
    (
        "com/google/api/client/http/GenericUrl",
        &["GenericUrl.<init>"],
        1,
    ),
    ("feign/Feign$Builder", &["Feign.target"], 2),
    (
        "io/ktor/client/plugins/DefaultRequest$DefaultRequestBuilder",
        &["DefaultRequestBuilder.url"],
        1,
    ),
    (
        "io/ktor/client/plugins/websocket/BuildersKt",
        &["HttpClient.webSocket", "HttpClient.webSocket$default"],
        1,
    ),
    (
        "io/ktor/client/request/HttpRequestKt",
        &["HttpRequestBuilder.url"],
        1,
    ),
    ("jakarta/ws/rs/client/Client", &["Client.target"], 1),
    ("javax/ws/rs/client/Client", &["Client.target"], 1),
    ("kotlin/io/TextStreamsKt", &["URL.readBytes"], 0),
    ("kong/unirest/Unirest", UNIREST, 0),
    ("kong/unirest/core/Unirest", UNIREST, 0),
    ("okhttp3/Request$Builder", &["Request.url"], 1),
    (
        "org/apache/commons/io/FileUtils",
        &["FileUtils.copyURLToFile"],
        0,
    ),
    (
        "org/apache/commons/io/IOUtils",
        &["IOUtils.copy", "IOUtils.toByteArray", "IOUtils.toString"],
        0,
    ),
    ("org/jsoup/Jsoup", &["Jsoup.connect"], 0),
    (
        "org/springframework/web/client/RestClient",
        &["RestClient.create"],
        0,
    ),
    (
        "org/springframework/web/client/RestClient$Builder",
        &["RestClient.baseUrl"],
        1,
    ),
    ("org/springframework/web/client/RestOperations", REST, 1),
    ("org/springframework/web/client/RestTemplate", REST, 1),
    (
        "org/springframework/web/reactive/function/client/WebClient",
        &["WebClient.create"],
        0,
    ),
    (
        "org/springframework/web/reactive/function/client/WebClient$Builder",
        &["WebClient.baseUrl"],
        1,
    ),
    ("retrofit2/Retrofit$Builder", &["Retrofit.baseUrl"], 1),
];
const REST: &[&str] = &[
    "RestTemplate.delete",
    "RestTemplate.exchange",
    "RestTemplate.execute",
    "RestTemplate.getForEntity",
    "RestTemplate.getForObject",
    "RestTemplate.headForHeaders",
    "RestTemplate.optionsForAllow",
    "RestTemplate.patchForObject",
    "RestTemplate.postForEntity",
    "RestTemplate.postForLocation",
    "RestTemplate.postForObject",
    "RestTemplate.put",
];
const UNIREST: &[&str] = &[
    "Unirest.delete",
    "Unirest.get",
    "Unirest.head",
    "Unirest.options",
    "Unirest.patch",
    "Unirest.post",
    "Unirest.put",
];
/// The requests of Apache's client, each a class of its own.
const APACHE: &[&str] = &[
    "HttpDelete.<init>",
    "HttpGet.<init>",
    "HttpHead.<init>",
    "HttpOptions.<init>",
    "HttpPatch.<init>",
    "HttpPost.<init>",
    "HttpPut.<init>",
];

/// Whether what a call opens is added to an address that is given elsewhere, if
/// it doesn't say how to get there.
fn has_base(symbol: &str) -> bool {
    matches!(symbol, "RestClient.uri" | "WebClient.uri")
}

/// Which argument of a call is an address that it opens, and its name.
fn opened(owner: &str, name: &str) -> Option<(usize, &'static str)> {
    if name == "<init>" {
        let class = owner
            .strip_prefix("org/apache/http/client/methods/")
            .or_else(|| owner.strip_prefix("org/apache/hc/client5/http/classic/methods/"))
            .or_else(|| owner.strip_prefix("org/apache/hc/client5/http/async/methods/"));
        let known = APACHE
            .iter()
            .find(|symbol| symbol.split('.').next() == class);
        if let Some(symbol) = known {
            return Some((1, symbol));
        }
    }
    if let ("uri", Some((class, "UriSpec" | "RequestHeadersUriSpec" | "RequestBodyUriSpec"))) =
        (name, owner.split_once('$'))
    {
        return match class {
            "org/springframework/web/client/RestClient" => Some((1, "RestClient.uri")),
            "org/springframework/web/reactive/function/client/WebClient" => {
                Some((1, "WebClient.uri"))
            }
            _ => None,
        };
    }
    let (_, symbols, argument) = OPEN.iter().find(|(class, ..)| *class == owner)?;
    let symbol = symbols
        .iter()
        .find(|symbol| symbol.rsplit('.').next() == Some(name))?;
    Some((*argument, symbol))
}

/// The same for a call in a class, where the types of its arguments are known.
fn opens(owner: &str, name: &str, call: &Call, libraries: Option<&Libraries>) -> Option<Asked> {
    let (argument, symbol) = opened(owner, name)?;
    let kinds = types(call.kind)?.0;
    let own = call.arguments.len() - kinds.len();
    // Volley's can have the kind of request in front.
    let is_second = argument == own && name == "<init>" && kinds.first() == Some(&"I");
    let argument = argument + usize::from(is_second);
    let is_address = |kind: &str| {
        // The shrinker gave the types of libraries other names, too.
        let class = kind
            .strip_prefix('L')
            .and_then(|kind| kind.strip_suffix(';'));
        let known = libraries.zip(class);
        let known = known.and_then(|(libraries, class)| libraries.class(class));
        known.map_or(is_text(kind), |class| is_text(&format!("L{class};")))
    };
    if argument >= own
        && !kinds
            .get(argument - own)
            .is_some_and(|kind| is_address(kind))
    {
        return None;
    }
    Some(Asked {
        on: CONNECTION,
        argument,
        symbol,
    })
}

/// Classes that put an address together. Each of their methods gives back the
/// builder, or in the end the address.
const ADDRESS_BUILDERS: &[&str] = &[
    "android/net/Uri$Builder",
    "okhttp3/HttpUrl$Builder",
    "org/apache/hc/core5/net/URIBuilder",
    "org/apache/http/client/utils/URIBuilder",
    "org/springframework/web/util/UriComponentsBuilder",
];

const WEB_CLIENT: &str = "org/springframework/web/reactive/function/client/WebClient";

/// The classes of libraries that open addresses or put them together, except for
/// Apache's requests.
fn connecting() -> impl Iterator<Item = &'static str> {
    const MORE: &[&str] = &[
        "android/net/Uri",
        "io/ktor/client/HttpClient",
        "javax/net/ssl/HttpsURLConnection",
        "okhttp3/HttpUrl",
        "okhttp3/HttpUrl$Companion",
        "org/springframework/web/util/UriComponents",
        WEB_CLIENT,
    ];
    let all = OPEN.iter().map(|(class, ..)| class);
    all.chain(ADDRESS_BUILDERS).chain(MORE).copied()
}

/// Methods that give back a text they were given, and which one. Some give back
/// something else if there is one, and those are open.
fn passes(owner: &str, name: &str, arguments: usize) -> Option<(usize, bool)> {
    if ADDRESS_BUILDERS.contains(&owner) {
        // What else they are given doesn't change how to get to the address.
        let is_start = matches!(name, "scheme" | "setScheme") && arguments == 2;
        return (arguments > 0).then_some((usize::from(is_start), false));
    }
    Some(match (owner, name, arguments) {
        (
            "java/lang/String",
            "toString" | "trim" | "strip" | "intern" | "toUpperCase" | "toLowerCase",
            1..=2,
        )
        | ("java/lang/String", "valueOf", 1)
        // What libraries add to it in Kotlin.
        | ("java/lang/String", "toHttpUrl" | "toHttpUrlOrNull" | "toUri", 1)
        | ("java/util/Objects", "requireNonNull", 1..=2)
        | ("java/util/Objects", "toString", 1)
        | ("java/lang/Object", "clone" | "toString", 1)
        | (dispatch::ADAPTER, "createList", 1)
        | (dispatch::ADAPTER, "asType", 2)
        | (TEXTS, "clone", 1) => (0, false),
        (
            "java/net/URL",
            "toString" | "toExternalForm" | "toURI",
            1,
        )
        | ("java/net/URI", "toString" | "toASCIIString" | "toURL" | "normalize", 1)
        | ("java/net/URI", "create", 1)
        // As it is in source. In a class, the object has them.
        | ("java/net/URL" | "java/net/URI", "<init>", 1 | 3..)
        | (
            "okhttp3/HttpUrl" | "android/net/Uri",
            "buildUpon" | "get" | "newBuilder" | "parse" | "toString" | "uri" | "url",
            1,
        )
        | ("okhttp3/HttpUrl", "newBuilder" | "resolve", 2)
        | (
            "org/springframework/web/util/UriComponents",
            "encode" | "expand" | "normalize" | "toString" | "toUri" | "toUriString",
            _,
        )
        // Every address that a loader has is of the same kind.
        | ("java/util/Enumeration", "nextElement", 1) => (0, false),
        ("java/net/URL", "<init>", 2) | ("okhttp3/HttpUrl$Companion", "get" | "parse", 2) => {
            (1, false)
        }
        ("java/lang/System", "getProperty", 2)
        | ("java/util/Objects", "requireNonNullElse" | "toString", 2) => (1, true),
        ("java/util/Properties", "getProperty", 3) | ("java/util/Map", "getOrDefault", 3) => {
            (2, true)
        }
        _ => return None,
    })
}

#[derive(Default)]
struct PasswordFacts {
    factories: OnceCell<BTreeMap<String, Option<Algorithm>>>,
    open_prf: OnceCell<bool>,
}

/// Reads one class.
struct Reading<'a, 'b> {
    file: &'b File<'b>,
    /// What libraries were called before their names were shortened.
    libraries: Option<&'b Libraries<'b>>,
    class: &'b Class<'a>,
    evidence: Evidence,
    /// The method that is being read.
    method: &'a str,
    /// How many texts are being put together out of each other.
    depth: Cell<usize>,
    /// The parts of the class's texts that have marks for others in them.
    recipes: &'b [&'a str],
    password: &'b PasswordFacts,
}

/// Texts that are put together out of others that are put together are followed
/// this far.
const MAX_DEPTH: usize = 4;
/// Real ones have three or five pieces.
const MAX_PIECES: usize = 32;

/// A text that is put together, and the place that stands for it.
#[derive(Clone)]
struct Whole<'a> {
    place: Place,
    pieces: Vec<Section<'a>>,
}

/// A piece of such a text.
#[derive(Clone)]
enum Section<'a> {
    Text(String),
    From(From<'a>),
}

/// Where in a method a name is written.
#[derive(Clone, Copy, Default)]
struct Spot {
    line: Option<u32>,
    /// The call it is for, where that gets more than one.
    call: Option<u32>,
}

impl Spot {
    fn of(line: Option<u32>) -> Self {
        Self { line, call: None }
    }
}

/// Where the texts of a value come from.
#[derive(Default, Clone)]
struct From<'a> {
    texts: BTreeSet<&'a str>,
    /// And whether each is an array.
    places: BTreeSet<(Place, bool)>,
    open: bool,
    /// Those of the places that are put together here, and what their pieces
    /// say by themselves.
    wholes: Vec<Whole<'a>>,
    parts: BTreeSet<&'a str>,
}

/// A method, and what is known of its arrays.
struct Followed<'a, 'b> {
    of: &'b Member<'a>,
    flow: &'b Flow<'a>,
    /// The types of its parameters, with the object itself as the first.
    parameters: Vec<&'a str>,
    /// Where arrays that were made here are given to, by where they were made.
    /// Others can put something into them there.
    given: BTreeMap<u32, BTreeSet<Place>>,
    /// Arrays that something unknown can write into.
    loose: BTreeSet<u32>,
}

impl<'a, 'b> Reading<'a, 'b> {
    fn new(
        file: &'b File<'b>,
        class: &'b Class<'a>,
        evidence: Evidence,
        libraries: Option<&'b Libraries<'b>>,
        password: &'b PasswordFacts,
    ) -> Self {
        Self {
            libraries,
            file,
            class,
            evidence,
            method: "",
            depth: Cell::new(0),
            recipes: &[],
            password,
        }
    }

    /// What a class is called in its library, if it is of one that is known.
    fn original<'n>(&self, class: &'n str) -> Cow<'n, str> {
        match self.libraries.and_then(|known| known.class(class)) {
            Some(name) => Cow::Owned(library(&name).unwrap_or(&name).to_owned()),
            None => Cow::Borrowed(library(class).unwrap_or(class)),
        }
    }

    /// See `passes`, by what the library calls it.
    fn passes(&self, call: &Call) -> Option<(usize, bool)> {
        let known = self.libraries;
        let name = known.and_then(|known| known.method(call.owner, call.name));
        let name = name.unwrap_or(call.name);
        passes(&self.original(call.owner), name, call.arguments.len())
    }

    /// Of naming one place, which has all of these in it.
    fn cost(&self) -> usize {
        let source = self.class.named.source.as_ref().map_or(0, String::len);
        1 + (self.file.path.len() + self.class.name.len() + source) / 16
    }

    fn seen(&self, symbol: &str, line: Option<u32>) -> Occurrence {
        let class = name(self.class.name).replace('/', ".");
        let caller = match self.method {
            "" => class,
            method => format!("{class}.{}", name(method)),
        };
        // The line is one of the class's own file, unless many share a file.
        let source = self.class.named.source.as_ref();
        Occurrence {
            evidence: self.evidence,
            location: self.file.path.to_owned(),
            line: line.filter(|_| source.is_none()),
            symbol: symbol.to_owned(),
            caller: Some(caller).filter(|caller| !caller.is_empty()),
            source: source.map(|file| match line {
                Some(line) => format!("{file}:{line}"),
                None => file.clone(),
            }),
        }
    }

    /// `None` when nothing more is kept.
    fn place(
        &self,
        program: &mut Program,
        (class, name, kind): (&str, &str, &str),
        part: Part,
    ) -> Option<Place> {
        let budget = self.file.budget;
        budget.spend(1 + (class.len() + name.len() + kind.len()) / 4)?;
        if program.is_full() {
            return None;
        }
        Some(Place {
            class: program.number(class),
            name: program.number(name),
            kind: program.number(kind),
            part,
        })
    }

    fn declare(&self, program: &mut Program) {
        if program.is_full() {
            return;
        }
        let class = program.number(self.class.name);
        let above = self.class.above.iter().map(|name| program.number(name));
        let above = above.collect();
        program.class(class, above);
        for member in self.class.fields.iter().chain(&self.class.methods) {
            let about_texts = [
                "String;",
                "CharSequence;",
                "Object;",
                "net/Uri;",
                "net/URI;",
                "net/URL;",
                "HttpUrl;",
            ]
            .iter()
            .any(|end| member.kind.contains(end));
            if about_texts && !program.is_full() {
                let (name, kind) = (program.number(member.name), program.number(member.kind));
                let is_field = !member.kind.starts_with('(');
                program.declare(class, name, kind, !is_field && member.is_open());
                // Whoever starts the program calls this one.
                if member.name == "main" && member.kind == "([Ljava/lang/String;)V" {
                    program.opens(Place {
                        class,
                        name,
                        kind,
                        part: Part::Parameter(0),
                    });
                }
            }
        }
        // A method that is passed on is called with who knows what.
        for (owner, name, kind) in self.class.handles() {
            // What makes it knows a part of what it gets, see `binds`.
            if self.is_inner(owner, name) {
                continue;
            }
            for (index, _) in texts_of(kind) {
                // It isn't known here whether there is an object before them.
                for index in [index, index + 1] {
                    let part = Part::Parameter(index);
                    let Some(place) = self.place(program, (owner, name, kind), part) else {
                        return;
                    };
                    program.opens(place);
                }
            }
        }
    }

    /// Whether a method is the body of a function without a name.
    fn is_inner(&self, owner: &str, name: &str) -> bool {
        owner == self.class.name
            && (name.starts_with("lambda$")
                || name.contains("$lambda$")
                || name.contains("$anonfun$"))
    }

    /// The body of a function without a name gets what it uses of the method
    /// around it, and after that whatever it is called with.
    fn binds(
        &self,
        into: &mut Cryptography,
        method: &Followed<'a, '_>,
        call: &Call<'a>,
        spot: Spot,
    ) -> Option<()> {
        let given = self.class.binding(call.index).unwrap_or_default();
        self.file.budget.spend(given.len())?;
        for constant in given {
            let Constant::Handle(_, member) = self.class.get(*constant) else {
                continue;
            };
            let Some(inner) = self.class.member(member) else {
                continue;
            };
            if !self.is_inner(inner.0, inner.1) {
                continue;
            }
            self.file.budget.spend(inner.2.len())?;
            let methods = &self.class.methods;
            self.file.budget.spend(methods.len())?;
            let of = methods
                .iter()
                .find(|own| (own.name, own.kind) == (inner.1, inner.2));
            // The object itself is counted if there is one.
            let own = u16::from(of.is_some_and(|of| !of.is_static()));
            for (index, kind) in texts_of(inner.2) {
                let index = index + own;
                let program = &mut into.java.program;
                let Some(to) = self.place(program, inner, Part::Parameter(index)) else {
                    break;
                };
                match call.arguments.get(usize::from(index)) {
                    Some(value) => self.flows(into, method, value, (to, kind == TEXTS), spot),
                    None => program.opens(to),
                }
            }
        }
        Some(())
    }

    /// Everything a value can be, seen from outside of its method.
    fn from(
        &self,
        into: &mut Cryptography,
        method: &Followed<'a, '_>,
        value: &Value<'a>,
        spot: Spot,
    ) -> From<'a> {
        let mut from = self.of(&mut into.java.program, method, value);
        let parts = std::mem::take(&mut from.parts);
        for whole in std::mem::take(&mut from.wholes) {
            self.joins(into, whole, &parts, spot);
        }
        if from.open {
            from.texts.extend(parts);
        }
        from
    }

    fn of(&self, program: &mut Program, method: &Followed<'a, '_>, value: &Value<'a>) -> From<'a> {
        let mut from = From::default();
        let whole = self.sources(program, method, value, &mut from);
        from.open |= whole.is_none();
        from
    }

    /// Have the program put a text together, with the texts of its pieces
    /// written here.
    fn joins(&self, into: &mut Cryptography, whole: Whole<'a>, parts: &BTreeSet<&str>, spot: Spot) {
        if into.java.program.is_full() {
            return;
        }
        let write = |into: &mut Cryptography, texts: &BTreeSet<&str>| {
            let mut written = Vec::new();
            for text in texts {
                if let Some(origin) = self.origin(into, spot) {
                    written.push((into.java.program.number(text), origin));
                }
            }
            written
        };
        let mut pieces = Vec::new();
        for piece in whole.pieces {
            pieces.push(match piece {
                Section::Text(text) => Piece::Text(text.into()),
                Section::From(from) => {
                    for inner in from.wholes {
                        self.joins(into, inner, parts, spot);
                    }
                    let places = from.places.into_iter().map(|(place, _)| place);
                    Piece::Any(write(into, &from.texts), places.collect())
                }
            });
        }
        // Something in it has to say where it is written.
        pieces.push(Piece::Any(write(into, &BTreeSet::from([""])), Vec::new()));
        let otherwise = write(into, parts);
        into.java.program.joins(whole.place, pieces, otherwise);
    }

    /// `None` when that is too much work.
    fn sources(
        &self,
        program: &mut Program,
        method: &Followed<'a, '_>,
        value: &Value<'a>,
        from: &mut From<'a>,
    ) -> Option<()> {
        let budget = self.file.budget;
        let mut waiting: Vec<Source> = value.sources().collect();
        let mut seen = BTreeSet::new();
        budget.spend(waiting.len())?;
        while let Some(source) = waiting.pop() {
            if !seen.insert(source) {
                continue;
            }
            match source {
                Source::Nothing => {}
                Source::Unknown | Source::Number(_) | Source::Class(_) => from.open = true,
                Source::Text(text) => {
                    from.texts.insert(text);
                }
                Source::Parameter(_) | Source::Field(..) => {
                    from.places.insert(self.held(program, method, source)?);
                }
                Source::Made(at) => {
                    if let Some(constructor) = method.flow.gstrings.get(&at) {
                        let assembled = constructor.and_then(|constructor| {
                            let pieces = self.gstring(method, constructor)?;
                            self.whole_from(program, method, at, pieces)
                        });
                        if let Some(whole) = assembled {
                            from.places.insert((whole.place, false));
                            from.wholes.push(whole);
                        } else {
                            from.open = true;
                        }
                        continue;
                    }
                    let given = method.given.get(&at).into_iter().flatten();
                    from.places.extend(given.map(|place| (*place, false)));
                    let is_address = method.flow.addresses.contains(&at);
                    from.open |= method.loose.contains(&at) && !is_address;
                    let items = method.flow.items.get(&at);
                    if let Some(items) = items {
                        let before = waiting.len();
                        waiting.extend(items.sources());
                        budget.spend(waiting.len() - before)?;
                    }
                    let Some(call) = method.flow.calls.get(&at) else {
                        from.open |= items.is_none();
                        continue;
                    };
                    if let Some(known) = self.put_together(method.flow, call) {
                        // The rest of an address doesn't change how to get to it.
                        if let Some(start) = known.iter().find_map(|part| names::scheme(part)) {
                            from.texts.insert(start);
                            continue;
                        }
                        from.parts.extend(known);
                        match self.whole(program, method, at, call) {
                            Some(whole) => {
                                from.places.insert((whole.place, false));
                                from.wholes.push(whole);
                            }
                            None => from.open = true,
                        }
                        continue;
                    }
                    if call.owner.is_empty() {
                        from.open = true;
                        continue;
                    }
                    if is_inside(call.owner, call.name) {
                        continue;
                    }
                    if let Some((index, open)) = self.passes(call) {
                        from.open |= open;
                        let before = waiting.len();
                        waiting.extend(call.arguments[index].sources());
                        budget.spend(waiting.len() - before)?;
                        continue;
                    }
                    from.places.insert(self.returned(program, call)?);
                }
            }
        }
        Some(())
    }

    /// A text that is put together out of pieces that can all be followed.
    fn whole(
        &self,
        program: &mut Program,
        method: &Followed<'a, '_>,
        at: u32,
        call: &Call<'a>,
    ) -> Option<Whole<'a>> {
        if self.depth.get() >= MAX_DEPTH {
            return None;
        }
        let pieces = if call.owner.is_empty() {
            self.recipe(call)?
        } else if call.name == "concat" {
            call.arguments.iter().cloned().map(Err).collect()
        } else {
            self.builder(method.flow, at, call)?
        };
        self.whole_from(program, method, at, pieces)
    }

    fn whole_from(
        &self,
        program: &mut Program,
        method: &Followed<'a, '_>,
        at: u32,
        pieces: Vec<Result<String, Value<'a>>>,
    ) -> Option<Whole<'a>> {
        if self.depth.get() >= MAX_DEPTH || pieces.len() > MAX_PIECES {
            return None;
        }
        self.depth.set(self.depth.get() + 1);
        let pieces = pieces.into_iter().map(|piece| match piece {
            Ok(text) => Some(Section::Text(text)),
            Err(value) => {
                if let Value::One(Source::Number(number)) = value {
                    return Some(Section::Text(number.to_string()));
                }
                let from = self.of(program, method, &value);
                (!from.open).then_some(Section::From(from))
            }
        });
        let pieces: Option<Vec<_>> = pieces.collect();
        self.depth.set(self.depth.get() - 1);
        let own = format!("{}+{at}", method.of.kind);
        let place = self.place(
            program,
            (self.class.name, method.of.name, &own),
            Part::Returned,
        )?;
        Some(Whole {
            place,
            pieces: pieces?,
        })
    }

    /// Groovy stores the text between values and the values in separate arrays.
    fn gstring(
        &self,
        method: &Followed<'a, '_>,
        constructor: u32,
    ) -> Option<Vec<Result<String, Value<'a>>>> {
        let flow = method.flow;
        let [_, Value::One(Source::Made(values)), Value::One(Source::Made(strings))] =
            flow.calls.get(&constructor)?.arguments.as_slice()
        else {
            return None;
        };
        if [values, strings].into_iter().any(|at| {
            flow.scattered.contains(at)
                || method.loose.contains(at)
                || method.given.contains_key(at)
        }) {
            return None;
        }
        let count = flow.array_lengths.get(values).copied().flatten()?;
        let parts = flow.array_lengths.get(strings).copied().flatten()?;
        if count >= MAX_PIECES / 2 || parts != count + 1 {
            return None;
        }
        self.file.budget.spend(parts + count)?;
        let mut pieces = Vec::new();
        for index in 0..parts as i32 {
            pieces.push(Err(flow.placed.get(&(*strings, index))?.clone()));
            if index < count as i32 {
                pieces.push(Err(flow.placed.get(&(*values, index))?.clone()));
            }
        }
        Some(pieces)
    }

    /// The pieces that newer compilers write as one text with marks in it.
    fn recipe(&self, call: &Call<'a>) -> Option<Vec<Result<String, Value<'a>>>> {
        let mut given = self.class.binding(call.index)?.iter().map(|constant| {
            match self.class.get(*constant) {
                Constant::String(text) => self.class.text(text),
                _ => None,
            }
        });
        let recipe = given.next()??;
        let mut arguments = call.arguments.iter();
        let mut pieces = Vec::new();
        let mut text = String::new();
        for c in recipe.chars() {
            // No name is as long, and few constants can make a very long text.
            if text.len() > MAX_LENGTH || pieces.len() > MAX_PIECES {
                return None;
            }
            match c {
                '\u{1}' => {
                    if !text.is_empty() {
                        pieces.push(Ok(std::mem::take(&mut text)));
                    }
                    pieces.push(Err(arguments.next()?.clone()));
                }
                '\u{2}' => text.push_str(given.next()??),
                _ => text.push(c),
            }
        }
        pieces.push(Ok(text));
        Some(pieces)
    }

    /// The pieces that a `StringBuilder` was given one after the other. `None`
    /// if something else could have been done with it.
    fn builder(
        &self,
        flow: &Flow<'a>,
        at: u32,
        call: &Call<'a>,
    ) -> Option<Vec<Result<String, Value<'a>>>> {
        self.file.budget.spend(flow.calls.len())?;
        let only = |value: &Value<'a>| match value {
            Value::One(source) => Some(*source),
            Value::Many(_) => None,
        };
        let mut chain = BTreeSet::from([at]);
        let mut pieces = Vec::new();
        let mut on = only(call.arguments.first()?)?;
        loop {
            let Source::Made(place) = on else {
                return None;
            };
            if !chain.insert(place) || chain.len() > MAX_PIECES + 2 {
                return None;
            }
            let Some(earlier) = flow.calls.get(&place) else {
                break;
            };
            if !is_builder(earlier) || earlier.name != "append" {
                return None;
            }
            let part = earlier.arguments.get(1)?;
            let kind = &earlier.kind[..earlier.kind.find(')')?];
            pieces.push(match (kind, part) {
                ("(C", Value::One(Source::Number(number))) => {
                    Ok(char::from_u32(u32::try_from(*number).ok()?)?.to_string())
                }
                ("(I" | "(Ljava/lang/String;" | "(Ljava/lang/Object;", _)
                | ("(Ljava/lang/CharSequence;", _) => Err(part.clone()),
                _ => return None,
            });
            on = only(earlier.arguments.first()?)?;
        }
        // The text itself is anyone's.
        let is_own = |made| made != at && chain.contains(&made);
        // Others can find it in a field or an array.
        let shared = flow.fields.values().chain(&flow.inside);
        for value in shared.chain(&flow.returned).chain(&flow.lost) {
            self.file.budget.spend(value.sources().count())?;
            let mut sources = value.sources();
            if sources.any(|source| matches!(source, Source::Made(made) if is_own(made))) {
                return None;
            }
        }
        // Whatever else has it could change it, except for what makes it.
        for (place, other) in &flow.calls {
            for (index, value) in other.arguments.iter().enumerate() {
                self.file.budget.spend(1)?;
                let has = value.sources().any(|source| match source {
                    Source::Made(made) => is_own(made),
                    _ => false,
                });
                if !has || chain.contains(place) {
                    continue;
                }
                if index > 0 || !is_builder(other) || other.name != "<init>" {
                    return None;
                }
                match other.kind {
                    "()V" | "(I)V" => {}
                    "(Ljava/lang/String;)V" => pieces.push(Err(other.arguments.get(1)?.clone())),
                    _ => return None,
                }
            }
        }
        pieces.reverse();
        Some(pieces)
    }

    /// The parts of a text that is put together when it runs which say by
    /// themselves what it names. `None` if it is another call.
    fn put_together(&self, flow: &Flow<'a>, call: &Call<'a>) -> Option<Vec<&'a str>> {
        if call.owner.is_empty() {
            if call.name != "makeConcatWithConstants" {
                return None;
            }
            let (owner, method, _) = self.class.bootstrap(call.index)?;
            if owner != "java/lang/invoke/StringConcatFactory" || method != call.name {
                return None;
            }
            // The text has a mark for each part that comes later.
            if let Some(parts) = self.own_parts(call) {
                return Some(parts);
            }
            let recipes = self.recipes;
            // Whoever has nothing left to spend says so by itself.
            let is_paid = self.file.budget.spend(recipes.len()).is_some();
            return Some(recipes.iter().copied().filter(|_| is_paid).collect());
        }
        let budget = self.file.budget;
        let texts = |value: &Value<'a>| {
            // They are looked at twice, one by one.
            let is_paid = budget.spend(value.sources().count() * 4).is_some();
            let texts = value.sources().filter(|_| is_paid);
            let texts = texts.filter_map(|source| match source {
                Source::Text(text) if says_enough(text) => Some(text),
                _ => None,
            });
            texts.collect::<Vec<_>>()
        };
        if let ("java/lang/String", "concat") = (call.owner, call.name) {
            return Some(call.arguments.first().map(texts).unwrap_or_default());
        }
        if let ("java/lang/String", "format" | "formatted") = (call.owner, call.name) {
            // Those with a language have the text after it.
            let format = usize::from(call.kind.starts_with("(Ljava/util/Locale;"));
            return Some(call.arguments.get(format).map(texts).unwrap_or_default());
        }
        if !is_builder(call) || call.name != "toString" {
            return None;
        }
        // From the last part back to the first.
        let (mut call, mut parts) = (call, Vec::new());
        for _ in 0..100 {
            if let Some(part) = call.arguments.get(1).filter(|_| call.name == "append") {
                parts.extend(texts(part));
            }
            let before = call.arguments.first().and_then(|on| on.sources().next());
            let Some(Source::Made(at)) = before else {
                break;
            };
            match flow.calls.get(&at).filter(|earlier| is_builder(earlier)) {
                Some(earlier) => call = earlier,
                None => {
                    // `new StringBuilder("https://")`
                    let is_paid = budget.spend(flow.calls.len()).is_some();
                    let mut calls = flow.calls.values().filter(|_| is_paid);
                    let made = calls.find(|other| {
                        let on = other.arguments.first();
                        other.name == "<init>" && on == Some(&Value::One(Source::Made(at)))
                    });
                    parts.extend(
                        made.and_then(|made| made.arguments.get(1))
                            .into_iter()
                            .flat_map(texts),
                    );
                    break;
                }
            }
        }
        parts.reverse();
        Some(parts)
    }

    /// The parts of the text that this call has the marks of, with what is
    /// given for them. `None` if it can't be told which text that is.
    fn own_parts(&self, call: &Call<'a>) -> Option<Vec<&'a str>> {
        let recipe = self.recipe_text(call)?;
        let budget = self.file.budget;
        budget.spend(1 + recipe.len() / 4)?;
        let mut parts: Vec<_> = recipe.split('\u{1}').collect();
        for value in &call.arguments {
            budget.spend(value.sources().count())?;
            parts.extend(value.sources().filter_map(|source| match source {
                Source::Text(text) => Some(text),
                _ => None,
            }));
        }
        parts.retain(|part| says_enough(part));
        Some(parts)
    }

    fn needs_recipes(&self, call: &Call) -> bool {
        call.owner.is_empty()
            && call.name == "makeConcatWithConstants"
            && matches!(
                self.class.bootstrap(call.index),
                Some((
                    "java/lang/invoke/StringConcatFactory",
                    "makeConcatWithConstants",
                    _
                ))
            )
            && self.recipe_text(call).is_none()
    }

    fn recipe_text(&self, call: &Call) -> Option<&'a str> {
        let Constant::String(text) = self.class.get(*self.class.binding(call.index)?.first()?)
        else {
            return None;
        };
        self.class.text(text)
    }

    /// The parts of all such texts in the class.
    fn recipes(&self) -> Vec<&'a str> {
        let constants = &self.class.constants;
        if self.file.budget.spend(constants.len()).is_none() {
            return Vec::new();
        }
        let parts = self
            .class
            .texts()
            .filter(|text| text.len() < 200 && text.contains('\u{1}'));
        parts
            .flat_map(|text| text.split('\u{1}'))
            .filter(|part| says_enough(part))
            .collect()
    }

    /// The place of a parameter or a field, and whether it is an array.
    fn held(
        &self,
        program: &mut Program,
        method: &Followed<'a, '_>,
        source: Source<'a>,
    ) -> Option<(Place, bool)> {
        match source {
            Source::Parameter(index) => {
                let own = (self.class.name, method.of.name, method.of.kind);
                let place = self.place(program, own, Part::Parameter(index))?;
                let kind = method.parameters.get(usize::from(index));
                Some((place, kind == Some(&TEXTS)))
            }
            Source::Field(class, name, kind) => {
                let place = self.place(program, (class, name, kind), Part::Field)?;
                Some((place, kind == TEXTS))
            }
            _ => None,
        }
    }

    /// The place of what a call gives back, and whether it is an array.
    fn returned(&self, program: &mut Program, call: &Call) -> Option<(Place, bool)> {
        let of = (call.owner, call.name, call.kind);
        let place = self.place(program, of, Part::Returned)?;
        Some((place, call.kind.ends_with(")[Ljava/lang/String;")))
    }

    /// The parameters of a call that get texts, or arrays of them.
    fn given(&self, program: &mut Program, call: &Call<'a>) -> Option<Vec<(usize, Place, bool)>> {
        self.file.budget.spend(1 + call.kind.len() / 4)?;
        // The types leave out the object itself.
        let offset = call.arguments.len() - types(call.kind).map_or(0, |(all, _)| all.len());
        let mut given = Vec::new();
        for (index, kind) in texts_of(call.kind) {
            let index = index + u16::try_from(offset).ok()?;
            let of = (call.owner, call.name, call.kind);
            let place = self.place(program, of, Part::Parameter(index))?;
            given.push((usize::from(index), place, kind == TEXTS));
        }
        Some(given)
    }

    /// Where a method of the program's own turns the check of certificates off.
    /// Many libraries have a class that does, for whoever wants that.
    fn unchecked(
        &self,
        into: &mut Cryptography,
        of: &Member<'a>,
        code: &Code,
        flow: &Flow<'a>,
        ways: impl FnOnce(&[u32]) -> Option<Ways>,
    ) {
        if self.evidence != Evidence::OwnCall {
            return;
        }
        let mut tell = |checks: Checks, symbol: &str, at: u32, is_certain: bool| {
            if is_certain {
                let place = self.seen(symbol, line(code, at));
                into.found_checked(checks, place);
            } else {
                into.missed(self.file.path, MAYBE);
            }
        };
        // The one of a class below runs this one too, and it is told there.
        let is_bridge = of.flags & 0x40 != 0;
        if let Some(asked) = checks::asked(of.name, of.kind).filter(|_| !is_bridge) {
            let verdict = checks::body(asked, flow, ways).and_then(|body| asked.verdict(&body));
            if let Some(is_certain) = verdict {
                tell(asked.turns(), asked.symbol(), 0, is_certain);
            }
        }
        for (at, call) in &flow.calls {
            if self.file.budget.spend(1 + call.arguments.len()).is_none() {
                return;
            }
            let owner = self.original(call.owner);
            if let Some((symbol, when, checks)) =
                checks::setting_called(self.class.name, &owner, call)
            {
                match checks::is_off(when, call.arguments.last()) {
                    Some(true) => tell(checks, symbol, *at, true),
                    None => tell(checks, symbol, *at, false),
                    Some(false) => {}
                }
            }
            if let ("java/lang/System", "setProperty", [name, value]) =
                (call.owner, call.name, &call.arguments[..])
            {
                if *name == Value::One(Source::Text(checks::PROPERTY)) {
                    match value {
                        Value::One(Source::Text("" | "true")) => {
                            tell(Checks::HostnameOff, "System.setProperty", *at, true);
                        }
                        Value::One(Source::Text(_)) => {}
                        _ => tell(Checks::HostnameOff, "System.setProperty", *at, false),
                    }
                }
            }
            if call.name == "<init>" {
                if let Some((symbol, checks)) = checks::open_class(&owner, None) {
                    tell(checks, symbol, *at, true);
                }
            }
        }
        // Constants of such a class, wherever they go.
        let calls = flow.calls.iter();
        let given =
            calls.flat_map(|(at, call)| call.arguments.iter().map(move |value| (*at, value)));
        let kept = flow.fields.values().chain(&flow.returned);
        for (at, value) in given.chain(kept.map(|value| (0, value))) {
            if self.file.budget.spend(value.sources().count()).is_none() {
                return;
            }
            for source in value.sources() {
                let Source::Field(class, field, _) = source else {
                    continue;
                };
                let open = checks::open_class(&self.original(class), Some(field));
                if let Some((symbol, checks)) = open {
                    tell(checks, symbol, at, matches!(value, Value::One(_)));
                }
            }
        }
    }

    fn factory_fields(&self) -> BTreeMap<String, Option<Algorithm>> {
        let mut fields = BTreeMap::new();
        if self.class.constants.is_empty() {
            return fields;
        }
        let budget = self.file.budget;
        if budget.spend(self.class.fields.len()).is_none() {
            return fields;
        }
        // Only what can't be set again is what it was set to.
        let last = self.class.fields.iter().filter(|field| {
            field.flags & 0x10 != 0 && field.kind == "Ljavax/crypto/SecretKeyFactory;"
        });
        let last: HashSet<_> = last.map(|field| field.name).collect();
        if last.is_empty() {
            return fields;
        }
        for method in &self.class.methods {
            if budget.spend(1).is_none() {
                return BTreeMap::new();
            }
            let Some(code) = &method.code else { continue };
            let Some(flow) = follow(self.class, code, method.is_static(), method.kind, budget)
            else {
                return BTreeMap::new();
            };
            for ((owner, field, kind), value) in &flow.fields {
                if budget.spend(1 + field.len() / 4).is_none() {
                    return BTreeMap::new();
                }
                if *owner == self.class.name
                    && *kind == "Ljavax/crypto/SecretKeyFactory;"
                    && last.contains(field)
                {
                    let algorithm = self.factory_algorithm(&flow, value, false, 3);
                    fields
                        .entry((*field).to_owned())
                        .and_modify(|prior| {
                            if *prior != algorithm {
                                *prior = None;
                            }
                        })
                        .or_insert(algorithm);
                }
            }
        }
        fields
    }

    fn factory_algorithm(
        &self,
        flow: &Flow<'a>,
        value: &Value<'a>,
        fields: bool,
        depth: usize,
    ) -> Option<Algorithm> {
        self.file.budget.spend(1)?;
        let depth = depth.checked_sub(1)?;
        match value {
            Value::One(Source::Field(owner, field, kind))
                if fields && *owner == self.class.name =>
            {
                self.file.budget.spend(1 + field.len() / 4)?;
                if *kind != "Ljavax/crypto/SecretKeyFactory;" {
                    return None;
                }
                self.password
                    .factories
                    .get_or_init(|| self.factory_fields())
                    .get(*field)
                    .copied()
                    .flatten()
            }
            Value::One(Source::Made(factory)) => {
                let call = flow.calls.get(factory)?;
                if (call.owner, call.name) != (SECRET_FACTORY, "getInstance") {
                    return None;
                }
                match call.arguments.first()? {
                    Value::One(Source::Text(name)) => password_derivation(name),
                    Value::One(Source::Made(algorithm)) => {
                        let call = flow.calls.get(algorithm)?;
                        if (call.owner, call.name) == (SECRET_FACTORY, "getAlgorithm") {
                            self.factory_algorithm(flow, call.arguments.first()?, fields, depth)
                        } else {
                            None
                        }
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn sets_password_prf(&self, owner: &str, name: &str) -> bool {
        if name != "setAlgorithm" {
            return false;
        }
        let is_pbkdf2 =
            |class| password::encoder(&self.original(class)) == Some(password::Encoder::Pbkdf2);
        is_pbkdf2(owner)
            || owner == self.class.name
                && self
                    .class
                    .above
                    .first()
                    .is_some_and(|class| is_pbkdf2(class))
    }

    fn password_receiver(
        &self,
        of: &Member<'a>,
        flow: &Flow<'a>,
        call: &Call<'a>,
    ) -> Option<Source<'a>> {
        match call.arguments.first()? {
            Value::One(receiver @ Source::Made(at))
                if flow.calls.get(at).is_none_or(|made| {
                    password::pbkdf2_preset(made.name).is_some()
                        && password::encoder(&self.original(made.owner))
                            == Some(password::Encoder::Pbkdf2)
                }) =>
            {
                Some(*receiver)
            }
            Value::One(Source::Parameter(0)) if of.name == "<init>" => Some(Source::Parameter(0)),
            _ => None,
        }
    }

    fn class_changes_password_prf(&self) -> bool {
        *self.password.open_prf.get_or_init(|| {
            let budget = self.file.budget;
            if budget.spend(self.class.constants.len()).is_none() {
                return true;
            }
            if self
                .class
                .handles()
                .any(|(owner, name, _)| self.sets_password_prf(owner, name))
            {
                return true;
            }
            if !self
                .class
                .called()
                .any(|(owner, name)| self.sets_password_prf(owner, name))
            {
                return false;
            }
            for method in &self.class.methods {
                let Some(code) = &method.code else { continue };
                let Some(flow) = follow(self.class, code, method.is_static(), method.kind, budget)
                else {
                    return true;
                };
                if budget.spend(flow.calls.len()).is_none()
                    || flow.calls.values().any(|call| {
                        self.sets_password_prf(call.owner, call.name)
                            && self.password_receiver(method, &flow, call).is_none()
                    })
                {
                    return true;
                }
            }
            false
        })
    }

    /// `None` when it is too much work.
    fn method(
        &self,
        into: &mut Cryptography,
        of: &Member<'a>,
        code: &Code,
        flow: &Flow<'a>,
    ) -> Option<()> {
        let budget = self.file.budget;
        budget.spend(flow.calls.len())?;
        into.java_sets_groups |= flow.calls.values().any(|call| {
            match (call.owner, call.name, call.arguments.as_slice()) {
                ("java/lang/System", "setProperty", [Value::One(Source::Text(name)), _]) => {
                    runtime::groups(name)
                }
                ("javax/net/ssl/SSLParameters", "setNamedGroups", _) => true,
                _ => false,
            }
        });
        budget.spend(of.kind.len())?;
        let (parameters, back) = types(of.kind)?;
        if libraries::scrypt_parameters(&parameters, back) {
            if let Some(scrypt) = named("scrypt") {
                into.found(
                    scrypt,
                    None,
                    Occurrence {
                        evidence: Evidence::Linked,
                        ..self.seen("scrypt parameter type", line(code, 0))
                    },
                );
            }
        }
        let own = (!of.is_static()).then_some("L;");
        let mut method = Followed {
            of,
            flow,
            parameters: own.into_iter().chain(parameters).collect(),
            given: BTreeMap::new(),
            loose: BTreeSet::new(),
        };
        self.arrays(into, &mut method)?;
        let method = method;
        let parameters = parameters_of(flow);
        let mut password_specs = BTreeMap::new();
        let mut prf_receivers = BTreeSet::new();
        let mut open_prf = false;
        for call in flow.calls.values() {
            budget.spend(1)?;
            if call.name == "<init>" && pbe_spec(call.owner) {
                if let Some(Value::One(Source::Made(object))) = call.arguments.first() {
                    let rounds = match call.arguments.get(3) {
                        Some(Value::One(Source::Number(number))) => Some(*number),
                        _ => None,
                    };
                    password_specs
                        .entry(*object)
                        .and_modify(|rounds| *rounds = None)
                        .or_insert(rounds);
                }
            }
            if self.sets_password_prf(call.owner, call.name) {
                if let Some(receiver) = self.password_receiver(of, flow, call) {
                    prf_receivers.insert(receiver);
                } else {
                    open_prf = true;
                }
            }
        }
        let line = |at: u32| line(code, at);
        let mut rotations = Rotations::default();
        for (at, call) in &flow.calls {
            if into.java.program.is_full() {
                break;
            }
            budget.spend(self.cost())?;
            if let Some(rotation) = numbers::rotation(call) {
                rotations.push(rotation, *at);
            }
            if call.owner.is_empty() {
                self.binds(into, &method, call, Spot::of(line(*at)))?;
                // It makes an object for an interface, with one method.
                let made = call.kind.rsplit_once(")L").map(|(_, made)| made);
                if let Some(made) = made.and_then(|made| made.strip_suffix(';')) {
                    let program = &mut into.java.program;
                    let (class, name) = (program.number(made), program.number(call.name));
                    program.made_later(class, name);
                }
                continue;
            }
            let owner = self.original(call.owner);
            let known = self
                .libraries
                .and_then(|known| known.method(call.owner, call.name));
            match looked_up(flow, call, budget) {
                Some(LookedUp::Algorithm) => chosen(into, self.file.path),
                Some(LookedUp::Anything) => into.missed(self.file.path, LOOKED_UP),
                None => {}
            }
            self.field_queries(into, flow, call)?;
            let called = known.unwrap_or(call.name);
            if owner == SECRET_FACTORY && called == "generateSecret" {
                if let [factory, spec] = call.arguments.as_slice() {
                    let rounds = match spec {
                        Value::One(Source::Made(object)) => password_specs.get(object),
                        _ => None,
                    };
                    let algorithm = self.factory_algorithm(flow, factory, true, 5).or_else(|| {
                        matches!(
                            password::encoder(self.class.name),
                            Some(password::Encoder::Pbkdf2)
                        )
                        .then(|| named("PBKDF2"))
                        .flatten()
                    });
                    if let Some(algorithm) = algorithm {
                        let place = self.seen("SecretKeyFactory.generateSecret", line(*at));
                        password_use(into, algorithm, place, rounds.copied().flatten());
                    } else if !password_specs.is_empty()
                        || matches!(spec, Value::One(Source::Field(_, _, kind)) if kind.strip_prefix('L').and_then(|kind| kind.strip_suffix(';')).is_some_and(pbe_spec))
                    {
                        into.missed(
                            self.file.path,
                            "uses a PBE key specification with a factory chosen when it runs",
                        );
                    }
                }
            }
            if let Some(encoder) =
                password::encoder(&owner).filter(|encoder| encoder.configures(called))
            {
                let descriptors = types(call.kind)?.0;
                let offset = call.arguments.len().checked_sub(descriptors.len())?;
                let argument = |index: usize| {
                    let mut value = password::Argument::default();
                    if let Some(before) = descriptors.get(index) {
                        let kind = before
                            .strip_prefix('L')
                            .and_then(|kind| kind.strip_suffix(';'));
                        value = password::Argument::typed(kind.unwrap_or_default(), "");
                        value.integer = *before == "I";
                    }
                    match call
                        .arguments
                        .get(index + offset)
                        .filter(|_| index < descriptors.len())
                    {
                        Some(Value::One(Source::Number(number))) => value.number = Some(*number),
                        Some(Value::One(Source::Field(owner, field, _))) => {
                            value.digest = password::Argument::typed(owner, field).digest;
                        }
                        _ => {}
                    }
                    value
                };
                let place = self.seen(&libraries::symbol(&owner, called), line(*at));
                if called == "<init>" && !encoder.constructor(&descriptors) {
                    encoder.unrecognized(into, place);
                    continue;
                }
                let mutable_prf = encoder == password::Encoder::Pbkdf2
                    && (open_prf
                        || self.class_changes_password_prf()
                        || if called == "<init>" {
                            call.arguments.first().is_some_and(|value| match value {
                                Value::One(Source::Parameter(0)) => true,
                                Value::One(receiver) => prf_receivers.contains(receiver),
                                _ => false,
                            })
                        } else {
                            prf_receivers.contains(&Source::Made(*at))
                        });
                encoder.reads(
                    into,
                    called,
                    descriptors.len(),
                    argument,
                    mutable_prf,
                    place,
                );
                continue;
            }
            if called == "getInstance" && gives_factory(call.kind) {
                let class = into.java.program.number(&owner);
                if asks(&owner, called, call.kind, call.arguments.len()).is_none()
                    && into.keep(self.file.path.len())
                {
                    let path = self.file.path.to_owned();
                    into.java.inherited.insert((class, path));
                }
            }
            let lightweight = libraries::lightweight(&owner, called, call.kind);
            if let Some(generator) = password::bouncy(&owner).filter(|one| {
                one.parameters(called)
                    && (!matches!(one, password::Bouncy::Scrypt) || lightweight.is_some())
            }) {
                budget.spend(1 + call.kind.len() / 4)?;
                let count = types(call.kind)?.0.len();
                let offset = call.arguments.len().checked_sub(count)?;
                let mut place = self.seen(&libraries::symbol(&owner, called), line(*at));
                if lightweight.is_some() && libraries::is_same(self.class.name, &owner) {
                    place.evidence = Evidence::Linked;
                }
                generator.reads(
                    into,
                    called,
                    count,
                    |index| match call.arguments.get(index + offset) {
                        Some(Value::One(Source::Number(number))) => Some(*number),
                        _ => None,
                    },
                    place,
                );
            } else if let Some(algorithm) = lightweight {
                let symbol = libraries::symbol(&owner, called);
                let mut place = self.seen(&symbol, line(*at));
                if libraries::is_same(self.class.name, &owner) {
                    place.evidence = Evidence::Linked;
                }
                into.found(algorithm, None, place);
            } else if libraries::lightweight_owner(&owner).is_some()
                && matches!(
                    called,
                    "generate" | "salsaCore" | "processBytes" | "returnByte"
                )
            {
                self.not_told(into, &libraries::symbol(&owner, called));
            }
            let does = match libraries::is_same(self.class.name, &owner) {
                true => None,
                false => libraries::by_call(&owner, called),
            };
            for algorithm in does.into_iter().flatten() {
                let symbol = libraries::symbol(&owner, called);
                into.found(algorithm, None, self.seen(&symbol, line(*at)));
            }
            self.leaves(into, &owner, called);
            if let Some(symbol) = plain_tls(&owner, called) {
                into.found(tls(), None, self.seen(symbol, line(*at)));
            }
            if let Some(takes) = commands::starts(&owner, called) {
                self.starts(into, &method, (*at, call), takes, line(*at));
                continue;
            }
            let asked = asks(&owner, called, call.kind, call.arguments.len())
                .filter(|_| !libraries::is_own(self.class.name, &owner));
            let opens = |owner: &str, name| opens(owner, name, call, self.libraries);
            let asked = asked.or_else(|| opens(&owner, called)).or_else(|| {
                let (owner, name) = self.libraries?.moved(call.owner, call.name)?;
                opens(&owner, name)
            });
            if asked.is_none()
                && flow.dispatched.contains(at)
                && (&*owner, called) == (GROOVY_ENCODING, "digest")
            {
                chosen(into, self.file.path);
            }
            if let Some(mut asked) = asked {
                let mut others = Vec::new();
                if asked.on == UNTOLD {
                    if let Some(kinds) = parameters.kinds.get(at) {
                        others = modes(kinds);
                        let Some(on) = others.pop() else { continue };
                        asked.on = on;
                    }
                }
                let Some(value) = call.arguments.get(asked.argument) else {
                    chosen(into, self.file.path);
                    continue;
                };
                if sets_protocols(asked.symbol) {
                    let place = self.seen(asked.symbol, line(*at));
                    let array = match value {
                        Value::One(Source::Made(array))
                            if !flow.scattered.contains(array)
                                && !method.loose.contains(array)
                                && !method.given.contains_key(array) =>
                        {
                            flow.array_lengths
                                .get(array)
                                .copied()
                                .flatten()
                                .map(|len| (array, len))
                        }
                        _ => None,
                    };
                    if let Some((array, len)) = array {
                        let items = flow.placed.range((*array, 0)..=(*array, i32::MAX));
                        if self.file.budget.spend(len).is_some()
                            && items.clone().count() == len
                            && items
                                .clone()
                                .all(|(_, value)| matches!(value, Value::One(_)))
                        {
                            protocol_list(
                                into,
                                &place,
                                items
                                    .enumerate()
                                    .map(|(i, ((_, index), value))| match value {
                                        Value::One(Source::Text(text))
                                            if usize::try_from(*index) == Ok(i) =>
                                        {
                                            version(text)
                                        }
                                        _ => None,
                                    }),
                            );
                            continue;
                        }
                    }
                    protocol_list(into, &place, [None]);
                }
                let from = self.from(into, &method, value, Spot::of(line(*at)));
                // One that is written here is told with what it is for.
                if asked.on == CURVE
                    && !flow.dispatched.contains(at)
                    && from.places.is_empty()
                    && !from.open
                {
                    let is_curve = |text: &&str| curve(text).is_some();
                    if from.texts.iter().all(is_curve) {
                        continue;
                    }
                }
                if parameters.open.contains(at) {
                    into.missed(self.file.path, CHOSEN_SIZE);
                }
                let parameters = parameters.found.get(at).cloned().unwrap_or_default();
                let at = self.seen(asked.symbol, line(*at));
                let texts: Vec<_> = from.texts.into_iter().collect();
                let places = from.places.into_iter().map(|(place, _)| place).collect();
                let given = |places| (&texts[..], places, from.open);
                for on in others {
                    let asked = Asked {
                        on,
                        ..asked.clone()
                    };
                    ask(
                        into,
                        &asked,
                        given(Vec::clone(&places)),
                        parameters.clone(),
                        &at,
                    );
                }
                ask(into, &asked, given(places), parameters, &at);
                continue;
            }
            if is_platform(call.owner) {
                continue;
            }
            let given = self.given(&mut into.java.program, call)?;
            let spot = Spot {
                line: line(*at),
                call: (given.len() > 1).then_some(*at),
            };
            for (index, to, is_array) in given {
                let value = &call.arguments[index];
                self.flows(into, &method, value, (to, is_array), spot);
            }
        }
        // Salsa20/8 in scrypt starts with caller-provided words. Eight
        // quarter rounds in one method show its core without sigma.
        if rotations.salsa_rounds >= 8 {
            if let Some((at, salsa)) = rotations.salsa.zip(named("Salsa20")) {
                into.found(
                    salsa,
                    None,
                    Occurrence {
                        evidence: Evidence::Linked,
                        ..self.seen("Salsa quarter rounds", line(at))
                    },
                );
            }
        }
        for ((class, name, kind), value) in &flow.fields {
            budget.spend(self.cost())?;
            if is_text(kind) {
                let program = &mut into.java.program;
                let Some(to) = self.place(program, (class, name, kind), Part::Field) else {
                    break;
                };
                if *kind == TEXTS && *value != Value::One(Source::Nothing) {
                    self.keeps_list(into, &method, value, to);
                }
                self.flows(into, &method, value, (to, *kind == TEXTS), Spot::default());
            }
        }
        self.puts(into, &method);
        if let Some(value) = flow.returned.as_ref().filter(|_| is_text(back)) {
            let own = (self.class.name, of.name, of.kind);
            if let Some(to) = self.place(&mut into.java.program, own, Part::Returned) {
                self.flows(into, &method, value, (to, back == TEXTS), Spot::default());
            }
        }
        (!budget.is_spent()).then_some(())
    }

    /// A program is started. What it is given is taken as it is written here.
    fn starts(
        &self,
        into: &mut Cryptography,
        method: &Followed<'a, '_>,
        (at, call): (u32, &Call<'a>),
        takes: commands::Takes,
        line: Option<u32>,
    ) {
        let Some((kinds, _)) = types(call.kind) else {
            return;
        };
        let own = call.arguments.len() - kinds.len();
        let (Some(kind), Some(value)) = (kinds.first(), call.arguments.get(own)) else {
            // `builder.command().add("openssl")`
            let gives = Value::One(Source::Made(at));
            if call.kind.ends_with("List;") && self.changes(method, &gives, true) != Some(false) {
                self.runs(into, line);
            }
            return;
        };
        let spot = Spot::of(line);
        // `isWindows ? new String[] {…} : new String[] {…}`
        for source in value.sources().take(commands::MAX_COMMANDS) {
            let value = Value::One(source);
            let mut command = commands::Command {
                words: Vec::new(),
                is_line: takes == commands::Takes::Line && is_text(kind) && *kind != TEXTS,
                is_all: true,
                is_changed: false,
                from: None,
                at: self.seen("", line),
            };
            // `CommandLine.parse("openssl").addArgument("md5")`
            if call.owner.ends_with("/CommandLine") && command.is_line {
                let calls = &method.flow.calls;
                if self.file.budget.spend(calls.len()).is_none() {
                    return;
                }
                command.is_all = !calls.values().any(|call| commands::is_more(call.name));
            }
            if let Source::Field(class, name, TEXTS) = source {
                let field = (class, name, TEXTS);
                command.from = self.place(&mut into.java.program, field, Part::Field);
            }
            let whole = match command.is_line {
                true => self.word(into, method, &value, spot, 0).map(|word| {
                    command.words.push(word);
                }),
                false if is_text(kind) && *kind != TEXTS => {
                    self.adds(into, method, &value, spot, &mut command)
                }
                false => self.words(into, method, &value, spot, 0, &mut command),
            };
            if takes == commands::Takes::Program {
                command.grows();
            }
            command.is_all &= whole.is_some();
            keep_command(into, command);
        }
    }

    /// A program is started, and nothing is known of it.
    fn runs(&self, into: &mut Cryptography, line: Option<u32>) {
        let command = commands::Command {
            words: Vec::new(),
            is_line: false,
            is_all: false,
            is_changed: false,
            from: None,
            at: self.seen("", line),
        };
        keep_command(into, command);
    }

    /// Whether a list is given to anything that can put something into it, or into its
    /// start if that is asked for.
    fn changes(
        &self,
        method: &Followed<'a, '_>,
        list: &Value<'a>,
        by_itself: bool,
    ) -> Option<bool> {
        let flow = method.flow;
        self.file
            .budget
            .spend(flow.calls.len() + flow.fields.len())?;
        for call in flow.calls.values() {
            let Some(index) = call.arguments.iter().position(|other| other == list) else {
                continue;
            };
            // A text is put together, or the list is kept for a function.
            if call.owner.is_empty() {
                if !call.kind.ends_with(")Ljava/lang/String;") {
                    return Some(true);
                }
                continue;
            }
            let (kinds, _) = types(call.kind)?;
            let own = call.arguments.len() - kinds.len();
            let is_changed = match index.checked_sub(own) {
                None if call.name == "<init>" => false,
                None => {
                    commands::rewrites(call.name)
                        || by_itself && matches!(call.name, "add" | "addAll" | "addLast")
                }
                Some(_) if commands::starts(call.owner, call.name).is_some() => false,
                Some(_) if call.owner == "java/util/Collections" => {
                    by_itself && call.name == "addAll"
                        || !matches!(
                            call.name,
                            "addAll" | "unmodifiableList" | "unmodifiableCollection"
                        )
                }
                Some(_) if is_platform(call.owner) => false,
                Some(index) => {
                    let kind = kinds[index];
                    !commands::only_says(call.name)
                        && (kind.starts_with("Ljava/util/") || kind == "Ljava/lang/Iterable;")
                }
            };
            if is_changed {
                return Some(true);
            }
        }
        let is_kept = flow.fields.values().chain(&flow.inside);
        for value in is_kept {
            self.file.budget.spend(value.sources().count())?;
            if value == list {
                return Some(true);
            }
        }
        Some(false)
    }

    /// A field is set to an array, which can be a command.
    fn keeps_list(
        &self,
        into: &mut Cryptography,
        method: &Followed<'a, '_>,
        value: &Value<'a>,
        to: Place,
    ) {
        let mut command = commands::Command {
            words: Vec::new(),
            is_line: false,
            is_all: true,
            is_changed: false,
            from: Some(to.put()),
            at: self.seen("", None),
        };
        let whole = self.words(into, method, value, Spot::default(), 0, &mut command);
        let is_new = !into.java.lists.contains_key(&to);
        let is_kept = is_new && whole.is_some() && into.keep(command.size());
        if is_new && !into.keep(size_of::<Place>() + 64) {
            return;
        }
        into.java.lists.insert(to, is_kept.then_some(command));
    }

    /// The words that an array or a list has, in their order. `None` if there can be
    /// others.
    fn words(
        &self,
        into: &mut Cryptography,
        method: &Followed<'a, '_>,
        value: &Value<'a>,
        spot: Spot,
        depth: usize,
        command: &mut commands::Command,
    ) -> Option<()> {
        let flow = method.flow;
        let budget = self.file.budget;
        let Value::One(Source::Made(at)) = value else {
            return None;
        };
        if depth > commands::MAX_DEEP {
            return None;
        }
        budget.spend(16)?;
        if let Some(call) = flow.calls.get(at) {
            let known = commands::lists(call.owner, call.name)?;
            let first = call.arguments.first()?;
            if known == commands::Lists::Split {
                let is_first = command.words.is_empty();
                command.words.push(self.word(into, method, first, spot, 0)?);
                command.is_line = is_first;
                return is_first.then_some(());
            }
            let is_array = call.arguments.len() == 1 && call.kind.starts_with("([");
            if known == commands::Lists::Same || is_array {
                return self.words(into, method, first, spot, depth + 1, command);
            }
            for word in &call.arguments {
                self.adds(into, method, word, spot, command)?;
            }
            return Some(());
        }
        let mut placed = flow.placed.range((*at, i32::MIN)..=(*at, i32::MAX));
        let is_array = flow.items.contains_key(at);
        if is_array {
            let is_whole = placed.try_fold(0, |next, ((_, index), value)| {
                self.adds(into, method, value, spot, command)?;
                (*index == next).then_some(next + 1)
            });
            // Others that have the array can change it. For a field that is kept it is
            // the field itself.
            let mut given = method.given.get(at).into_iter().flatten();
            let is_others = method.loose.contains(at) || given.any(|to| Some(*to) != command.from);
            let is_scattered = flow.scattered.contains(at);
            command.is_changed |= is_scattered || is_others;
            return (is_whole.is_some() && !is_scattered && !is_others).then_some(());
        }
        // A list, with what is added to it in the order of the code.
        budget.spend(flow.calls.len())?;
        let before = command.words.len();
        let mut is_whole = false;
        let mut is_made = false;
        for call in flow.calls.values() {
            let Some(on) = call.arguments.iter().position(|other| other == value) else {
                continue;
            };
            let given = &call.arguments[1..];
            is_made |= call.name == "<init>" && on == 0;
            match (call.name, given) {
                _ if on > 0 || call.owner.is_empty() => {}
                ("<init>", _) if commands::is_list(call.owner) => {
                    is_whole = true;
                    if call.kind.starts_with("(Ljava/util/Collection;") {
                        self.words(into, method, &given[0], spot, depth + 1, command)?;
                    }
                }
                ("add" | "addLast", [word]) => self.adds(into, method, word, spot, command)?,
                ("addAll", [more]) => self.words(into, method, more, spot, depth + 1, command)?,
                ("add" | "addAll", _) => {
                    command.is_changed = true;
                    is_whole = false;
                }
                (name, _) if commands::rewrites(name) => command.is_changed = true,
                _ => {}
            }
        }
        if is_made {
            is_whole &= command.words.len() > before;
            if is_whole && self.changes(method, value, false)? {
                command.grows();
            }
        }
        // An array that nothing is put into, as in `new ProcessBuilder()`.
        let is_empty = !is_made && !flow.scattered.contains(at) && !method.loose.contains(at);
        (is_whole || is_empty).then_some(())
    }

    fn adds(
        &self,
        into: &mut Cryptography,
        method: &Followed<'a, '_>,
        value: &Value<'a>,
        spot: Spot,
        command: &mut commands::Command,
    ) -> Option<()> {
        if command.words.len() >= commands::MAX_WORDS {
            return None;
        }
        command.words.push(self.word(into, method, value, spot, 0)?);
        Some(())
    }

    fn word(
        &self,
        into: &mut Cryptography,
        method: &Followed<'a, '_>,
        value: &Value<'a>,
        spot: Spot,
        depth: usize,
    ) -> Option<commands::Word> {
        self.file.budget.spend(16)?;
        let pieces = match value {
            Value::One(Source::Text(text)) => {
                self.file.budget.spend(text.len())?;
                return Some(vec![commands::Part::Text((*text).to_owned())]);
            }
            Value::One(Source::Number(number)) => {
                return Some(vec![commands::Part::Text(number.to_string())]);
            }
            Value::One(Source::Made(at)) if depth < MAX_DEPTH => {
                let call = method.flow.calls.get(at);
                call.and_then(|call| match (call.owner, call.name) {
                    ("", _) => self.recipe(call),
                    ("java/lang/String", "concat") => {
                        Some(call.arguments.iter().cloned().map(Err).collect())
                    }
                    (_, "toString") => self.builder(method.flow, *at, call),
                    _ => None,
                })
            }
            _ => None,
        };
        let Some(pieces) = pieces.filter(|pieces| pieces.len() <= MAX_PIECES) else {
            let from = self.from(into, method, value, spot);
            let texts: Vec<_> = from.texts.into_iter().map(str::to_owned).collect();
            self.file
                .budget
                .spend(texts.iter().map(String::len).sum())?;
            let places = from.places.into_iter().map(|(place, _)| place).collect();
            return Some(vec![commands::Part::Any(texts, places, from.open)]);
        };
        let mut word = Vec::new();
        for piece in pieces {
            match piece {
                Ok(text) => word.push(commands::Part::Text(text)),
                Err(value) => word.extend(self.word(into, method, &value, spot, depth + 1)?),
            }
        }
        Some(word)
    }

    /// See who else has the arrays of a method, and can put something into them.
    fn arrays(&self, into: &mut Cryptography, method: &mut Followed<'a, '_>) -> Option<()> {
        let program = &mut into.java.program;
        let flow = method.flow;
        let mut give = |value: &Value, place: Place| {
            self.file.budget.spend(value.sources().count())?;
            for source in value.sources() {
                if let Source::Made(at) = source {
                    method.given.entry(at).or_default().insert(place.put());
                }
            }
            Some(())
        };
        let mut loose = Vec::new();
        // An array in another array, or in anything else that isn't known for one,
        // is where others can find it.
        loose.extend(&flow.inside);
        let returns = types(method.of.kind).map_or("", |(_, back)| back);
        loose.extend(flow.returned.iter().filter(|_| hides_array(returns)));
        let others = flow.fields.iter();
        loose.extend(
            others
                .filter(|((.., kind), _)| hides_array(kind))
                .map(|(_, value)| value),
        );
        let views = self.views(flow)?;
        for (at, call) in &flow.calls {
            if call.owner.is_empty() || program.is_full() {
                continue;
            }
            let is_start = commands::starts(call.owner, call.name).is_some();
            if is_start || is_platform(call.owner) || is_key_builder(call.owner) {
                if !only_reads(call) && !views.contains(at) {
                    loose.extend(&call.arguments);
                }
                continue;
            }
            for (index, place, is_array) in self.given(program, call)? {
                if is_array {
                    give(&call.arguments[index], place)?;
                }
            }
            // What gets it as something else can still know it for an array.
            let kinds = types(call.kind).map_or(Vec::new(), |(kinds, _)| kinds);
            let own = call.arguments.len() - kinds.len();
            for (kind, value) in kinds.iter().zip(&call.arguments[own..]) {
                if hides_array(kind) {
                    loose.push(value);
                }
            }
        }
        for ((class, name, kind), value) in &flow.fields {
            if program.is_full() {
                break;
            }
            if *kind == TEXTS {
                give(
                    value,
                    self.place(program, (class, name, kind), Part::Field)?,
                )?;
            }
        }
        for value in loose {
            self.file.budget.spend(value.sources().count())?;
            for source in value.sources() {
                match source {
                    Source::Made(at) => {
                        // What a call gives back is a text, unless it says so.
                        let call = flow.calls.get(&at);
                        if call.is_none_or(|call| call.kind.contains(")[")) {
                            method.loose.insert(at);
                        }
                    }
                    Source::Parameter(_) | Source::Field(..) if !program.is_full() => {
                        let (place, is_array) = self.held(program, method, source)?;
                        if is_array {
                            program.opens(place);
                            program.opens(place.put());
                        }
                    }
                    _ => {}
                }
            }
        }
        Some(())
    }

    /// Lists that are made of an array and only read. What is written into any
    /// other is written into its array.
    fn views(&self, flow: &Flow<'a>) -> Option<BTreeSet<u32>> {
        let made = flow
            .calls
            .iter()
            .filter(|(_, call)| (call.owner, call.name) == ("java/util/Arrays", "asList"));
        let mut views: BTreeSet<u32> = made.map(|(at, _)| *at).collect();
        if views.is_empty() {
            return Some(views);
        }
        let mut lose = |value: &Value| {
            self.file.budget.spend(value.sources().count())?;
            for source in value.sources() {
                if let Source::Made(at) = source {
                    views.remove(&at);
                }
            }
            Some(())
        };
        for call in flow.calls.values() {
            for (index, value) in call.arguments.iter().enumerate() {
                if !reads_list(call, index) {
                    lose(value)?;
                }
            }
        }
        for value in flow
            .fields
            .values()
            .chain(&flow.inside)
            .chain(&flow.returned)
        {
            lose(value)?;
        }
        Some(views)
    }

    /// What the method puts into arrays that others have too.
    fn puts(&self, into: &mut Cryptography, method: &Followed<'a, '_>) {
        let mut puts = Vec::new();
        for (array, value) in &method.flow.puts {
            let to = self.held(&mut into.java.program, method, *array);
            puts.extend(to.map(|to| (to, value)));
        }
        for (at, value) in &method.flow.items {
            let Some(call) = method.flow.calls.get(at) else {
                continue;
            };
            match self.passes(call) {
                // It has the array that it gives back from somewhere else.
                Some((index, _)) if call.name != "clone" => {
                    let from = self.from(into, method, &call.arguments[index], Spot::default());
                    puts.extend(from.places.into_iter().map(|to| (to, value)));
                }
                Some(_) => {}
                None if is_platform(call.owner) => {}
                None => {
                    let to = self.returned(&mut into.java.program, call);
                    puts.extend(to.map(|to| (to, value)));
                }
            }
        }
        for ((place, is_array), value) in puts {
            if is_array {
                if into.keep(size_of::<Place>() + 64) {
                    into.java.lists.insert(place, None);
                }
                self.flows(into, method, value, (place, false), Spot::default());
                self.flows(into, method, value, (place.put(), false), Spot::default());
            }
        }
        if let Some(value) = &method.flow.lost {
            let from = self.from(into, method, value, Spot::default());
            if from.texts.iter().any(|text| is_name(text)) {
                chosen(into, self.file.path);
            }
        }
    }

    /// A value gets to a place outside of its method, which can be an array.
    fn flows(
        &self,
        into: &mut Cryptography,
        method: &Followed<'a, '_>,
        value: &Value<'a>,
        (to, is_array): (Place, bool),
        spot: Spot,
    ) {
        if into.java.program.is_full() {
            return;
        }
        let from = self.from(into, method, value, spot);
        for (place, was_array) in from.places {
            let program = &mut into.java.program;
            program.flows(place, to);
            if is_array && was_array {
                // Both have the same array.
                program.flows(to.put(), place);
                program.flows(to.put(), place.put());
            }
        }
        let mut open = from.open;
        for text in from.texts {
            let text = names::start(text);
            if !is_name(text) && !is_piece(text) {
                open = true;
                continue;
            }
            if let Some(origin) = self.origin(into, spot) {
                let text = into.java.program.number(text);
                into.java.program.writes((text, origin), to);
            }
        }
        if open {
            into.java.program.opens(to);
        }
    }

    /// A number for where the names in this method are written.
    fn origin(&self, into: &mut Cryptography, spot: Spot) -> Option<u32> {
        let seen = self.seen("", spot.line);
        // Names in one line that are for different calls don't belong together.
        let is_other = spot.call.is_some() && spot.call != into.java.last_call;
        if is_other || into.java.origins.last() != Some(&seen) {
            if !into.keep(seen.size()) {
                into.missed(self.file.path, MORE_PLACES);
                return None;
            }
            into.java.origins.push(seen);
            into.java.last_call = spot.call;
        }
        u32::try_from(into.java.origins.len() - 1).ok()
    }

    /// Texts that something else in the archive can take for a name.
    fn choices(&mut self, into: &mut Cryptography) {
        self.method = "";
        // `EC` is Ecuador in a list of countries, as readers of barcodes have.
        let countries = self.class.texts().filter(|text| {
            let is_code = text.len() == 2 && text.bytes().all(|byte| byte.is_ascii_uppercase());
            is_code && *text != "EC"
        });
        let has_countries = countries.collect::<BTreeSet<_>>().len() >= COUNTRIES;
        let texts = self.class.texts();
        for text in texts.filter(|text| text.len() < 64 && !(has_countries && *text == "EC")) {
            if !self.choice(into, text) {
                return;
            }
        }
    }

    /// `false` when no more are kept.
    fn choice(&self, into: &mut Cryptography, text: &str) -> bool {
        for algorithm in choice(text) {
            let archive = archive(self.file.path);
            let known = into.java.choices.get(archive).map_or(0, BTreeSet::len);
            if known >= MAX_CHOICES || !into.keep(archive.len() + 32) {
                into.missed(self.file.path, "names more algorithms than are listed");
                return false;
            }
            if let Some(origin) = self.origin(into, Spot::default()) {
                let text = into.java.program.number(text);
                let choices = into.java.choices.entry(archive.to_owned()).or_default();
                choices.insert((algorithm, text, origin));
            }
        }
        true
    }

    /// Algorithms that the class does itself, by the numbers that they need. Those
    /// don't show that anything uses it.
    fn written_out(&self, into: &mut Cryptography, table: &Table) -> Option<()> {
        self.file.budget.spend(table.len())?;
        let names: BTreeSet<_> = table.marks().into_iter().map(|(name, _)| name).collect();
        for name in names {
            let place = Occurrence {
                evidence: if marks::presence_only(name) {
                    Evidence::Linked
                } else {
                    Evidence::LibraryName
                },
                ..self.seen(&numbers::symbol(name), None)
            };
            let algorithm = algorithm(name).expect("marks have known names");
            into.found(algorithm, None, place);
        }
        Some(())
    }

    /// Key derivations that the class does itself, with a hash of Java. What it and its
    /// methods are called says which.
    fn derives(&self, into: &mut Cryptography) -> Option<()> {
        let class = self.original(self.class.name);
        // `Hkdf$Step` is a part of `Hkdf`.
        let simple = class.rsplit('/').next().unwrap_or(&class).split('$');
        let methods = self.class.methods.iter();
        let methods = methods.filter(|method| method.code.is_some());
        let methods = methods.map(|method| method.name);
        self.file
            .budget
            .spend(self.class.methods.len() + class.len() / 16)?;
        let steps = derivations::of_steps(methods.clone());
        let names = simple.chain(methods);
        let mut names: BTreeSet<_> = names.flat_map(derivations::named).collect();
        if names.is_empty() && steps.is_none() {
            return Some(());
        }
        let of_hash = self
            .class
            .called()
            .filter(|(owner, _)| *owner == COMPARES.0);
        let mut of_hash = of_hash.map(|(_, name)| name == COMPARES.1).peekable();
        let only_compares = of_hash.peek().is_some() && of_hash.all(|is| is);
        let has = |wanted: &[&str]| {
            let mut all = self.class.classes();
            all.any(|name| wanted.contains(&name) && !(only_compares && name == COMPARES.0))
        };
        if !has(HASHES) {
            return Some(());
        }
        names.extend(steps.filter(|_| has(&[MAC])));
        for name in names {
            let place = Occurrence {
                evidence: Evidence::LibraryName,
                ..self.seen(&derivations::symbol(name), None)
            };
            let algorithm = algorithm(name).expect("derivations have known names");
            into.found(algorithm, None, place);
        }
        Some(())
    }

    /// A method of a known library that isn't known here is reported.
    fn leaves(&self, into: &mut Cryptography, owner: &str, called: &str) {
        // `switch` over all constants asks for all of them, and names those it is about.
        let is_switch = |member: &Member| member.name.starts_with("$SwitchMap$");
        if libraries::is_left(owner, called)
            && !libraries::is_same(self.class.name, owner)
            && !(called == "values" && self.class.fields.iter().any(is_switch))
        {
            self.not_told(into, &libraries::symbol(owner, called));
        }
    }

    fn not_told(&self, into: &mut Cryptography, what: &str) {
        let what = name(what);
        into.missed(
            self.file.path,
            format!("uses {what}, and what that does is not told yet"),
        );
    }

    fn field_queries(&self, into: &mut Cryptography, flow: &Flow, call: &Call) -> Option<()> {
        if !libraries::bytecode_field_query(call.owner, call.name) {
            return Some(());
        }
        let budget = self.file.budget;
        let mut waiting = vec![call.arguments.first()?];
        let mut seen = BTreeSet::new();
        while let Some(value) = waiting.pop() {
            for source in value.sources() {
                budget.spend(1)?;
                if !seen.insert(source) {
                    continue;
                }
                match source {
                    Source::Class(class) => {
                        budget.spend(class.len())?;
                        self.unread_fields(into, class, call.name);
                    }
                    Source::Field(owner, member, kind) => {
                        budget.spend(owner.len() + member.len() + kind.len())?;
                        waiting.extend(flow.fields.get(&(owner, member, kind)));
                    }
                    Source::Made(at) => {
                        let Some(made) = flow.calls.get(&at) else {
                            continue;
                        };
                        if libraries::class_object_conversion(made.owner, made.name) {
                            waiting.extend(made.arguments.first());
                        } else if (made.owner, made.name) == ("java/lang/Class", "forName") {
                            for source in
                                made.arguments.first().into_iter().flat_map(Value::sources)
                            {
                                budget.spend(1)?;
                                if let Source::Text(class) = source {
                                    budget.spend(class.len())?;
                                    self.unread_fields(into, &class.replace('.', "/"), call.name);
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        Some(())
    }

    fn unread_fields(&self, into: &mut Cryptography, class: &str, member: &str) {
        let owner = self.original(class);
        if libraries::has_constants(&owner) && !libraries::is_same(self.class.name, &owner) {
            self.not_told(into, &libraries::symbol(&owner, member));
        }
    }

    /// What is used of a known library without a call: a method that is handed on, as
    /// `DigestUtils::md5Hex`, and a class that is made from one of it.
    fn hands_on(&self, into: &mut Cryptography) {
        for above in &self.class.above {
            let above = self.original(above);
            if libraries::has_methods(&above)
                && !libraries::is_same(self.class.name, &above)
                && password::encoder(&above).is_none()
            {
                self.not_told(into, &libraries::symbol(&above, "<init>"));
            }
        }
        // Any number of constants can be about one method.
        let mut told = HashSet::new();
        for (owner, name, kind) in self.class.handles() {
            if !told.insert((owner, name, kind)) {
                continue;
            }
            if self.file.budget.spend(16).is_none() {
                return;
            }
            let known = self.libraries.and_then(|known| known.method(owner, name));
            let (owner, name) = (self.original(owner), known.unwrap_or(name));
            if commands::starts(&owner, name).is_some() {
                self.runs(into, None);
            }
            let lightweight = libraries::lightweight(&owner, name, kind);
            let password_reference = self.sets_password_prf(&owner, name)
                || password::bouncy(&owner).is_some_and(|generator| generator.parameters(name));
            if !password_reference
                && lightweight.is_none()
                && (libraries::is_same(self.class.name, &owner) || !libraries::has_methods(&owner))
            {
                continue;
            }
            let mut place = self.seen(&libraries::symbol(&owner, name), None);
            // Those of an Android file are in one list, and not in the class.
            if !self.class.named.handles.is_empty() {
                (place.caller, place.source) = (None, None);
            }
            if let Some(algorithm) = lightweight {
                place.evidence = Evidence::Linked;
                into.found(algorithm, None, place);
                into.missed(
                    self.file.path,
                    "has a lightweight cryptography method reference whose invocation is not known",
                );
                continue;
            }
            for algorithm in libraries::by_call(&owner, name).unwrap_or_default() {
                into.found(algorithm, None, place.clone());
            }
            if password_reference
                || name != "<init>"
                    && password::encoder(&owner).is_some_and(|encoder| encoder.configures(name))
            {
                self.not_told(into, &place.symbol);
            }
            self.leaves(into, &owner, name);
            if asks(&owner, name, kind, texts_of(kind).len()).is_some() {
                chosen(into, self.file.path);
            }
        }
    }

    /// The classes of Bouncy Castle and Tink are algorithms by themselves.
    fn classes(&self, into: &mut Cryptography) {
        self.hands_on(into);
        let within = self.libraries.map(|known| known.within(self.class.name));
        let within = within.unwrap_or_default();
        self.file.budget.spend(within.len() * self.cost());
        let own = self.class.classes().map(|name| self.original(name));
        let within = within
            .iter()
            .map(|name| Cow::Borrowed(library(name).unwrap_or(name)));
        let all: BTreeSet<_> = own.chain(within).collect();
        for name in all {
            if self.evidence == Evidence::OwnCall {
                if let Some(library) = source::unread_library(&name) {
                    if library == source::BOUNCY_CASTLE {
                        let class = crate::crypto::name(&name);
                        self.not_told(into, &class.replace(['/', '$'], "."));
                    } else {
                        let saved = crate::crypto::name(&name);
                        if saved == name {
                            let used = (saved, self.file.path.to_owned());
                            if !into.java.used.contains(&used) {
                                if into.keep(used.0.len() + used.1.len() + 64) {
                                    into.java.used.insert(used);
                                } else {
                                    into.missed(self.file.path, MORE_PLACES);
                                }
                            }
                        } else {
                            into.missed(self.file.path, MORE_PLACES);
                        }
                    }
                }
            }
            let last = name.rsplit('/').next().unwrap_or(&name);
            if let Some((algorithm, function)) = by_class(&name) {
                let mut place = self.seen(last, None);
                if libraries::lightweight_owner(&name).is_some() {
                    place.evidence = Evidence::Linked;
                }
                into.found(algorithm, function, place);
            }
        }
        // Which key is to be made is a field, in Tink and in what uses it.
        let mut fields = BTreeSet::new();
        for (owner, name) in self.class.constants_used() {
            if self.file.budget.spend(16).is_none() {
                return;
            }
            if !fields.insert((owner, name)) {
                continue;
            }
            let own = self.libraries.and_then(|known| known.field(owner, name));
            let name = own.unwrap_or(name);
            let owner = self.original(owner);
            if libraries::has_constants(&owner) && !libraries::is_same(self.class.name, &owner) {
                let algorithms = libraries::by_constant(&owner, name);
                if !algorithms.is_empty() {
                    let symbol = libraries::symbol(&owner, name);
                    for algorithm in algorithms {
                        into.found(algorithm, None, self.seen(&symbol, None));
                    }
                    continue;
                }
            }
            if let Some(algorithm) = is_of_tink(&owner).then(|| tink_template(name)).flatten() {
                into.found(algorithm, None, self.seen(name, None));
            } else if libraries::constant_is_left(&owner, name)
                && !libraries::is_same(self.class.name, &owner)
            {
                self.not_told(into, &libraries::symbol(&owner, name));
            }
        }
    }
}

/// See to a call that takes a name: what is known of it by now, and what has to
/// wait until all is known. It is given these texts, whatever is in these places,
/// and maybe something else.
fn ask(
    into: &mut Cryptography,
    asked: &Asked,
    (texts, places, open): (&[&str], Vec<Place>, bool),
    parameters: BTreeSet<&'static str>,
    at: &Occurrence,
) {
    let path = &at.location;
    let is_address = asked.on == CONNECTION;
    // Without a start, whoever opens it adds one.
    let is_rest = is_address
        && places.is_empty()
        && !texts.is_empty()
        && !has_base(asked.symbol)
        && !texts.iter().any(|text| names::is_address(text));
    let open = open || is_rest;
    for text in texts {
        if names::is_nothing(asked.on, text) {
            continue;
        }
        if is_unknown(asked.on, text) {
            into.missed(path, not_known(asked.on, text));
        } else {
            uses(into, asked.on, text, &parameters, at);
        }
    }
    if places.is_empty() && !open && (is_address || !texts.is_empty()) {
        return;
    }
    let mut size = places.len() * size_of::<Place>() + size_of::<Ask>();
    let is_new = into.java.files.last() != Some(path);
    if is_new {
        size += path.len();
    }
    let is_kept = !places.is_empty() && into.keep(size);
    if open || !is_kept {
        match asked.on {
            CURVE => into.missed(path, CHOSEN_CURVE),
            CONNECTION => into.missed(path, ADDRESS),
            _ => chosen(into, path),
        }
    }
    if !is_kept {
        return;
    }
    if is_new {
        into.java.files.push(path.clone());
    }
    into.java.asks.push(Ask {
        on: asked.on,
        from: places,
        parameters,
        symbol: asked.symbol,
        file: into.java.files.len() - 1,
    });
}

/// Wait with a command until all of the program is known.
fn keep_command(into: &mut Cryptography, command: commands::Command) {
    // `new ProcessBuilder()` gets its words later.
    if command.is_all && command.words.is_empty() && command.from.is_none() {
        return;
    }
    match into.keep(command.size()) {
        true => into.java.commands.push(command),
        false => into.missed(&command.at.location, RUNS),
    }
}

fn chosen(into: &mut Cryptography, path: &str) {
    into.missed(path, CHOSEN);
    let archive = archive(path);
    if !into.java.open.contains(archive) && into.keep(archive.len()) {
        into.java.open.insert(archive.to_owned());
    }
}

/// The classes of some libraries are algorithms by themselves.
fn by_class(name: &str) -> Option<(Algorithm, Option<&'static str>)> {
    let last = name.rsplit('/').next().unwrap_or(name);
    if password::argon2_builder().strip_suffix("$Builder") == Some(name) {
        named("Argon2").map(|algorithm| (algorithm, None))
    } else if name.starts_with("org/bouncycastle/") || name.starts_with("org/spongycastle/") {
        bouncy_castle(last)
    } else if name.starts_with("com/google/crypto/tink/") {
        tink(last)
    } else if name.ends_with("/BCryptPasswordEncoder") || name == "org/mindrot/jbcrypt/BCrypt" {
        named("bcrypt").map(|algorithm| (algorithm, None))
    } else {
        None
    }
}

/// Real names are short, and longer ones are only named as not known.
fn is_unknown(on: &str, name: &str) -> bool {
    name.len() > 200 || meaning(on, name).is_empty()
}

fn not_known(on: &str, name: &str) -> String {
    let name = shortened(name, 200);
    if on == UNTOLD {
        return format!("sets {name:?} for a key without saying there what kind it is");
    }
    format!("asks for {name:?}, which is not a known algorithm")
}

fn is_text(kind: &str) -> bool {
    matches!(
        kind,
        TEXT | TEXTS
            | "Ljava/lang/CharSequence;"
            | "Ljava/lang/Object;"
            | "Landroid/net/Uri;"
            | "Ljava/net/URI;"
            | "Lokhttp3/HttpUrl;"
            | "Ljava/net/URL;"
    )
}

fn is_builder(call: &Call) -> bool {
    matches!(
        call.owner,
        "java/lang/StringBuilder" | "java/lang/StringBuffer"
    )
}

/// The parameters that are texts, by their place among all.
fn texts_of(kind: &str) -> Vec<(u16, &str)> {
    let parameters = types(kind).map(|(parameters, _)| parameters);
    let all = (0..).zip(parameters.into_iter().flatten());
    all.filter(|(_, kind)| is_text(kind)).collect()
}

/// Whether something of this type can be an array of texts without saying so.
fn hides_array(kind: &str) -> bool {
    matches!(
        kind,
        "Ljava/lang/Object;" | "Ljava/lang/Cloneable;" | "Ljava/io/Serializable;"
    ) || kind.starts_with('[') && kind != TEXTS
}

/// The platform's methods that don't write into an array they are given, or
/// whose writing is followed (`Run::puts_into`), and that don't keep it. What
/// isn't here is taken to do anything with it.
fn only_reads(call: &Call) -> bool {
    if is_key_builder(call.owner) {
        return true;
    }
    if call.owner.starts_with("java/util/")
        && matches!(call.name, "of" | "ofEntries" | "equals" | "deepEquals")
    {
        return true;
    }
    if call.owner.starts_with("javax/net/ssl/") || call.name == "getInstance" {
        return true;
    }
    if commands::starts(call.owner, call.name).is_some() {
        return true;
    }
    match call.owner {
        "java/lang/String" | "java/lang/StringBuilder" | "java/lang/StringBuffer" => true,
        "java/lang/System" => matches!(call.name, "arraycopy" | "identityHashCode"),
        "java/lang/reflect/Array" => matches!(call.name, "get" | "getLength" | "set"),
        "java/util/Arrays" => call.name != "asList",
        "java/util/Objects" => true,
        "java/util/stream/Stream" => call.name == "of",
        "java/util/Collections" => call.name == "addAll",
        "java/io/PrintStream" => matches!(call.name, "print" | "println" | "printf" | "format"),
        dispatch::ADAPTER => matches!(call.name, "createList" | "asType"),
        dispatch::GSTRING => call.name == "<init>",
        "java/lang/Object" => matches!(call.name, "clone" | "equals" | "hashCode" | "getClass"),
        TEXTS => call.name == "clone",
        _ => matches!(call.name, "toArray" | "copyInto"),
    }
}

/// Whether a call only reads the list that it has as this argument.
fn reads_list(call: &Call, index: usize) -> bool {
    if index == 0 {
        return is_platform(call.owner)
            && matches!(
                call.name,
                "contains"
                    | "containsAll"
                    | "equals"
                    | "forEach"
                    | "get"
                    | "hashCode"
                    | "indexOf"
                    | "isEmpty"
                    | "lastIndexOf"
                    | "size"
                    | "stream"
                    | "toArray"
                    | "toString"
            );
    }
    if commands::starts(call.owner, call.name).is_some() {
        return true;
    }
    // These copy it.
    call.owner.starts_with("java/util/")
        && matches!(call.name, "<init>" | "addAll" | "containsAll" | "copyOf")
}

/// Nothing of the platform keeps a name and gives it back later.
fn is_platform(class: &str) -> bool {
    matches!(class, dispatch::ADAPTER | dispatch::GSTRING)
        || ["java/", "javax/", "kotlin/", "scala/"]
            .iter()
            .any(|platform| class.starts_with(platform))
}

/// The line of the source that a place in the code is from.
fn line(code: &Code, at: u32) -> Option<u32> {
    let after = code.lines.partition_point(|(start, _)| *start <= at);
    let (_, line) = code.lines.get(after.checked_sub(1)?)?;
    Some(*line)
}

/// The parts of a class that decide which algorithm its method gives.
const CRYPTOGRAPHY: &[&str] = &["javax/crypto", "java/security", "javax/net/ssl"];

fn cryptographic_class(class: &str) -> bool {
    CRYPTOGRAPHY.iter().any(|group| class.starts_with(group)) || library(class).is_some()
}

/// A method that is looked up by its name can be one that gives an algorithm.
enum LookedUp {
    /// `Class.forName("javax.crypto.Cipher").getMethod("getInstance", ..)`
    Algorithm,
    /// Neither its name nor its class is written here.
    Anything,
}

const LOOKED_UP: &str = "looks up a method by a name that is chosen when it runs, so an \
    algorithm that it asks for can't be told";

/// `None` for a method that has nothing to do with it.
fn looked_up(flow: &Flow, call: &Call, budget: &Budget) -> Option<LookedUp> {
    if let ("java/lang/Class", "getMethods" | "getDeclaredMethods") = (call.owner, call.name) {
        return match class_named(flow, call.arguments.first()?, budget) {
            Some(true) => Some(LookedUp::Algorithm),
            Some(false) => None,
            None => Some(LookedUp::Anything),
        };
    }
    let (class, method) = match (call.owner, call.name) {
        ("java/lang/Class", "getMethod" | "getDeclaredMethod") => (0, 1),
        ("java/lang/invoke/MethodHandles$Lookup", "findStatic") => (1, 2),
        _ => return None,
    };
    let (class, method) = (call.arguments.get(class)?, call.arguments.get(method)?);
    // One without parameters is given no name.
    let takes_none = call.arguments.get(method_types(call)).is_some_and(|types| {
        types.sources().all(|source| match source {
            Source::Nothing => true,
            Source::Made(at) => !flow.items.contains_key(&at) && !flow.calls.contains_key(&at),
            _ => false,
        })
    });
    if takes_none {
        return None;
    }
    budget.spend(method.sources().count())?;
    let is_factory = method
        .sources()
        .any(|name| matches!(name, Source::Text(name) if dispatch::intrinsic(name)));
    let is_open = method
        .sources()
        .any(|name| !matches!(name, Source::Text(_)));
    match class_named(flow, class, budget) {
        Some(true) if is_factory || is_open => Some(LookedUp::Algorithm),
        None if is_factory => Some(LookedUp::Algorithm),
        None if is_open => Some(LookedUp::Anything),
        _ => None,
    }
}

/// Which argument of a lookup has the types of the method's parameters.
fn method_types(call: &Call) -> usize {
    match call.owner {
        "java/lang/Class" => 2,
        _ => usize::MAX,
    }
}

/// Whether a class that is looked up by its name is one of cryptography. `None`
/// if the name isn't known.
fn class_named(flow: &Flow, class: &Value, budget: &Budget) -> Option<bool> {
    let mut is_known = true;
    let mut is_crypto = false;
    let mut look = |value: &Value| {
        for source in value.sources() {
            match source {
                Source::Text(text) | Source::Class(text) => {
                    budget.spend(1 + text.len())?;
                    is_crypto |= cryptographic_class(&text.replace('.', "/"));
                }
                _ => {
                    budget.spend(1)?;
                    is_known = false;
                }
            }
        }
        Some(())
    };
    for source in class.sources() {
        let made = match source {
            Source::Made(at) => flow.calls.get(&at),
            _ => None,
        };
        let name = made.and_then(|made| match (made.owner, made.name) {
            ("java/lang/Class", "forName") => made.arguments.first(),
            (_, "loadClass" | "findClass") => made.arguments.get(1),
            _ => None,
        });
        let itself = match source {
            Source::Class(_) => source,
            _ => Source::Unknown,
        };
        look(name.unwrap_or(&Value::One(itself)))?;
        // One that is put together, with its first part written in the code.
        for source in name.into_iter().flat_map(Value::sources) {
            let Source::Made(mut at) = source else {
                continue;
            };
            for _ in 0..100 {
                let Some(piece) = flow.calls.get(&at) else {
                    break;
                };
                if !is_builder(piece) && piece.name != "concat" {
                    break;
                }
                piece.arguments.iter().try_for_each(&mut look)?;
                match piece.arguments.first().and_then(|on| on.sources().next()) {
                    Some(Source::Made(before)) if before != at => at = before,
                    _ => break,
                }
            }
        }
    }
    match (is_crypto, is_known) {
        (true, _) => Some(true),
        (false, true) => Some(false),
        (false, false) => None,
    }
}

/// What a key in Android's store is for.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum KeyKind {
    Aes,
    Triple,
    /// A public and a private one.
    Pair,
}

/// What a mode is one of, for each key that gets it.
fn modes(kinds: &BTreeSet<Option<KeyKind>>) -> Vec<&'static str> {
    if kinds.is_empty() {
        return vec![UNTOLD];
    }
    let of = |kind: &Option<KeyKind>| match kind {
        // Android wants one for these too, and it says nothing.
        Some(KeyKind::Pair) => None,
        Some(KeyKind::Aes) => Some(BLOCK),
        Some(KeyKind::Triple) => Some(TRIPLE),
        None => Some(UNTOLD),
    };
    kinds.iter().filter_map(of).collect()
}

/// What is said of a key beside the call that names its algorithm, by the places
/// of the calls.
#[derive(Default)]
struct Parameters {
    /// Sizes and curves.
    found: BTreeMap<u32, BTreeSet<&'static str>>,
    /// Those whose size isn't told.
    open: BTreeSet<u32>,
    /// For the calls that set the mode of a key, which can be given to several
    /// that make one. `None` is one that isn't told.
    kinds: BTreeMap<u32, BTreeSet<Option<KeyKind>>>,
}

/// The places that something was made at.
fn made(value: &Value) -> Vec<u32> {
    let places = value.sources().filter_map(|source| match source {
        Source::Made(at) => Some(at),
        _ => None,
    });
    places.collect()
}

/// The sizes and curves that are set on what each call made.
fn parameters_of(flow: &Flow) -> Parameters {
    let mut all = Parameters::default();
    // Curves and sizes that are objects of their own.
    let mut objects: BTreeMap<u32, BTreeSet<&'static str>> = BTreeMap::new();
    let sizes = |value: &Value| -> BTreeSet<&'static str> {
        let known = value.sources().filter_map(|source| match source {
            Source::Number(number) => size(number),
            Source::Text(text) => curve(text),
            _ => None,
        });
        known.collect()
    };
    for call in flow.calls.values() {
        let known = matches!(
            call.owner,
            "java/security/spec/ECGenParameterSpec" | "java/security/spec/RSAKeyGenParameterSpec"
        );
        if known && call.name == "<init>" && call.arguments.len() > 1 {
            for at in made(&call.arguments[0]) {
                objects
                    .entry(at)
                    .or_default()
                    .extend(sizes(&call.arguments[1]));
            }
        }
    }
    let opens = keys(flow, &mut objects, &mut all);
    for call in flow.calls.values() {
        if !takes_key(call) {
            continue;
        }
        let mut found = sizes(&call.arguments[1]);
        let mut is_open = false;
        for object in made(&call.arguments[1]) {
            found.extend(objects.get(&object).into_iter().flatten());
            is_open |= opens.contains(&object);
        }
        for at in made(&call.arguments[0]) {
            all.found.entry(at).or_default().extend(&found);
            if is_open {
                all.open.insert(at);
            }
        }
    }
    all
}

/// Whether a call tells what the key is to be like that is made next.
fn takes_key(call: &Call) -> bool {
    let takes = matches!(
        (call.owner, call.name),
        ("java/security/KeyPairGenerator", "initialize") | ("javax/crypto/KeyGenerator", "init")
    );
    takes && call.arguments.len() > 1
}

/// The kind of key that something makes. `None` if it isn't told here.
fn kind_of(flow: &Flow, call: &Call) -> Option<KeyKind> {
    if call.owner == "java/security/KeyPairGenerator" {
        return Some(KeyKind::Pair);
    }
    let mut kinds = made(&call.arguments[0]).into_iter().map(|at| {
        let maker = flow.calls.get(&at)?;
        if (maker.owner, maker.name) != ("javax/crypto/KeyGenerator", "getInstance") {
            return None;
        }
        match maker.arguments.first()? {
            Value::One(Source::Text(name)) if name.eq_ignore_ascii_case("AES") => {
                Some(KeyKind::Aes)
            }
            Value::One(Source::Text(name)) if name.eq_ignore_ascii_case("DESede") => {
                Some(KeyKind::Triple)
            }
            _ => None,
        }
    });
    let first = kinds.next()??;
    kinds.all(|kind| kind == Some(first)).then_some(first)
}

/// The size or curve that Android is asked for with a key specification. Each call
/// on its builder gives back the builder, up to the one that makes the object.
/// Gives back the objects whose size isn't told.
fn keys(
    flow: &Flow,
    objects: &mut BTreeMap<u32, BTreeSet<&'static str>>,
    all: &mut Parameters,
) -> BTreeSet<u32> {
    let calls = || {
        let calls = flow.calls.iter();
        calls.filter(|(_, call)| is_key_builder(call.owner) && !call.arguments.is_empty())
    };
    // Which builder each call is on, by where that was made.
    let mut builders: BTreeMap<u32, u32> = BTreeMap::new();
    let mut sizes: BTreeMap<u32, BTreeSet<&'static str>> = BTreeMap::new();
    let mut open: BTreeSet<u32> = BTreeSet::new();
    let mut pairs: BTreeSet<u32> = BTreeSet::new();
    let mut kinds: BTreeMap<u32, BTreeSet<Option<KeyKind>>> = BTreeMap::new();
    for (at, call) in calls() {
        let on = made(&call.arguments[0]).first().copied();
        let Some(on) = on else { continue };
        let builder = builders.get(&on).copied().unwrap_or(on);
        builders.insert(*at, builder);
        // Only pairs of keys sign, and only these have a specification. The same
        // builder can be for another key too, where that depends on a condition.
        if matches!(
            call.name,
            "setSignaturePaddings" | "setAlgorithmParameterSpec"
        ) {
            pairs.insert(builder);
        }
        let Some(value) = call.arguments.get(1) else {
            continue;
        };
        for source in value.sources() {
            let known: Vec<_> = match (call.name, source) {
                ("setKeySize", Source::Number(number)) => size(number).into_iter().collect(),
                ("setKeySize", _) => {
                    open.insert(builder);
                    continue;
                }
                ("setAlgorithmParameterSpec", Source::Made(at)) => {
                    objects.get(&at).into_iter().flatten().copied().collect()
                }
                _ => continue,
            };
            sizes.entry(builder).or_default().extend(known);
        }
    }
    let of = |at: &u32| builders.get(at).copied();
    // The key is known by what the finished object is given to.
    for call in flow.calls.values().filter(|call| takes_key(call)) {
        let kind = kind_of(flow, call);
        for builder in made(&call.arguments[1]).iter().filter_map(of) {
            kinds.entry(builder).or_default().insert(kind);
        }
    }
    let mut opens = BTreeSet::new();
    for (at, call) in calls() {
        let Some(builder) = of(at) else { continue };
        let sizes = sizes.get(&builder).into_iter().flatten();
        match call.name {
            "build" => {
                objects.entry(*at).or_default().extend(sizes);
                if open.contains(&builder) {
                    opens.insert(*at);
                }
            }
            "setBlockModes" => {
                all.found.entry(*at).or_default().extend(sizes);
                // Where no generator gets it, an AES key could too.
                let known = kinds.get(&builder).map(|known| {
                    let pair = pairs.contains(&builder).then_some(Some(KeyKind::Pair));
                    known.iter().copied().chain(pair).collect()
                });
                all.kinds.extend(known.map(|known| (*at, known)));
            }
            _ => {}
        }
    }
    opens
}

/// Once all classes are known, see which names get to the calls that take one.
pub(super) fn finish(into: &mut Cryptography) {
    source::follow(into);
    let is_factory = |class: &str| asks(class, "getInstance", FACTORY_KIND, 1).is_some();
    let mappings = std::mem::take(&mut into.java.mappings);
    let known = read_waiting(into, &mappings);
    let mut reported = BTreeSet::new();
    for (class, path) in std::mem::take(&mut into.java.used) {
        let Some(library) = source::unread_library(&class) else {
            continue;
        };
        if !into.java.present.contains(&class) && reported.insert((library, path.clone())) {
            into.missed(
                &path,
                format!("uses {library}, whose code is not here to be read"),
            );
        }
    }
    for (class, path) in std::mem::take(&mut into.java.inherited) {
        if into.java.program.inherits(class, "getInstance", is_factory) {
            chosen(into, &path);
        }
    }
    let later = std::mem::take(&mut into.java);
    let mut followed = later.program.follow();
    let budget = Budget::of(MAX_STARTED);
    for mut command in later.commands {
        let list = command
            .from
            .and_then(|from| later.lists.get(&from)?.as_ref());
        if let Some(list) = list {
            command.words.clone_from(&list.words);
            command.is_all = true;
        }
        let at = command.at.clone();
        // The line of a class is one of its own file.
        let source = at.source.as_deref();
        let (file, line) = match source.and_then(|source| source.rsplit_once(':')) {
            Some((file, line)) => (Some(file), line.parse().ok()),
            None => (source, at.line),
        };
        for start in command.all(&mut followed) {
            let place = settings::Place {
                path: &at.location,
                line: line.unwrap_or_default(),
                source: file,
                caller: at.caller.as_deref().unwrap_or_default(),
                installed: at.evidence != Evidence::OwnCall && at.evidence != Evidence::Source,
                is_fed: false,
                settings: [],
            };
            settings::started(into, &budget, place, Some(start));
        }
    }
    let mut open = later.open;
    // Some libraries send every name through one method that can call any of
    // Java's classes. Which of them gets it can't be told there.
    let mut asked: BTreeMap<Written, BTreeSet<&str>> = BTreeMap::new();
    for ask in &later.asks {
        for place in &ask.from {
            let written = followed.texts(*place).written;
            // What is too much here is too much below as well, and is open there.
            if followed.spend(written.len()).is_none() {
                break;
            }
            for written in written {
                asked.entry(written).or_default().insert(ask.on);
            }
        }
    }
    asked.retain(|_, classes| classes.len() > 2);
    for ask in &later.asks {
        let file = &later.files[ask.file];
        let (mut is_open, mut is_unclear) = (false, false);
        // Whether the start of an address is missing from all that is known of it.
        let mut is_rest = false;
        for place in &ask.from {
            let texts = followed.texts(*place);
            is_open |= texts.open;
            for written in texts.written {
                let (text, origin) = written;
                // Each is written down with its whole path.
                let origin = &later.origins[origin as usize];
                if followed.spend(64 + origin.location.len()).is_none() {
                    is_open = true;
                    break;
                }
                let at = Occurrence {
                    symbol: ask.symbol.to_owned(),
                    ..origin.clone()
                };
                let name = followed.name(text).to_owned();
                let name = &*name;
                if followed.spend(name.len()).is_none() {
                    is_open = true;
                    break;
                }
                is_rest |=
                    ask.on == CONNECTION && !names::is_address(name) && !has_base(ask.symbol);
                match asked.get(&written) {
                    None if names::is_nothing(ask.on, name) => {}
                    None if is_unknown(ask.on, name) => into.missed(file, not_known(ask.on, name)),
                    None => uses(into, ask.on, name, &ask.parameters, &at),
                    Some(classes) => {
                        let likely = asked_of(name).unwrap_or(ask.on);
                        let is_told = likely != ask.on && classes.contains(likely);
                        if !is_told && names::is_nothing(likely, name) {
                            continue;
                        }
                        if !is_told && is_unknown(likely, name) {
                            into.missed(file, not_known(likely, name));
                            continue;
                        }
                        if !is_told {
                            uses(into, likely, name, &BTreeSet::new(), &at);
                        }
                        // It means something else to this class: `RSA` is a key
                        // to most, and an encryption to `Cipher`.
                        if meaning(ask.on, name)
                            .iter()
                            .any(|other| !meaning(likely, name).contains(other))
                        {
                            let at = Occurrence {
                                evidence: Evidence::LibraryName,
                                ..at
                            };
                            uses(into, ask.on, name, &BTreeSet::new(), &at);
                            is_unclear = true;
                        }
                    }
                }
            }
        }
        is_open |= is_rest;
        if is_open || is_unclear {
            let reason = match ask.on {
                CURVE => CHOSEN_CURVE,
                CONNECTION => ADDRESS,
                _ => CHOSEN,
            };
            into.missed(file, reason);
        }
        if is_open && !matches!(ask.on, CONNECTION | CURVE) {
            open.insert(archive(file).to_owned());
        }
    }
    // The names in the same archive are what such a call can be given. They are
    // there, and their use isn't shown.
    for (algorithm, text, origin) in open
        .iter()
        .filter_map(|archive| later.choices.get(archive))
        .flatten()
    {
        let place = Occurrence {
            evidence: Evidence::LibraryName,
            symbol: format!("\"{}\"", later.program.name(*text)),
            ..later.origins[*origin as usize].clone()
        };
        into.found(*algorithm, None, place);
    }
    mapping::apply(into, &known);
}
