//! Rust programs and libraries. With their names they say which code asks for
//! what. Most releases are stripped of them, and then what is left are the
//! numbers an algorithm can't do without, and the source files named in the
//! messages of a panic. That shows what is there, and it is said each time that
//! more could be.

mod packages;
mod program;
mod source;
mod table;

use super::{
    algorithms::{curve, named, ssh, tls, Algorithm},
    knowledge::key_exchange::{self, Library, BUILD_DEPENDENT, UNCONFIRMED},
    marks, Cryptography, Evidence, File, Occurrence, MORE_PLACES,
};
use crate::Budget;
use aho_corasick::{AhoCorasick, MatchKind};
use program::{plain, Program};
pub(super) use source::{finish, manifest, read as read_source, Later};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::LazyLock,
};
use table::{Says, FILES, OPEN, PATHS, PLUMBING, RING, STANDARD};

/// What the compiler and the standard library leave in everything they build.
static SIGNS: LazyLock<AhoCorasick> = LazyLock::new(|| {
    AhoCorasick::new([
        "/rustc/",
        "rustc version 1.",
        "/library/core/src/",
        "/library/std/src/",
        "/library/alloc/src/",
    ])
    .expect("they are fixed and few")
});

pub(super) fn is_program(bytes: &[u8]) -> bool {
    SIGNS.find_iter(bytes).any(|sign| {
        // The first is followed by the commit the compiler was built from.
        sign.pattern().as_usize() > 0
            || bytes
                .get(sign.end()..sign.end() + 40)
                .is_some_and(|commit| commit.iter().all(u8::is_ascii_hexdigit))
    })
}

/// The names that are kept while a program is read, in bytes.
const MAX_NAMES: usize = 128 << 20;
const MORE_NAMES: &str = "has more names than are read";

type Found = (Algorithm, Option<&'static str>);

struct Names {
    search: AhoCorasick,
    says: Vec<Says>,
    /// The first part of each path: the crate it is in.
    crates: BTreeSet<String>,
}

impl Names {
    /// The paths of programs, and these.
    fn new(more: Vec<(String, Says)>) -> Self {
        let own = PATHS.iter().map(|(path, says)| ((*path).to_owned(), *says));
        let mut paths: Vec<_> = own.chain(more).collect();
        for ring in ["ring", "aws_lc_rs"] {
            let all = RING.iter();
            paths.extend(all.map(|(path, says)| (format!("{ring}::{path}"), *says)));
        }
        let search = AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostLongest)
            .build(paths.iter().map(|(path, _)| path))
            .expect("the paths are fixed and few");
        let crates = paths.iter().filter_map(|(path, _)| path.split("::").next());
        let crates = crates.map(str::to_owned).collect();
        Self {
            search,
            says: paths.into_iter().map(|(_, says)| says).collect(),
            crates,
        }
    }
}

static NAMES: LazyLock<Names> = LazyLock::new(|| Names::new(Vec::new()));

pub(super) fn is_crypto_crate(name: &str) -> bool {
    NAMES.crates.contains(name) || IN_C.contains(&name)
}

/// Everything that a name says, each thing once.
fn says(names: &Names, name: &str) -> BTreeSet<Says> {
    let is_word = |letter: u8| letter.is_ascii_alphanumeric() || letter == b'_';
    let bytes = name.as_bytes();
    let mut out = BTreeSet::new();
    // What looks for the abilities of the processor is the same code for all
    // algorithms, and has the name of any of them.
    let function = without_types(name);
    let asks = ["cpuid", "init_get", "_detected"];
    if asks.iter().any(|word| function.contains(word)) {
        return out;
    }
    for found in names.search.find_iter(name) {
        let before = found.start().checked_sub(1).map(|at| bytes[at]);
        if before.is_some_and(|letter| is_word(letter) || letter == b':') {
            continue;
        }
        let path = &name[found.start()..found.end()];
        let rest = &bytes[found.end()..];
        // A crate by itself is no use of it.
        let whole = match path.contains("::") {
            true => rest.first().is_none_or(|letter| !is_word(*letter)),
            false => rest.starts_with(b"::"),
        };
        if whole || OPEN.iter().any(|open| path.ends_with(open)) {
            out.insert(names.says[found.pattern().as_usize()]);
        }
    }
    out
}

/// A name without the types it was made for.
fn without_types(name: &str) -> String {
    let mut depth = 0_usize;
    let mut last = ' ';
    let mut out = String::new();
    for letter in name.chars() {
        match letter {
            '<' => depth += 1,
            '>' if last != '-' => depth = depth.saturating_sub(1),
            _ if depth == 0 => out.push(letter),
            _ => {}
        }
        last = letter;
    }
    out
}

/// The crate whose code this is: that of the type for a method, and that of the
/// trait for one of a type that everybody has.
fn crate_of(name: &str) -> &str {
    let mut rest = name;
    loop {
        let cut = rest.trim_start_matches(['<', '&', '*', '[', '(', ' ', '_']);
        let cut = ["mut ", "const ", "dyn ", "impl "]
            .iter()
            .fold(cut, |cut, word| cut.strip_prefix(word).unwrap_or(cut));
        if cut.len() == rest.len() {
            break;
        }
        rest = cut;
    }
    let end = |text: &str| {
        text.find(|letter: char| !letter.is_alphanumeric() && letter != '_')
            .unwrap_or(text.len())
    };
    let first = &rest[..end(rest)];
    if rest[first.len()..].starts_with("::") {
        return first;
    }
    match name.split_once(" as ") {
        Some((_, of)) => &of[..end(of)],
        None => "",
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Whose {
    Own,
    Dependency,
    /// The standard library, and crates that only do what others ask for.
    Nobody,
}

/// The names of the project's own crates and of those it depends on.
#[derive(Default)]
struct Crates {
    own: BTreeSet<String>,
    others: BTreeSet<String>,
}

impl Crates {
    fn whose(&self, name: &str) -> Whose {
        let first = crate_of(name);
        if self.own.contains(first) {
            return Whose::Own;
        }
        let standard = STANDARD.contains(&first);
        // The standard library's code is made anew for what it works on.
        let mut words = name.split(|c: char| !c.is_alphanumeric() && c != '_' && c != ':');
        if standard
            && words.any(|word| {
                let first = word.split("::").next();
                word.contains("::") && first.is_some_and(|first| self.own.contains(first))
            })
        {
            return Whose::Own;
        }
        if first.is_empty()
            || standard
            || PLUMBING.contains(&first)
            || NAMES.crates.contains(first) && !matches!(first, "rustls" | "russh" | "native_tls")
        {
            return Whose::Nobody;
        }
        Whose::Dependency
    }
}

/// A source file that is named in the program: its crate, version if any,
/// and its path in that crate without the end.
type Source<'a> = (&'a str, Option<&'a str>, &'a str);

#[derive(Default)]
struct Folders<'a> {
    members: BTreeSet<&'a str>,
    vendored: BTreeSet<&'a str>,
}

/// The files whose names are there for the messages of a panic.
fn sources<'a>(bytes: &'a [u8], budget: &Budget) -> (BTreeSet<Source<'a>>, Folders<'a>) {
    static FOLDER: LazyLock<AhoCorasick> =
        LazyLock::new(|| AhoCorasick::new(["/src/", "\\src\\"]).expect("they are fixed and few"));
    let in_name = |byte: &u8| byte.is_ascii_alphanumeric() || b"-_.+".contains(byte);
    let mut out = BTreeSet::new();
    let mut workspace = Folders::default();
    for found in FOLDER.find_iter(bytes) {
        if budget.spend(384).is_none() {
            break;
        }
        let before = &bytes[found.start().saturating_sub(128)..found.start()];
        let start = before.iter().rposition(|byte| !in_name(byte));
        let folder = &before[start.map_or(0, |at| at + 1)..];
        let after = &bytes[found.end()..bytes.len().min(found.end() + 256)];
        let length = after
            .iter()
            .position(|byte| !in_name(byte) && !matches!(byte, b'/' | b'\\'))
            .unwrap_or(after.len());
        let (Ok(folder), Ok(path)) = (
            std::str::from_utf8(folder),
            std::str::from_utf8(&after[..length]),
        ) else {
            continue;
        };
        let Some(end) = path.find(".rs") else {
            continue;
        };
        let version = folder.rmatch_indices('-').find(|(at, _)| {
            let rest = &folder[at + 1..];
            rest.starts_with(|c: char| c.is_ascii_digit()) && rest.contains('.')
        });
        let (name, version) = version.map_or((folder, None), |(at, _)| {
            (&folder[..at], Some(&folder[at + 1..]))
        });
        if !name.is_empty() && name != "registry" {
            out.insert((name, version, &path[..end]));
            // Cargo runs rustc at the workspace root. Recognize relative member
            // paths, but not absolute paths or copies under vendor or third_party.
            let prefix = &before[..before.len() - folder.len()];
            let relative = prefix
                .rsplit(|b| !in_name(b) && !matches!(b, b'/' | b'\\' | b':'))
                .next()
                .unwrap_or_default();
            if version.is_none()
                && (relative.len() < prefix.len() || before.len() == found.start())
                && matches!(
                    relative,
                    b"" | b"crates/" | b"crates\\" | b"libs/" | b"libs\\"
                )
            {
                workspace.members.insert(name);
            } else if relative
                .split(|b| matches!(b, b'/' | b'\\'))
                .any(|part| matches!(part, b"vendor" | b"third_party" | b"third-party"))
            {
                workspace.vendored.insert(name);
            }
        }
    }
    (out, workspace)
}

/// A relative Cargo member path at the entry of this particular function.
fn member(path: &str, name: &str) -> bool {
    let path = path.replace('\\', "/");
    let Some((folder, file)) = path.split_once("/src/") else {
        return false;
    };
    let folder = folder
        .strip_prefix("crates/")
        .or_else(|| folder.strip_prefix("libs/"))
        .unwrap_or(folder);
    folder.replace('-', "_") == name
        && file.split('/').all(|part| !matches!(part, "" | "." | ".."))
        && file
            .rsplit_once(':')
            .is_some_and(|(file, _)| file.ends_with(".rs"))
}

/// An algorithm by its whole name, with a size or curve at the end of it.
pub(super) fn algorithm(name: &str) -> Option<Algorithm> {
    named(name).or_else(|| {
        name.match_indices('-').find_map(|(at, _)| {
            let of = &name[at + 1..];
            let of = curve(of).or_else(|| super::algorithms::size(of.parse().ok()?))?;
            Some(named(&name[..at])?.with(Some(of)))
        })
    })
}

/// What the whole program has, for names that leave something open.
#[derive(Default)]
struct Whole {
    says: BTreeSet<Says>,
    marks: BTreeSet<&'static str>,
}

impl Whole {
    /// The one algorithm of these kinds, if there is only one.
    fn only(&self, wanted: impl Fn(&Says) -> Option<Algorithm>) -> Option<Algorithm> {
        let mut all = self.says.iter().filter_map(wanted);
        let first = all.next()?;
        all.all(|other| other == first).then_some(first)
    }

    /// The algorithms that one name stands for.
    fn algorithms(&self, says: &BTreeSet<Says>) -> Vec<Found> {
        let known = |name: &str| algorithm(name).expect("the table names known algorithms");
        let cipher = |says: &Says| match says {
            Says::Aes(size) => Some(known("AES").with(Some(size))),
            Says::Is(name, _) => {
                Some(known(name)).filter(|found| found.primitive == Some("block-cipher"))
            }
            _ => None,
        };
        let on = |says: &Says| match says {
            Says::Curve(name) => curve(name),
            _ => None,
        };
        let digest = |says: &Says| match says {
            Says::Is(name, _) => Some(known(name)).filter(|a| a.primitive == Some("hash")),
            Says::Sha256 | Says::Sha512 => self.sha2(*says).first().copied(),
            _ => None,
        };
        let one = |found: Vec<Algorithm>| match found[..] {
            [first, ref rest @ ..] if rest.iter().all(|other| *other == first) => Some(first),
            _ => None,
        };
        let here = says.iter().filter_map(cipher).collect::<Vec<_>>();
        let mut out: Vec<Found> = Vec::new();
        for thing in says {
            match *thing {
                Says::Is(name, function) => out.push((known(name), function)),
                Says::Aes(_) => out.extend(cipher(thing).map(|aes| (aes, None))),
                Says::Mode(mode) => {
                    let of = one(here.clone())
                        .or_else(|| here.is_empty().then(|| self.only(cipher)).flatten());
                    out.push((of.unwrap_or(known("Unknown cipher")).in_mode(mode), None));
                }
                Says::Gcm => {
                    let aes = |says: &Says| match says {
                        Says::Aes(size) => Some(known("AES-GCM").with(Some(size))),
                        _ => None,
                    };
                    let here = one(says.iter().filter_map(aes).collect());
                    let all = here.or_else(|| self.only(aes));
                    out.push((all.unwrap_or(known("AES-GCM")), None));
                }
                Says::Hmac => {
                    let of = one(says.iter().filter_map(digest).collect());
                    let name = of.map(|of| format!("HMAC-{}", of.name));
                    let hmac = name.and_then(|name| named(&name));
                    out.push((hmac.unwrap_or(known("HMAC")), None));
                }
                Says::OnCurve(name, function) => {
                    let here = says.iter().find_map(on);
                    let all = || {
                        let mut all = self.says.iter().filter_map(on);
                        all.next().filter(|_| all.next().is_none())
                    };
                    out.push((known(name).with(here.or_else(all)), function));
                }
                // By itself it doesn't say what it is for.
                Says::Curve(name) => out.push((known("EC").with(curve(name)), None)),
                Says::Sha256 | Says::Sha512 => {
                    let all = self.sha2(*thing);
                    out.extend(all.into_iter().map(|digest| (digest, None)));
                }
                Says::Tls => out.push((tls(), None)),
                Says::Ssh => out.push((ssh(), None)),
            }
        }
        // A cipher in the name of a mode or of what it is part of.
        let all: Vec<_> = out.iter().map(|(algorithm, _)| *algorithm).collect();
        out.retain(|(algorithm, _)| {
            !PIECES.contains(&algorithm.name) || !all.iter().any(|a| says_more(a, algorithm))
        });
        out
    }

    /// The code is the same for a digest and its shorter one.
    fn sha2(&self, says: Says) -> Vec<Algorithm> {
        let both = match says {
            Says::Sha256 => ["SHA-256", "SHA-224"],
            _ => ["SHA-512", "SHA-384"],
        };
        let short = self.marks.contains(both[1]);
        let long = self.marks.contains(both[0]) || !short;
        let there = both.iter().zip([long, short]);
        there
            .filter(|(_, there)| *there)
            .filter_map(|(name, _)| named(name))
            .collect()
    }
}

/// Something that was found at one address, and what it is.
struct Thing {
    symbol: String,
    found: Vec<Found>,
    /// Only for a name: whose code it is.
    whose: Whose,
}

const STRIPPED: &str =
    "has no names of its functions, so cryptography that leaves no other trace is not found";
const BUILT_IN: &str = "has no names for functions that were built into others, so cryptography that leaves no other trace is not found";
const LOST_NAMES: &str = "has names that are broken or too long to be read";

/// Reads what is Rust in a program. The rest of it is read as any native one.
pub(super) fn read(into: &mut Cryptography, file: &File) -> Callers {
    Reader::new(into, file, file.bytes).read(into)
}

/// Reads what a module of WebAssembly that was made from Rust says of its crates.
/// `known` is what its numbers and tables have shown, at the line of a script that
/// it is packed into. Whether it is one of Rust at all.
pub(super) fn module(
    into: &mut Cryptography,
    file: &File,
    line: Option<u32>,
    known: &BTreeSet<Algorithm>,
) -> bool {
    let mut reader = Reader::new(into, file, file.bytes);
    if reader.sources.is_empty() {
        return false;
    }
    reader.line = line;
    for algorithm in known {
        let place = reader.place(Evidence::Linked, "constants", None);
        reader.found((*algorithm, None), place);
    }
    reader.files();
    reader.only_there();
    reader.unknown(into, &Whole::default(), false);
    let crates = std::mem::take(&mut reader.crates);
    reader.write(into, &crates);
    true
}

/// What the rest of a program is read with: what was found, and whose code each
/// function is.
pub(super) struct Callers {
    pub(super) found: Vec<Algorithm>,
    crates: Crates,
}

impl Callers {
    /// The name of a function as it is in the source, and whether that is code of
    /// a dependency.
    pub(super) fn told(&self, raw: &str, budget: &Budget) -> (String, bool) {
        if budget.spend(raw.len() * 4).is_none() || raw.len() > program::MAX_RAW {
            return (crate::printable(&super::name(raw)), false);
        }
        let mut name = String::new();
        let is_rust = plain(raw, &mut name);
        let is_other = is_rust && self.crates.whose(&name) != Whose::Own;
        (name, is_other)
    }
}

struct Reader<'a> {
    file: &'a File<'a>,
    line: Option<u32>,
    bytes: &'a [u8],
    crates: Crates,
    sources: BTreeSet<Source<'a>>,
    shared_names: BTreeSet<String>,
    /// Whether the program lists everything it was built from.
    listed: bool,
    default_builder: bool,
    named_provider: Option<&'static str>,
    provider_unfollowed: bool,
    /// The bytes of the texts in what was found.
    kept: usize,
    out: BTreeMap<Algorithm, Vec<(Option<&'static str>, Occurrence)>>,
}

impl<'a> Reader<'a> {
    fn new(into: &mut Cryptography, file: &'a File<'a>, bytes: &'a [u8]) -> Self {
        let (sources, workspace) = sources(bytes, file.budget);
        let plain = |name: &str| name.replace('-', "_");
        let listed = packages::listed(bytes, file.budget);
        for package in listed.iter().flatten().filter(|package| !package.local) {
            use super::libraries::{add, Kind, Origin};
            add(
                into,
                file,
                Kind::Cargo,
                &package.name,
                &package.version,
                file.path,
                Origin::Auditable,
            );
        }
        let mut others: BTreeSet<_> = into.packages.iter().map(|name| plain(name)).collect();
        let versions = sources.iter().filter(|(_, version, _)| version.is_some());
        others.extend(versions.map(|(name, ..)| plain(name)));
        // A library is named after its crate: `libplanted.so`.
        let name = file.name().split('.').next().unwrap_or_default();
        let own = [name, name.strip_prefix("lib").unwrap_or(name)];
        let mut own: BTreeSet<_> = own.iter().map(|name| plain(name)).collect();
        // Those of a workspace are in its own folders, without a version.
        let folders = sources.iter().filter(|(_, version, _)| version.is_none());
        own.extend(folders.map(|(name, ..)| plain(name)));
        let all = || listed.iter().flatten();
        others.extend(all().filter(|p| !p.local).map(|p| plain(&p.name)));
        own.retain(|name| !is_known(name));
        // When the package list is absent, a workspace path is stronger
        // evidence than a crate name. A second copy needs per-caller evidence.
        let mut shared_names = BTreeSet::new();
        if listed.is_none() {
            others.extend(workspace.vendored.into_iter().map(plain));
            for name in workspace.members.into_iter().map(plain) {
                if others.contains(&name) {
                    shared_names.insert(name);
                } else {
                    own.insert(name);
                }
            }
        }
        // The list knows better than a name that others have too.
        own.extend(all().filter(|p| p.local).map(|p| plain(&p.name)));
        own.retain(|name| !others.contains(name));
        Self {
            file,
            line: None,
            bytes,
            crates: Crates { own, others },
            sources,
            shared_names,
            listed: listed.is_some(),
            default_builder: false,
            named_provider: None,
            provider_unfollowed: false,
            kept: 0,
            out: BTreeMap::new(),
        }
    }

    fn found(&mut self, (algorithm, function): Found, place: Occurrence) {
        let caller = place.caller.as_ref().map_or(0, String::len);
        self.kept += size_of::<Occurrence>() + place.symbol.len() + caller;
        let places = self.out.entry(algorithm).or_default();
        if self.kept <= MAX_NAMES || places.is_empty() {
            places.push((function, place));
        }
    }

    fn place(&self, evidence: Evidence, symbol: &str, caller: Option<String>) -> Occurrence {
        Occurrence {
            evidence,
            location: self.file.path.to_owned(),
            line: self.line,
            symbol: super::name(symbol),
            caller,
            source: None,
        }
    }

    fn read(mut self, into: &mut Cryptography) -> Callers {
        let program = Program::read(self.bytes, self.file.budget);
        let arm64 = program.as_ref().map(Program::arm64).unwrap_or_default();
        let marks = marks::find(self.bytes, &arm64);
        let mut whole = Whole {
            marks: marks.iter().map(|mark| mark.name).collect(),
            ..Whole::default()
        };
        // What couldn't be read isn't missing.
        let mut has_names = None;
        let mut things: BTreeMap<u64, Thing> = BTreeMap::new();
        if let Some(program) = &program {
            if program.lost_names {
                into.missed(self.file.path, LOST_NAMES);
            }
            has_names = self.names(program, &mut whole, &mut things, into);
            for mark in &marks {
                if marks::presence_only(mark.name) {
                    continue;
                }
                let Some(address) = program.address(mark.at) else {
                    continue;
                };
                let algorithm = algorithm(mark.name).expect("marks have known names");
                things.entry(address).or_insert_with(|| Thing {
                    symbol: format!("the constants of {}", mark.name),
                    found: vec![(algorithm, None)],
                    whose: Whose::Nobody,
                });
            }
            match program.uses(&things, self.file.budget) {
                Some(uses) => self.uses(program, &things, &uses),
                None => into.missed(self.file.path, crate::SPENT),
            }
        } else {
            into.missed(
                self.file.path,
                "which of its code uses what could not be told",
            );
        }
        for thing in things.into_values() {
            for found in thing.found {
                let place = self.place(Evidence::Linked, &thing.symbol, None);
                self.found(found, place);
            }
        }
        for mark in &marks {
            let algorithm = algorithm(mark.name).expect("marks have known names");
            let symbol = format!("the constants of {}", mark.name);
            let place = self.place(Evidence::Linked, &symbol, None);
            self.found((algorithm, None), place);
        }
        // Both can hide crates that nothing else shows, unless the list has them.
        if let (false, Some(has_names)) = (self.listed, has_names) {
            into.missed(self.file.path, if has_names { BUILT_IN } else { STRIPPED });
        }
        self.files();
        self.only_there();
        self.unknown(into, &whole, has_names == Some(true));
        let crates = std::mem::take(&mut self.crates);
        let found = self.out.keys().copied().collect();
        self.write(into, &crates);
        Callers { found, crates }
    }

    /// Reads every name once. `false` if there are none of Rust's, and `None` if
    /// not all could be read.
    fn names(
        &mut self,
        program: &Program,
        whole: &mut Whole,
        things: &mut BTreeMap<u64, Thing>,
        into: &mut Cryptography,
    ) -> Option<bool> {
        let mut any = false;
        let mut all = !program.lost_names;
        let mut telling: Vec<(u64, String, BTreeSet<Says>)> = Vec::new();
        let mut name = String::new();
        let mut last = "";
        let mut kept = 0;
        let mut crates = BTreeSet::new();
        for (address, raw) in program.symbols() {
            if raw == last {
                continue;
            }
            last = raw;
            // Most of the work is to read the name, however short it becomes.
            if self.file.budget.spend(raw.len() * 4).is_none() {
                into.missed(self.file.path, crate::SPENT);
                all = false;
                break;
            }
            if !plain(raw, &mut name) {
                continue;
            }
            any = true;
            if self.file.budget.spend(name.len() * 4).is_none() {
                into.missed(self.file.path, crate::SPENT);
                all = false;
                break;
            }
            let first = crate_of(&name);
            if name.strip_prefix(first) == Some("::main") {
                self.crates.own.insert(first.to_owned());
            }
            if !crates.contains(first) {
                crates.insert(first.to_owned());
            }
            let says = says(&NAMES, &name);
            if !says.is_empty() || provider_choice(&name).is_some() {
                kept += name.len();
                if kept > MAX_NAMES {
                    into.missed(self.file.path, MORE_NAMES);
                    all = false;
                    break;
                }
                whole.says.extend(&says);
                telling.push((address, name.clone(), says));
            }
        }
        crates.retain(|name| !self.crates.own.contains(name) && !STANDARD.contains(&&**name));
        self.crates.others.extend(crates);
        for (address, name, says) in telling {
            let found = whole.algorithms(&says);
            let whose = self.crates.whose(&name);
            things.entry(address).or_insert_with(|| Thing {
                symbol: name,
                found,
                whose,
            });
        }
        (any || all).then_some(any)
    }

    fn uses(&mut self, program: &Program, things: &BTreeMap<u64, Thing>, uses: &[program::Use]) {
        for thing in things.values() {
            // The project's own code, made for an algorithm.
            if thing.whose == Whose::Own {
                for found in &thing.found {
                    let place = self.place(Evidence::OwnCall, &thing.symbol, None);
                    self.found(*found, place);
                }
            }
        }
        // Only consult debug lines when a workspace member and a dependency
        // share a crate name. Resolve each caller separately, never the whole crate.
        let mut lines = BTreeMap::new();
        if !self.shared_names.is_empty() && self.file.budget.spend(64 * uses.len()).is_some() {
            let starts: Vec<_> = uses
                .iter()
                .map(|used| program.start(used.function))
                .collect();
            lines = super::native::lines::of(&program.object, &starts, self.file.budget);
        }
        let mut names: HashMap<usize, (String, Whose)> = HashMap::new();
        let mut providers = BTreeMap::new();
        for used in uses {
            if self.file.budget.is_spent() {
                break;
            }
            let thing = &things[&used.address];
            let (caller, whose) = names.entry(used.function).or_insert_with(|| {
                let name = program.name(used.function);
                let first = crate_of(&name);
                let whose = if self.shared_names.contains(first)
                    && lines
                        .get(&program.start(used.function))
                        .is_some_and(|path| member(path, first))
                {
                    Whose::Own
                } else {
                    self.crates.whose(&name)
                };
                let _ = self.file.budget.spend(name.len() * 32);
                (super::name(&name), whose)
            });
            let evidence = match whose {
                Whose::Own => Evidence::OwnCall,
                Whose::Dependency if crate_of(caller) != crate_of(&thing.symbol) => {
                    Evidence::DependencyCall
                }
                _ => continue,
            };
            let choice = (crate_of(caller) != "rustls")
                .then(|| provider_choice(&thing.symbol))
                .flatten();
            match choice {
                Some(ProviderCall::Factory(provider)) => {
                    providers.insert(used.function, provider);
                }
                Some(ProviderCall::ExplicitBuilder) => match providers.remove(&used.function) {
                    Some(provider) if self.named_provider.is_none_or(|known| known == provider) => {
                        self.named_provider = Some(provider);
                    }
                    _ => self.provider_unfollowed = true,
                },
                Some(ProviderCall::DefaultBuilder) => self.default_builder = true,
                Some(ProviderCall::Custom) => self.provider_unfollowed = true,
                None => {}
            }
            for (algorithm, function) in &thing.found {
                let place = self.place(evidence, &thing.symbol, Some(caller.clone()));
                let makes =
                    thing.symbol.contains("PrivateKey>::new") || *function == Some("keygen");
                let size = (algorithm.name == "RSA" && makes)
                    .then(|| key_size(&used.numbers))
                    .flatten();
                self.found((algorithm.with(size), *function), place);
            }
        }
    }

    /// The files that the messages of a panic name.
    fn files(&mut self) {
        let mut found = BTreeSet::new();
        for (name, _, path) in &self.sources {
            let path = path.replace('\\', "/");
            let mut rows = FILES.iter();
            let row = rows.find(|(of, start, _)| of == name && path.starts_with(start));
            if let Some((_, _, algorithm)) = row {
                found.insert((*algorithm, format!("{name}/src/{path}.rs")));
            }
        }
        for (name, file) in found {
            let algorithm = match name {
                "TLS" => Some(tls()),
                "SSH" => Some(ssh()),
                _ => algorithm(name),
            };
            let algorithm = algorithm.expect("the table names known algorithms");
            let place = self.place(Evidence::Linked, &file, None);
            self.found((algorithm, None), place);
        }
    }

    /// Crates that are in the program, and of which nothing else was seen.
    fn only_there(&mut self) {
        let plain = |name: &str| name.replace('-', "_");
        let mut crates: BTreeMap<&str, Vec<Algorithm>> = BTreeMap::new();
        for (name, _, is) in FILES {
            if self.crates.others.contains(&plain(name)) {
                crates.entry(name).or_default().extend(algorithm(is));
            }
        }
        let mut found = Vec::new();
        for (name, brings) in crates {
            let is_seen = brings.iter().any(|algorithm| {
                self.out.keys().any(|other| {
                    other.family.is_some() && other.family == algorithm.family
                        || algorithm.name == "EC" && other.parameter == algorithm.parameter
                        || algorithm.name == "RSA" && other.name.starts_with("RSA")
                })
            });
            if !is_seen {
                found.extend(brings.into_iter().map(|algorithm| (algorithm, name)));
            }
        }
        for (algorithm, name) in found {
            let place = self.place(Evidence::LibraryName, name, None);
            self.found((algorithm, None), place);
        }
    }

    /// Names what sounds like cryptography and isn't known.
    fn unknown(&self, into: &mut Cryptography, whole: &Whole, has_names: bool) {
        let has = |name: &str| self.crates.others.contains(name);
        let both =
            has("curve25519_dalek") || self.sources.iter().any(|s| s.0 == "curve25519-dalek");
        // One use of the cipher in both, and it is weak only in one.
        let des = named("DES").and_then(|des| self.out.get(&des));
        if best(des) <= Some(Evidence::Linked)
            && des.is_some()
            && !whole.says.contains(&Says::Is("3DES", None))
        {
            into.missed(
                self.file.path,
                "uses DES, and whether once or as 3DES could not be told",
            );
        }
        let is_found = |name: &str| named(name).is_some_and(|a| self.out.contains_key(&a));
        if both && !is_found("X25519") && !(has_names && is_found("Ed25519")) {
            into.missed(
                self.file.path,
                "computes on Curve25519, and whether for a key exchange (X25519) could not be told",
            );
        }
        // The program's own names, or what it takes from the library, tell more of
        // OpenSSL.
        let mut in_c = IN_C.iter().filter(|name| **name != "openssl_sys");
        if let Some(name) = in_c.find(|name| has(name)) {
            into.missed(
                self.file.path,
                format!("has a library in C in it ({name}), and which of its cryptography is used can't be told"),
            );
        }
        let unknown: Vec<_> = self
            .crates
            .others
            .iter()
            .filter(|name| !is_known(name) && !into.packages.contains(*name))
            .filter(|name| {
                let mut parts = name.split('_');
                parts.any(|part| TELLING.contains(&part))
            })
            .map(String::as_str)
            .collect();
        if !unknown.is_empty() {
            let more = unknown.len().saturating_sub(8);
            let mut names = unknown[..unknown.len() - more].join(", ");
            if more > 0 {
                names = format!("{names} and {more} more");
            }
            into.missed(
                self.file.path,
                format!("has crates that may bring cryptography of their own: {names}"),
            );
        }
    }

    /// Hands over what was found, without what says less than something else.
    fn write(mut self, into: &mut Cryptography, crates: &Crates) {
        if self.kept > MAX_NAMES {
            into.missed(self.file.path, MORE_PLACES);
        }
        let has = |name: &str| self.out.keys().any(|algorithm| algorithm.name == name);
        let chacha = has("ChaCha")
            || has(marks::STREAM) && self.out.keys().any(|one| marks::is_chacha(one.name));
        if let Some(aead) = marks::stream_with_poly1305(
            chacha,
            has("Poly1305"),
            has("Salsa20") || has("XSalsa20-Poly1305"),
        )
        .and_then(named)
        {
            if !self.out.contains_key(&aead) {
                let mut places = self
                    .out
                    .remove(&named("Poly1305").expect("it has a row"))
                    .unwrap_or_default();
                for (function, place) in &mut places {
                    *function = None;
                    place.evidence = Evidence::Linked;
                }
                self.out.insert(aead, places);
            }
        }
        let mut less = Vec::new();
        for (algorithm, places) in &self.out {
            let sure = best(Some(places));
            let calls = || places.iter().filter(|(_, p)| p.evidence < Evidence::Linked);
            let is_inner = |symbol: &str| {
                let symbol = symbol.trim_start_matches('<');
                INNER.iter().any(|start| symbol.starts_with(start))
            };
            // Code can use a cipher by itself, and also as part of another.
            let by_itself = PIECES.contains(&algorithm.name)
                && algorithm.mode.is_none()
                && calls().any(|(_, place)| !is_inner(&place.symbol));
            if by_itself {
                continue;
            }
            let mut others = self.out.iter();
            let more = others
                .find(|(other, places)| best(Some(places)) <= sure && says_more(other, algorithm));
            if let Some((other, _)) = more {
                less.push(*algorithm);
                if PIECES.contains(&algorithm.name) && calls().next().is_some() {
                    into.missed(
                        self.file.path,
                        format!(
                            "calls the code of {}, and whether only for {} could not be told",
                            algorithm.name, other.name
                        ),
                    );
                }
            }
        }
        self.out.retain(|algorithm, _| !less.contains(algorithm));
        let versions = versions(&self.sources);
        let has_rustls = crates.others.contains("rustls")
            || self.sources.iter().any(|(name, ..)| *name == "rustls");
        if self.out.contains_key(&tls()) && has_rustls {
            self.rustls_default(into, crates, &versions);
        }
        for (algorithm, places) in self.out {
            let calls = places
                .iter()
                .any(|(_, place)| place.evidence < Evidence::Linked);
            let mut linked = false;
            for (function, place) in places {
                // One place shows that it is there. Where it is used says more.
                if place.evidence >= Evidence::Linked
                    && (calls || std::mem::replace(&mut linked, true))
                {
                    continue;
                }
                let finding = into.found(algorithm, function, place);
                if algorithm == tls() {
                    finding.versions.extend(&versions);
                }
            }
        }
    }

    fn rustls_default(&self, into: &mut Cryptography, crates: &Crates, versions: &[&'static str]) {
        let sources = || self.sources.iter().filter(|(name, ..)| *name == "rustls");
        let mut found = sources().filter_map(|(_, version, _)| *version);
        let version = found
            .next()
            .filter(|first| found.all(|next| next == *first));
        let has = |module: &str| {
            sources().any(|(_, _, path)| {
                let starts = path
                    .strip_prefix("crypto/")
                    .or_else(|| path.strip_prefix("crypto\\"));
                starts.is_some_and(|path| path.split(['/', '\\']).next() == Some(module))
            })
        };
        let ring = has("ring") || crates.others.contains("ring");
        let aws_fips = crates.others.contains("aws_lc_fips_sys");
        let aws = has("aws_lc_rs")
            || aws_fips
            || crates.others.contains("aws_lc_sys")
            || crates.others.contains("aws_lc_rs");
        let (provider, candidates): (_, &[_]) = match (ring, aws) {
            (true, false) => (Some("ring"), &[]),
            (false, true) => (Some("aws-lc-rs"), &[]),
            _ => (None, &["ring", "aws-lc-rs"]),
        };
        let provider_row = version.zip(provider).and_then(|(version, provider)| {
            key_exchange::known("rustls", version).map(|row| &row[provider])
        });
        let status = if provider.is_none() {
            Some("program's key exchange provider could not be checked")
        } else if aws_fips {
            Some("depends on how it was built (FIPS provider)")
        } else if provider_row.is_none_or(serde_json::Value::is_null) {
            None
        } else if provider_row.is_some_and(|row| row["alternate-groups"].is_array()) {
            Some(BUILD_DEPENDENT)
        } else if self.provider_unfollowed
            || self
                .named_provider
                .is_some_and(|named| Some(named) != provider)
            || !(self.default_builder || self.named_provider == provider)
        {
            Some(UNCONFIRMED)
        } else {
            None
        };
        let versions: Vec<_> = versions
            .iter()
            .map(|version| {
                if *version == "1.2" {
                    "TLS 1.2"
                } else {
                    "TLS 1.3"
                }
            })
            .collect();
        Library {
            name: "rustls",
            version: version.unwrap_or_default(),
            version_from: self.file.path,
            version_source: "Rust crate source path",
            provider,
            provider_candidates: candidates,
            protocols: (!versions.is_empty()).then_some(&versions),
            role: None,
        }
        .record(into, tls(), self.file.path, status);
    }
}

enum ProviderCall {
    Factory(&'static str),
    DefaultBuilder,
    ExplicitBuilder,
    Custom,
}

/// Positive evidence requires a built-in factory and an explicit builder in
/// the same caller, or the implicit builder. Named mutations defeat that match.
fn provider_choice(name: &str) -> Option<ProviderCall> {
    if name.contains("rustls::crypto::SupportedKxGroup") {
        if [
            "::push",
            "::insert",
            "::retain",
            "::truncate",
            "::clear",
            "::extend",
            "::append",
        ]
        .iter()
        .any(|operation| name.contains(operation))
        {
            return Some(ProviderCall::Custom);
        }
        return None;
    }
    match name {
        "rustls::crypto::ring::default_provider" => return Some(ProviderCall::Factory("ring")),
        "rustls::crypto::aws_lc_rs::default_provider" => {
            return Some(ProviderCall::Factory("aws-lc-rs"))
        }
        _ => {}
    }
    if crate_of(name) != "rustls" {
        return None;
    }
    let (owner, method) = name.rsplit_once("::")?;
    match (owner.trim_end_matches('>').rsplit("::").next()?, method) {
        ("ClientConfig" | "ServerConfig", "builder") => Some(ProviderCall::DefaultBuilder),
        ("ClientConfig" | "ServerConfig", "builder_with_provider" | "builder_with_details") => {
            Some(ProviderCall::ExplicitBuilder)
        }
        ("CryptoProvider", "install_default")
        | ("kx_group" | "kx" | "pq", "X25519" | "SECP256R1" | "SECP384R1" | "X25519MLKEM768") => {
            Some(ProviderCall::Custom)
        }
        _ => None,
    }
}

/// Ciphers that others are made of.
const PIECES: &[&str] = &["AES", "Blowfish", "ChaCha", "ChaCha20", "DES"];

/// Functions of a cipher that only its own crate calls. They are also called
/// from elsewhere when the ones around them were built into their caller.
const INNER: &[&str] = &[
    "aes::armv8::",
    "aes::ni::",
    "aes::soft::fixslice::",
    "des::des::Des::",
    "des::des::Des>::",
    "des::des::gen_keys",
];

/// Whether one of these says all that the other does, and more.
fn says_more(one: &Algorithm, other: &Algorithm) -> bool {
    let known = other.parameter.is_some();
    one != other
        && (one.name == other.name && !known && other.mode.is_none()
            || one.name == other.name && one.parameter == other.parameter && other.mode.is_none()
            || match other.name {
                "AES" => {
                    one.family == Some("AES")
                        && one.name != "AES"
                        && (!known || one.parameter == other.parameter)
                }
                "Blowfish" => one.name == "bcrypt",
                "ChaCha" => one.name.starts_with("ChaCha20"),
                marks::STREAM => marks::stream_family(one.name),
                "ChaCha20" => one.name.ends_with("ChaCha20-Poly1305"),
                "DES" => one.name == "3DES",
                "ECDSA" => !known && one.name.starts_with("ECDSA"),
                "EC" => {
                    matches!(one.name, "ECDSA" | "ECDH" | "ECDSA-secp256k1")
                        && one.parameter == other.parameter
                }
                "HMAC" => one.name.starts_with("HMAC-"),
                "ML-DSA" | "ML-KEM" | "SLH-DSA" => one.name.starts_with(other.name),
                "Poly1305" => one.name.ends_with("-Poly1305"),
                "RSA" => !known && one.name.starts_with("RSA"),
                "BLAKE2" => one.family == Some("BLAKE2"),
                "SHA-3" => one.family == Some("SHA-3"),
                _ => false,
            })
}

/// The versions of TLS that rustls was built with. Each has files of its own.
fn versions(sources: &BTreeSet<Source>) -> Vec<&'static str> {
    let has = |of: &str| {
        let mut all = sources.iter().filter(|(name, ..)| *name == "rustls");
        all.any(|(_, _, path)| path.contains(of))
    };
    let known = [("tls12", "1.2"), ("tls13", "1.3")];
    let there = known.iter().filter(|(file, _)| has(file));
    there.map(|(_, version)| *version).collect()
}

/// The surest that any of these places is.
fn best(places: Option<&Vec<(Option<&'static str>, Occurrence)>>) -> Option<Evidence> {
    places?.iter().map(|(_, place)| place.evidence).min()
}

fn is_known(name: &str) -> bool {
    NAMES.crates.contains(name)
        || [PLUMBING, STANDARD, HELPERS, IN_C]
            .iter()
            .any(|list| list.contains(&name))
}

/// The only size of a key among these numbers.
fn key_size(numbers: &[u32]) -> Option<&'static str> {
    const SIZES: &[u32] = &[1024, 1536, 2048, 3072, 4096, 6144, 8192, 16384];
    let mut sizes = numbers.iter().filter(|number| SIZES.contains(number));
    let first = sizes.next()?;
    sizes
        .all(|other| other == first)
        .then(|| super::algorithms::size(*first as i32))?
}

/// Crates that bring a library in C.
const IN_C: &[&str] = &[
    "aws_lc_sys",
    "aws_lc_fips_sys",
    "boring_sys",
    "libsodium_sys",
    "mbedtls",
    "openssl_sys",
    "wolfssl_sys",
];

/// Crates with such a word in their name that only join others together, find a
/// file, or have the assembly of a crate that is known.
const HELPERS: &[&str] = &[
    "curve25519_dalek_derive",
    "hyper_openssl",
    "md5_asm",
    "openssl",
    "openssl_probe",
    "postgres_openssl",
    "sha1_asm",
    "sha2_asm",
    "tokio_openssl",
];

/// Words in the name of a crate that brings cryptography of its own.
const TELLING: &[&str] = &[
    "aead",
    "aes",
    "age",
    "bls12",
    "blst",
    "botan",
    "bn254",
    "chacha20",
    "crypto",
    "cryptography",
    "cryptoxide",
    "curve25519",
    "dilithium",
    "dryoc",
    "ecdsa",
    "ed25519",
    "falcon",
    "frost",
    "gcrypt",
    "graviola",
    "kyber",
    "md5",
    "mldsa",
    "mlkem",
    "nettle",
    "noise",
    "openpgp",
    "openssl",
    "orion",
    "pairing",
    "pgp",
    "poseidon",
    "pqcrypto",
    "ristretto",
    "rsa",
    "schnorr",
    "secp256k1",
    "secp256r1",
    "sha1",
    "sha2",
    "sha256",
    "sha3",
    "snow",
    "sodium",
    "sodiumoxide",
    "sphincs",
    "symcrypt",
    "x25519",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_path_names_a_known_algorithm() {
        for (path, says) in PATHS.iter().chain(RING) {
            if let Says::Is(name, _) | Says::OnCurve(name, _) = says {
                assert!(algorithm(name).is_some(), "{path}: {name}");
            }
        }
        for (name, path, is) in FILES {
            let protocol = matches!(*is, "TLS" | "SSH");
            assert!(protocol || algorithm(is).is_some(), "{name}/{path}: {is}");
        }
    }

    #[test]
    fn code_belongs_to_a_crate() {
        for (name, expected) in [
            ("planted::main", "planted"),
            (
                "<aes_gcm::AesGcm<aes::Aes256> as aead::Aead>::encrypt",
                "aes_gcm",
            ),
            ("<&mut [planted::Key] as core::fmt::Debug>::fmt", "planted"),
            ("<[u8; 32] as planted::Seal>::seal", "planted"),
            ("<u8>::from", ""),
            ("main", ""),
        ] {
            assert_eq!(crate_of(name), expected, "{name}");
        }
    }

    #[test]
    fn a_path_counts_as_a_whole() {
        assert_eq!(
            says(&NAMES, "sha2::Sha256"),
            [Says::Is("SHA-256", None)].into()
        );
        assert!(says(&NAMES, "sha2::Sha256Wrapper").is_empty());
        assert!(says(&NAMES, "my::sha2::Sha256").is_empty());
        assert!(says(&NAMES, "my_sha2::Sha256").is_empty());
        assert!(says(&NAMES, "hkdf").is_empty());
        // What asks for the abilities of the processor, and what works on it.
        assert!(says(
            &NAMES,
            "aes::autodetect::aes_intrinsics::init_get::init_inner"
        )
        .is_empty());
        assert!(!says(
            &NAMES,
            "<sha2::Sha256 as planted::Seal<planted::cpuid::Id>>::seal"
        )
        .is_empty());
    }

    #[test]
    fn files_are_found_in_messages_without_an_end() {
        let bytes =
            b"xx/root/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/md-5-0.10.6/src/lib.rs\
            crates/seal/src/a/b.rsC:\\x\\sha2-0.10.9\\src\\sha256.rs";
        let budget = Budget::new(1 << 20);
        budget.begin(bytes.len());
        let (found, _) = sources(bytes, &budget);
        assert!(found.contains(&("md-5", Some("0.10.6"), "lib")));
        assert!(found.contains(&("seal", None, "a/b")));
        assert!(found.contains(&("sha2", Some("0.10.9"), "sha256")));
        assert_eq!(found.len(), 3);
    }
}
