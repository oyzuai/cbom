//! JavaScript and TypeScript: npm packages, bundles, and the programs and pages
//! that use them. Everything there is text, and asks for cryptography by name:
//! `crypto.createHash("md5")`, `crypto.subtle.sign({name: "ECDSA"}, …)`,
//! `jwt.sign(…, {algorithm: "RS256"})`. Tools that make the code short change the
//! names of its variables, and never those of functions in other modules.

mod checks;
mod connections;
mod map;
mod program;
pub(super) mod runtime;
mod table;
mod tokens;

use super::{
    address::{Address, ADDRESS, HANDED},
    algorithms::{curve, hash, hmac, named, size, tls, token, Algorithm, MATH_RANDOM},
    checks::{Checks, MAYBE},
    linux_kernel::source_code::LineEnds,
    marks::{Rotations, ScriptMarks, STREAM},
    material::{self, Marks as Marked},
    native::wasm,
    settings, Cryptography, Evidence, File, Occurrence, TlsVersions, WorkParameters, WorkValue,
    LIBRARY, MORE_PLACES,
};
use crate::{shortened, Budget, SPENT};
use aho_corasick::AhoCorasick;
use flate2::read::{GzDecoder, ZlibDecoder};
use program::{is_asking, Marks, Program, Use, Value, Values, HOLE};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    hash::{DefaultHasher, Hash, Hasher},
    io::Read,
    sync::{Arc, LazyLock},
};
use table::{
    Ask, CONSTANTS, CRYPTO, CURVES, FAMILIES, LIBRARIES, NOBLE, PACKAGES, SAME, TLS, TOKEN_KEYS,
};
use tokens::{Dialect, Kind};

const MARKS: Marks = Marks {
    is_module: |name| is_known(&canonical(name).0) || connections::is_library(name),
    is_connecting: connections::is_method,
    is_member: |name| {
        matches!(name, b"subtle" | b"webcrypto" | b"getBuiltinModule")
            || CRYPTO
                .iter()
                .any(|function| function.3 && function.0.as_bytes() == name)
    },
};

/// Whether a module does something that is looked for here.
fn is_known(module: &str) -> bool {
    module == "crypto"
        || is_library(module)
        || PACKAGES.iter().any(|package| package.0 == module)
        || TLS.iter().any(|(tls, _)| *tls == module)
}

/// What waits until all files are known.
#[derive(Default, serde::Serialize, serde::Deserialize)]
pub(super) struct Later {
    /// Packages with code that is given the name of an algorithm.
    #[serde(with = "crate::wire::paths")]
    open: BTreeSet<String>,
    /// The names of algorithms in the code of each package.
    #[serde(with = "crate::wire::path_keys")]
    choices: BTreeMap<String, BTreeSet<(Algorithm, Occurrence)>>,
    /// What was found in scripts whose source map hasn't come yet, by its path.
    #[serde(with = "crate::wire::path_keys")]
    waiting: BTreeMap<String, Vec<Waiting>>,
    /// Maps whose script hasn't come yet, and how much they take.
    #[serde(with = "crate::wire::path_keys")]
    maps: HashMap<String, Vec<u8>>,
    size: usize,
    peak: usize,
    limited: bool,
    /// The paths of the maps that all scripts so far can have.
    #[serde(skip)]
    expected: HashSet<u64>,
    #[serde(with = "crate::wire::paths")]
    expected_paths: BTreeSet<String>,
    #[serde(skip)]
    save_paths: bool,
    expected_size: usize,
}

impl Later {
    pub(super) fn absorb(&mut self, other: Self) -> Option<()> {
        let Self {
            open,
            choices,
            waiting,
            maps,
            size,
            peak,
            limited,
            expected,
            expected_paths: _,
            save_paths: _,
            expected_size: _,
        } = other;
        if limited
            || self.limited
            || self.size + peak > MAX_MAPS
            || !self.expected.is_disjoint(&expected)
            || self
                .maps
                .keys()
                .any(|path| expected.contains(&hash_of(path)))
            || maps
                .keys()
                .any(|path| self.maps.contains_key(path) || self.expected.contains(&hash_of(path)))
            || choices.iter().any(|(path, places)| {
                self.choices
                    .get(path)
                    .is_some_and(|old| old.len() + places.len() >= MAX_CHOICES)
            })
        {
            return None;
        }
        for (path, places) in choices {
            self.choices.entry(path).or_default().extend(places);
        }
        for (path, places) in waiting {
            self.waiting.entry(path).or_default().extend(places);
        }
        self.open.extend(open);
        self.maps.extend(maps);
        self.peak = self.peak.max(self.size + peak);
        self.size += size;
        self.expected.extend(expected);
        Some(())
    }

    pub(super) fn save_paths(&mut self) {
        self.save_paths = true;
    }

    pub(super) fn restore_paths(&mut self) -> Option<()> {
        if self.expected_size > MAX_MAPS || self.limited {
            return None;
        }
        self.expected = self
            .expected_paths
            .iter()
            .map(|path| hash_of(path))
            .collect();
        Some(())
    }
}

/// One find, with the places that its source map is asked for.
#[derive(serde::Serialize, serde::Deserialize)]
struct Waiting {
    found: Found,
    place: Occurrence,
    at: map::Place,
    /// The names of the functions around it.
    callers: Vec<(Arc<str>, map::Place)>,
}

impl Waiting {
    /// For a script that has no map.
    fn report(mut self, into: &mut Cryptography) {
        self.place.caller = named_well(self.callers.into_iter().map(|(name, _)| name));
        self.found.report(into, self.place);
    }
}

/// What all maps that wait can take.
const MAX_MAPS: usize = 64 << 20;
const MAX_MAPPED: usize = 64 << 20;

const CHOSEN: &str = "an algorithm is chosen when it runs";
const BY_KEY: &str = "signs, agrees or encapsulates with a key, and its kind is not told";
const MADE: &str = "runs code that it puts together when it runs";
const PACKED: &str = "has WebAssembly in it, in a form that could not be read";
const ELSEWHERE_WASM: &str = "runs WebAssembly, and where that comes from is not told";
/// A module that is smaller only asks if something is supported, or joins others.
const MIN_MODULE: usize = 256;
const MAX_MODULE: usize = 64 << 20;
/// How many uses and names are kept of one file.
const MAX_FOUND: usize = 100_000;
const MAX_CHOICES: usize = 10_000;
/// Code in texts in code.
const MAX_NESTED: usize = 3;

pub(super) fn is_script(bytes: &[u8], extension: &str) -> bool {
    if matches!(
        extension,
        "js" | "mjs" | "cjs" | "jsx" | "ts" | "tsx" | "mts" | "cts"
    ) {
        return true;
    }
    if !bytes.starts_with(b"#!") {
        return false;
    }
    let first = &bytes[..LineEnds::JavaScript.offset(bytes)];
    let runs =
        |name: &[u8]| first.ends_with(name) || crate::contains(first, &[name, b" "].concat());
    [&b"node"[..], b"nodejs", b"bun", b"deno", b"tsx", b"ts-node"]
        .iter()
        .any(|name| runs(name))
}

pub(super) fn read(into: &mut Cryptography, file: &File) -> Result<(), &'static str> {
    let name = file.name().to_ascii_lowercase();
    // One that was compressed by itself still has the end of that in its name.
    let mut ends = name.rsplit('.');
    let dialect = match ends.find(|end| !matches!(*end, "gz" | "zst")) {
        Some("ts" | "mts" | "cts") => Dialect::Typed,
        Some("tsx") => Dialect::TypedMarkup,
        _ => Dialect::Script,
    };
    let evidence = if is_of_others(file.path) {
        Evidence::DependencyCall
    } else {
        Evidence::OwnCall
    };
    let from = From {
        evidence,
        line: 1,
        nested: 0,
        start: 0,
    };
    code(into, file, file.bytes, dialect, from)
}

fn hash_of(path: &str) -> u64 {
    let mut hasher = DefaultHasher::new();
    path.hash(&mut hasher);
    hasher.finish()
}

/// Where the source map of a script is, or the map itself.
enum Mapped {
    At(String),
    Inside(Vec<u8>),
}

fn mapped(file: &File) -> Mapped {
    static LINK: LazyLock<AhoCorasick> = LazyLock::new(|| crate::finder(&["# sourceMappingURL="]));
    let beside = || Mapped::At(format!("{}.map", file.path));
    // It is near the end, and a map that is inside comes behind that.
    let Some(link) = LINK.find_iter(file.bytes).last() else {
        return beside();
    };
    let link = &file.bytes[link.end()..];
    let end = link.iter().position(u8::is_ascii_whitespace);
    let link = &link[..end.unwrap_or(link.len())];
    if link.starts_with(b"data:") {
        let start = crate::finder(&["base64,"]).find(link);
        let map = start.and_then(|start| material::base64(&link[start.end()..]));
        return map.map_or_else(beside, Mapped::Inside);
    }
    let Some(link) = std::str::from_utf8(link).ok().filter(|link| {
        let is_plain = link.len() < 1000 && !link.contains(':') && !link.starts_with('/');
        is_plain && !link.is_empty()
    }) else {
        return beside();
    };
    let link = link.split(['?', '#']).next().unwrap_or(link);
    let mut folders: Vec<_> = file.path.split('/').collect();
    folders.pop();
    for part in link.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                folders.pop();
            }
            _ => folders.push(part),
        }
    }
    Mapped::At(folders.join("/"))
}

/// A source map. The names of cryptography in it are no use of it.
pub(super) fn map(into: &mut Cryptography, file: &File) {
    if file.bytes.len() > MAX_MAPPED {
        return;
    }
    if into.node.expected.contains(&hash_of(file.path)) {
        let waiting = into.node.waiting.remove(file.path).unwrap_or_default();
        return resolved(into, file, waiting, Some(file.bytes));
    }
    let Some(map) = map::shortened(file.bytes, file.budget) else {
        return;
    };
    if into.node.size + map.len() <= MAX_MAPS {
        into.node.size += map.len();
        into.node.peak = into.node.peak.max(into.node.size);
        into.node.maps.insert(file.path.to_owned(), map);
    } else {
        into.node.limited = true;
    }
}

/// Says of each find where it comes from, if the map knows it.
fn resolved(into: &mut Cryptography, file: &File, waiting: Vec<Waiting>, map: Option<&[u8]>) {
    let mut places: Vec<_> = waiting
        .iter()
        .flat_map(|one| one.callers.iter().map(|caller| caller.1).chain([one.at]))
        .collect();
    places.sort_unstable();
    places.dedup();
    let origins = map
        .filter(|_| !places.is_empty())
        .and_then(|map| map::origins(map, &places, file.budget));
    let origin = |place: &map::Place| {
        let index = places.binary_search(place).ok()?;
        let origin = origins.as_ref()?.get(index)?.clone()?;
        // What webpack writes for a module that isn't in the bundle.
        (!origin.file.starts_with("external ")).then_some(origin)
    };
    for mut one in waiting {
        if let Some(from) = origin(&one.at) {
            let is_dependency = from.file.contains("node_modules/");
            if is_dependency && one.place.evidence == Evidence::OwnCall {
                one.place.evidence = Evidence::DependencyCall;
            }
            one.place.source = Some(format!("{}:{}", from.file, from.line));
        }
        let names = one.callers.into_iter().map(|(name, place)| {
            let known = origin(&place).and_then(|origin| origin.name);
            known.map_or(name, Arc::from)
        });
        one.place.caller = named_well(names);
        one.found.report(into, one.place);
    }
    // A library that is in it can do more than was seen.
    let files = map.and_then(|map| map::files(map, file.budget));
    let has_library = files.unwrap_or_default().iter().any(|file| {
        let name = file.rsplit_once("node_modules/").map(|(_, name)| name);
        name.is_some_and(|name| LIBRARIES.iter().any(|library| starts(name, library)))
    });
    if has_library {
        into.missed(file.path, "is made with a cryptography library in it, and the algorithms that it offers are not listed");
    }
}

/// The first name that says something. Short ones are made by tools.
fn named_well(mut names: impl Iterator<Item = Arc<str>>) -> Option<String> {
    let name = names.find(|name| name.len() > 2);
    name.map(|name| name.to_string())
}

/// The line and column of places in a text, for places in rising order.
fn columns(bytes: &[u8], places: &[usize]) -> Vec<map::Place> {
    let (mut at, mut line, mut column) = (0, 0_u32, 0_u32);
    let mut found = Vec::with_capacity(places.len());
    for place in places {
        for byte in &bytes[at.min(*place)..*place] {
            match byte {
                b'\n' => (line, column) = (line + 1, 0),
                // Those that go on a letter, and those that begin one of two units.
                0x80..=0xbf => {}
                0xf0.. => column += 2,
                _ => column += 1,
            }
        }
        at = *place;
        found.push((line, column));
    }
    found
}

/// Where a piece of code stands.
#[derive(Clone, Copy)]
struct From {
    evidence: Evidence,
    /// The line of the file that it begins in.
    line: usize,
    nested: usize,
    start: usize,
}

const UNREAD: &str = "has a script in it that could not be read";
const ELSEWHERE: &str = "loads a script from another place, which is not read";

/// The scripts in a page: as elements, as addresses (`javascript:`), and as what
/// to do when something happens to an element (`onload=`).
pub(super) fn page(
    into: &mut Cryptography,
    file: &File,
    marks: &Marked,
) -> Result<(), &'static str> {
    static MARKS: LazyLock<AhoCorasick> = LazyLock::new(|| {
        AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build(["<script", "</script", "javascript:", ":script", "on"])
            .expect("a few fixed words")
    });
    let mut page = Page {
        into,
        file,
        counted: (0, 1),
    };
    // What is written around the scripts of Vue and Svelte is code too, in ways of
    // their own.
    let name = file.name().to_ascii_lowercase();
    let is_component = [".vue", ".svelte"].iter().any(|end| name.ends_with(end));
    let (mut around, mut behind) = (Vec::new(), 0);
    // Where the element begins, and what is in it.
    let mut begun: Option<(usize, usize)> = None;
    for found in MARKS.find_iter(file.bytes) {
        let at = found.end();
        match (found.pattern().as_usize(), begun) {
            (0, None) => {
                let head = file.bytes[at..].iter().position(|byte| *byte == b'>');
                begun = Some((at, at + head.ok_or(UNREAD)? + 1));
            }
            (1, Some((start, body))) => {
                begun = None;
                if found.start() < body {
                    return Err(UNREAD);
                }
                page.element(start, body, found.start())?;
                if is_component {
                    around.extend_from_slice(&file.bytes[behind..body]);
                    behind = found.start();
                }
            }
            (0 | 1, _) => {}
            // In a script these are code and texts.
            (_, Some((_, body))) if at > body => {}
            (2, _) => {
                let quote = found.start().checked_sub(1).map(|at| file.bytes[at]);
                page.attribute(at, quote)?;
            }
            (3, _) => page.into.missed(file.path, UNREAD),
            _ => {
                if let Some(at) = event(file.bytes, found.start(), at) {
                    page.attribute(at + 1, file.bytes.get(at).copied())?;
                }
            }
        }
    }
    if is_component {
        around.extend_from_slice(&file.bytes[behind..]);
        let around = File {
            bytes: &around,
            ..*file
        };
        settings::read(page.into, &around, marks);
    }
    begun.map_or(Ok(()), |_| Err(UNREAD))
}

/// Where the value of `onload=` begins.
fn event(page: &[u8], start: usize, end: usize) -> Option<usize> {
    let before = page[start.checked_sub(1)?];
    let name = page[end..]
        .iter()
        .take(40)
        .take_while(|byte| byte.is_ascii_alphabetic())
        .count();
    if !b" \t\r\n\x0c/\"'".contains(&before) || !(2..40).contains(&name) {
        return None;
    }
    let spaces = |at: usize| {
        let rest = page[at..].iter();
        at + rest.take_while(|byte| byte.is_ascii_whitespace()).count()
    };
    let sign = spaces(end + name);
    (page.get(sign) == Some(&b'=')).then(|| spaces(sign + 1))
}

struct Page<'a, 'b> {
    into: &'a mut Cryptography,
    file: &'a File<'b>,
    /// How far lines were counted, and the line that is there.
    counted: (usize, usize),
}

impl Page<'_, '_> {
    fn element(&mut self, start: usize, body: usize, end: usize) -> Result<(), &'static str> {
        let head = String::from_utf8_lossy(&self.file.bytes[start..body]).to_ascii_lowercase();
        if head.contains("//") && head.contains("src") || head.contains("href") {
            self.into.missed(self.file.path, ELSEWHERE);
        }
        let code = self.file.bytes[body..end].trim_ascii_start();
        let start = end - code.len();
        let code = code.trim_ascii_end();
        // Data that a script reads, which does nothing by itself.
        if head.contains("json") || head.contains("importmap") || code.is_empty() {
            return Ok(());
        }
        if head.contains("vbscript") {
            let what = "has a script in it, and VBScript is not read";
            self.into.missed(self.file.path, what);
            return Ok(());
        }
        let code = code.strip_prefix(b"<![CDATA[").unwrap_or(code);
        let is_in = |language: &str| {
            head.split("lang=").skip(1).any(|rest| {
                let rest = rest.strip_prefix(['"', '\'']).unwrap_or(rest);
                rest.split(|letter: char| !letter.is_alphanumeric()).next() == Some(language)
            })
        };
        let dialect = match () {
            () if is_in("tsx") => Dialect::TypedMarkup,
            () if is_in("ts") || is_in("typescript") => Dialect::Typed,
            () => Dialect::Script,
        };
        self.code(start, code.strip_suffix(b"]]>").unwrap_or(code), dialect)
    }

    /// Code between quotes.
    fn attribute(&mut self, start: usize, quote: Option<u8>) -> Result<(), &'static str> {
        let rest = self.file.bytes.get(start..).unwrap_or_default();
        let end = quote
            .filter(|quote| matches!(quote, b'"' | b'\''))
            .and_then(|quote| rest.iter().position(|byte| *byte == quote));
        let code = end.and_then(|end| std::str::from_utf8(&rest[..end]).ok());
        let mut code = code.unwrap_or("&;").to_owned();
        for (written, sign) in [
            ("&quot;", "\""),
            ("&#39;", "'"),
            ("&apos;", "'"),
            ("&lt;", "<"),
            ("&gt;", ">"),
            ("&amp;", "&"),
        ] {
            if code.contains(written) {
                code = code.replace(written, sign);
            }
        }
        // Other ways to write a letter can hide a name.
        let hides = code.split('&').skip(1).any(|rest| {
            let is_name = |letter: char| letter.is_ascii_alphanumeric() || letter == '#';
            rest.trim_start_matches(is_name).starts_with(';')
        });
        if hides || code.contains('%') {
            self.into.missed(self.file.path, UNREAD);
            return Ok(());
        }
        self.code(start, code.as_bytes(), Dialect::Script)
    }

    fn code(&mut self, start: usize, bytes: &[u8], dialect: Dialect) -> Result<(), &'static str> {
        let (from, line) = self.counted;
        if start > from {
            let lines = self.file.bytes[from..start].iter();
            let lines = lines.filter(|byte| **byte == b'\n').count();
            self.counted = (start, line + lines);
        }
        let from = From {
            evidence: Evidence::OwnCall,
            line: self.counted.1,
            nested: 0,
            start,
        };
        self.file.budget.spend(bytes.len()).ok_or(SPENT)?;
        if code(self.into, self.file, bytes, dialect, from).is_err() {
            self.into.missed(self.file.path, UNREAD);
        }
        Ok(())
    }
}

/// What a package says of itself. The names of others in it are no use of them,
/// and the commands it can run are.
pub(super) fn package(into: &mut Cryptography, file: &File, marks: &Marked) {
    let Ok(about) = serde_json::from_slice::<serde_json::Value>(file.bytes) else {
        return settings::read(into, file, marks);
    };
    if about["name"].as_str().is_some_and(is_library) {
        into.missed(file.path, LIBRARY);
    }
    if let Some(commands) = about["scripts"].as_object() {
        let commands = commands.values().filter_map(|command| command.as_str());
        let text = commands.collect::<Vec<_>>().join("\n");
        settings::read(
            into,
            &File {
                bytes: text.as_bytes(),
                ..*file
            },
            marks,
        );
    }
}

pub(super) fn is_library(name: &str) -> bool {
    LIBRARIES.iter().any(|library| starts(name, library))
}

fn starts(name: &str, library: &str) -> bool {
    match library.strip_suffix('/') {
        Some(_) => name.starts_with(library),
        None => {
            let rest = name.strip_prefix(library);
            rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        }
    }
}

/// WebAssembly in a text: `None` for any other text, and nothing in it for one
/// that is packed in a way that can't be read.
fn packed(text: &[u8], budget: &Budget) -> Option<Option<Vec<u8>>> {
    // Each byte as a letter, which can be written in several ways.
    let is_zero = [&b"\0"[..], b"\\0", b"\\x00", b"\\u0000", b"\\u{0"]
        .iter()
        .any(|zero| text.starts_with(zero));
    if is_zero
        && (4..=text.len().min(32))
            .any(|end| tokens::unescaped(&text[..end]).as_deref() == Some(b"\0asm"))
    {
        let letters = tokens::unescaped(text).and_then(|text| String::from_utf8(text).ok());
        let byte = |letter| u8::try_from(u32::from(letter)).ok();
        return Some(letters.and_then(|letters| letters.chars().map(byte).collect()));
    }
    if text.starts_with(b"0061736d") || text.starts_with(b"0061736D") {
        let digit = |digit: u8| char::from(digit).to_digit(16);
        let byte = |[high, low]: &[u8; 2]| u8::try_from(digit(*high)? << 4 | digit(*low)?).ok();
        return Some(text.as_chunks::<2>().0.iter().map(byte).collect());
    }
    let body = match text.starts_with(b"data:") {
        true => {
            let head = &text[..text.len().min(100)];
            let start = head.windows(7).position(|window| window == b"base64,");
            start.map_or(&b""[..], |start| &text[start + 7..])
        }
        false => text,
    };
    if body.starts_with(b"AGFzbQ") {
        return Some(material::base64(body));
    }
    if text.starts_with(b"data:application/wasm") {
        return Some(None);
    }
    // zlib with any of its levels, and gzip.
    let is_compressed = [
        &b"eAE"[..],
        b"eF4",
        b"eJ",
        b"eNo",
        b"eNp",
        b"eNq",
        b"eNr",
        b"H4sI",
    ]
    .iter()
    .any(|start| body.starts_with(start));
    if !is_compressed || body.len() < MIN_MODULE {
        return None;
    }
    let bytes = material::base64(body)?;
    let mut from: Box<dyn Read> = match bytes.starts_with(&[0x1f, 0x8b]) {
        true => Box::new(GzDecoder::new(&*bytes)),
        false => Box::new(ZlibDecoder::new(&*bytes)),
    };
    let mut module = vec![0; 4];
    from.read_exact(&mut module).ok()?;
    if !wasm::is_wasm(&module) {
        return None;
    }
    let mut piece = [0; 8 << 10];
    loop {
        let read = match from.read(&mut piece) {
            Ok(0) => return Some(Some(module)),
            Ok(read) => read,
            Err(_) => return Some(None),
        };
        if module.len() + read > MAX_MODULE || budget.spend(read * 4).is_none() {
            return Some(None);
        }
        module.extend_from_slice(&piece[..read]);
    }
}

/// Whether a file came with a package. Deno keeps what it loaded by its address,
/// and has another name for the folder.
pub(super) fn is_of_others(path: &str) -> bool {
    path.contains("node_modules/") || path.contains(LOADED)
}

const LOADED: &str = "!/https://";

/// The package a file belongs to, as far as its path says it.
fn package_of(path: &str) -> &str {
    const FOLDER: &str = "node_modules/";
    if let Some(at) = path.rfind(LOADED) {
        // A host, and most often a scope and a name.
        let name = at + LOADED.len();
        let end = path[name..].match_indices('/').nth(2);
        return &path[..end.map_or(path.len(), |(end, _)| name + end)];
    }
    if let Some(at) = path.rfind(FOLDER) {
        let name = at + FOLDER.len();
        let parts = if path[name..].starts_with('@') { 2 } else { 1 };
        let end = path[name..].match_indices('/').nth(parts - 1);
        return &path[..end.map_or(path.len(), |(end, _)| name + end)];
    }
    match path.rsplit_once("!/") {
        Some((archive, _)) => archive,
        None => path.split('/').next().unwrap_or(path),
    }
}

fn code(
    into: &mut Cryptography,
    file: &File,
    bytes: &[u8],
    dialect: Dialect,
    from: From,
) -> Result<(), &'static str> {
    let read = tokens::read(bytes, dialect, file.budget)?;
    use super::linux_kernel::source_code as kernel;
    if kernel::interested(bytes) {
        let tokens = read.all.iter().map(|token| {
            let Some(raw) = bytes
                .get(token.start as usize..token.end as usize)
                .and_then(|raw| std::str::from_utf8(raw).ok())
            else {
                return kernel::Token::Other;
            };
            match token.kind {
                Kind::Name => kernel::Token::Word(raw),
                Kind::Number => kernel::number(raw),
                Kind::Sign | Kind::Open | Kind::Close => kernel::Token::Sign(raw),
                _ => kernel::Token::Other,
            }
        });
        kernel::look(into, file, tokens, 0)?;
    }
    let program = Program::new(bytes, &read.all, dialect, file.budget, MARKS).ok_or(SPENT)?;
    let mut reader = Reader {
        program,
        budget: file.budget,
        origins: read.origins,
        found: Vec::new(),
        missed: BTreeSet::new(),
        open: false,
        asked: BTreeMap::new(),
        used: BTreeSet::new(),
        nested: Vec::new(),
        choices: Vec::new(),
        modules: Vec::new(),
        runs_module: false,
        listed: 0,
    };
    reader.all();
    if file.budget.is_spent() {
        return Err(SPENT);
    }
    let Reader {
        program,
        found,
        missed,
        open,
        nested,
        choices,
        origins,
        modules,
        used,
        runs_module,
        ..
    } = reader;
    if super::libraries::own_source(file.path) {
        for package in used.into_iter().chain(program.imported()) {
            super::libraries::import(into, file, super::libraries::Kind::Npm, &package);
        }
    }
    let mut ends = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let width = LineEnds::JavaScript.width(&bytes[at..]);
        if width != 0 {
            ends.push(at + width - 1);
        }
        at += width.max(1);
    }
    let line = |token: u32| {
        let line = from.line + ends.partition_point(|end| *end < program.start(token));
        u32::try_from(line).ok()
    };
    let evidence = |token: u32| {
        let origin = origins.partition_point(|origin| origin.0 <= token);
        match origin.checked_sub(1).map(|origin| origins[origin].1) {
            Some(true) => Evidence::DependencyCall,
            _ => from.evidence,
        }
    };
    // Shortened before they are copied, and shared, since many finds can be in one
    // function.
    let names: RefCell<HashMap<u32, Arc<str>>> = RefCell::default();
    let name = |token: u32| {
        let mut names = names.borrow_mut();
        let name = names.entry(token).or_insert_with(|| {
            let text = String::from_utf8_lossy(program.text(token));
            super::name(&text).into()
        });
        name.clone()
    };
    let caller = |token: u32| named_well(program.callers(token).into_iter().map(&name));
    let place = |token: u32, symbol: String| Occurrence {
        evidence: evidence(token),
        location: file.path.to_owned(),
        line: line(token),
        symbol,
        caller: None,
        source: None,
    };
    if found.len() >= MAX_FOUND {
        into.missed(file.path, MORE_PLACES);
    }
    // Only a whole file has a map.
    let is_whole = bytes.len() == file.bytes.len() && from.nested == 0;
    let (mut waiting, mut size) = (Vec::new(), 0);
    let callers: Vec<_> = found
        .iter()
        .map(|found| program.callers(found.token))
        .collect();
    let mut starts: Vec<_> = callers
        .iter()
        .flatten()
        .chain(found.iter().map(|found| &found.token))
        .map(|token| program.start(*token))
        .collect();
    starts.sort_unstable();
    starts.dedup();
    let columns = match is_whole {
        true => columns(bytes, &starts),
        false => Vec::new(),
    };
    let at = |token: u32| {
        let index = starts.binary_search(&program.start(token)).ok();
        index.and_then(|index| columns.get(index).copied())
    };
    let mut tls_positions = HashMap::new();
    for (mut found, callers) in found.into_iter().zip(callers) {
        let mut place = place(found.token, std::mem::take(&mut found.symbol));
        if found.algorithm.name == "TLS" {
            let at = program.start(found.token);
            let first = tls_positions
                .entry((place.line, place.symbol.clone()))
                .or_insert(at);
            if !is_whole && found.versions != TlsVersions::Unseen {
                place
                    .symbol
                    .push_str(&format!(" (byte {}+{at})", from.start));
            } else if *first != at {
                place.symbol.push_str(&format!(" (byte {at})"));
            }
        }
        if let Some(evidence) = found.present {
            place.evidence = evidence;
        }
        let one = size_of::<Waiting>()
            + place.location.len()
            + place.symbol.len()
            + size_of_val(&*found.work)
            + callers.len() * size_of::<(Arc<str>, map::Place)>();
        let start = at(found.token).filter(|_| into.make_room(size + one));
        let Some(start) = start else {
            place.caller = named_well(callers.into_iter().map(&name));
            found.report(into, place);
            continue;
        };
        size += one;
        let callers = callers.into_iter();
        let callers = callers.filter_map(|token| Some((name(token), at(token)?)));
        waiting.push(Waiting {
            found,
            place,
            at: start,
            callers: callers.collect(),
        });
    }
    if is_whole {
        let names = names.borrow();
        let names = names.values().map(|name| name.len());
        wait(into, file, waiting, size + names.sum::<usize>());
    }
    for reason in missed {
        into.missed(file.path, reason);
    }
    let package = package_of(file.path);
    if open && into.keep(package.len()) {
        into.node.open.insert(package.to_owned());
    }
    for (algorithm, name, token) in choices {
        let known = into.node.choices.get(package).map_or(0, BTreeSet::len);
        let size = file.path.len() + size_of::<Occurrence>() + 64;
        if known >= MAX_CHOICES || !into.keep(size + package.len()) {
            into.missed(file.path, "names more algorithms than are listed");
            break;
        }
        let choice = Occurrence {
            evidence: Evidence::LibraryName,
            caller: caller(token),
            ..place(token, format!("\"{name}\""))
        };
        let choices = into.node.choices.entry(package.to_owned()).or_default();
        choices.insert((algorithm, choice));
    }
    // One that is a file by itself is read there.
    static NAMED: LazyLock<AhoCorasick> =
        LazyLock::new(|| crate::finder(&[".wasm", "-wasm", "_wasm", "wasm/"]));
    let is_told = modules.iter().any(|module| module.1.len() >= MIN_MODULE);
    if runs_module && !is_told && !NAMED.is_match(bytes) {
        into.missed(file.path, ELSEWHERE_WASM);
    }
    for (token, module) in modules {
        let module = File {
            bytes: &module,
            ..*file
        };
        material::embedded(into, &module, false);
        let from = wasm::From {
            used: evidence(token),
            line: line(token),
        };
        wasm::read(into, &module, from);
    }
    for (token, text) in nested {
        let from = From {
            evidence: evidence(token),
            line: line(token).map_or(1, |line| line as usize),
            nested: from.nested + 1,
            start: from.start + program.start(token),
        };
        let is_read =
            from.nested <= MAX_NESTED && code(into, file, &text, Dialect::Script, from).is_ok();
        if !is_read {
            into.missed(file.path, "runs code in a text that could not be read");
        }
    }
    Ok(())
}

/// Where a package asks for whatever name it is given, the names in its code are
/// what it can be given. They are there, and their use isn't shown.
pub(super) fn finish(into: &mut Cryptography) {
    let mut later = std::mem::take(&mut into.node);
    for one in later.waiting.into_values().flatten() {
        one.report(into);
    }
    for package in later.open {
        for (algorithm, place) in later.choices.remove(&package).into_iter().flatten() {
            into.found(algorithm, None, place);
        }
    }
}

/// Asks the source map of a script, now or when it comes. `size` is what all that
/// waits takes.
fn wait(into: &mut Cryptography, file: &File, waiting: Vec<Waiting>, size: usize) {
    let path = match mapped(file) {
        Mapped::Inside(map) => return resolved(into, file, waiting, Some(&map)),
        Mapped::At(path) => path,
    };
    into.node.expected.insert(hash_of(&path));
    if into.node.save_paths && !into.node.expected_paths.contains(&path) {
        into.node.expected_size = into.node.expected_size.saturating_add(path.len() + 64);
        if into.node.expected_size <= MAX_MAPS {
            into.node.expected_paths.insert(path.clone());
        }
    }
    if let Some(map) = into.node.maps.remove(&path) {
        into.node.size -= map.len();
        return resolved(into, file, waiting, Some(&map));
    }
    if waiting.is_empty() {
        return;
    }
    if into.keep(size + path.len()) {
        into.node.waiting.entry(path).or_default().extend(waiting);
    } else {
        for one in waiting {
            one.report(into);
        }
    }
}

impl Found {
    fn report(self, into: &mut Cryptography, place: Occurrence) {
        if self.versions != TlsVersions::Unseen {
            if self.checks != Checks::Unseen {
                into.found_checked(self.checks, place.clone());
            }
            into.found_versions(place, self.versions);
            return;
        }
        if self.checks != Checks::Unseen {
            into.found_checked(self.checks, place);
            return;
        }
        let finding = into.found_with_work(self.algorithm, self.function, place, self.work);
        finding.paddings.extend(self.padding);
        finding.versions.extend(self.version);
    }
}

#[derive(serde::Serialize)]
struct Found {
    algorithm: Algorithm,
    function: Option<&'static str>,
    padding: Option<&'static str>,
    version: Option<&'static str>,
    versions: TlsVersions,
    symbol: String,
    token: u32,
    /// Nothing shows that it is used.
    present: Option<Evidence>,
    checks: Checks,
    work: WorkParameters,
}

impl<'de> serde::Deserialize<'de> for Found {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use crate::wire::Label;
        #[derive(serde::Deserialize)]
        struct Saved {
            algorithm: Algorithm,
            function: Option<Label>,
            padding: Option<Label>,
            version: Option<Label>,
            #[serde(default)]
            versions: TlsVersions,
            symbol: String,
            token: u32,
            present: Option<Evidence>,
            checks: Checks,
            work: crate::crypto::SavedWork,
        }
        let Saved {
            algorithm,
            function,
            padding,
            version,
            versions,
            symbol,
            token,
            present,
            checks,
            work,
        } = serde::Deserialize::deserialize(deserializer)?;
        Ok(Self {
            algorithm,
            function: function.map(|one| one.0),
            padding: padding.map(|one| one.0),
            version: version.map(|one| one.0),
            versions,
            symbol,
            token,
            present,
            checks,
            work: work.0,
        })
    }
}

struct Reader<'a> {
    program: Program<'a>,
    budget: &'a Budget,
    origins: Vec<(u32, bool)>,
    found: Vec<Found>,
    missed: BTreeSet<String>,
    open: bool,
    /// Modules of cryptography that the file asks for, and those that were seen
    /// in use.
    asked: BTreeMap<String, u32>,
    used: BTreeSet<String>,
    /// Texts that are run as code.
    nested: Vec<(u32, Vec<u8>)>,
    choices: Vec<(Algorithm, String, u32)>,
    /// WebAssembly that is packed into the file, and whether any is run.
    modules: Vec<(u32, Vec<u8>)>,
    runs_module: bool,
    /// Where the last list of bytes ended.
    listed: u32,
}

/// One use with all that is known of it.
struct Asked<'u> {
    symbol: String,
    function: Option<&'static str>,
    arguments: Option<&'u [(u32, u32)]>,
    token: u32,
    last: u32,
    /// It could be something else, so what isn't known says nothing.
    is_open: bool,
}

impl Asked<'_> {
    /// Where an argument is written.
    fn place(&self, index: usize) -> Option<(u32, u32)> {
        self.arguments?.get(index).copied()
    }
}

impl Reader<'_> {
    fn all(&mut self) {
        let mut numbers: HashMap<u32, (u32, u32)> = HashMap::new();
        let mut marks = ScriptMarks::default();
        let mut rotations = Rotations::default();
        let mut helpers = BTreeSet::new();
        for index in 0..self.program.count() {
            if self.budget.spend(1).is_none() {
                return;
            }
            if self.program.text(index) == b"function" {
                helpers.extend(self.rotate_helper(index));
            }
        }
        let has_generator = self.program.has_random_source();
        for index in 0..self.program.count() {
            if self.budget.spend(1).is_none() {
                return;
            }
            match self.program.kind(index) {
                Some(Kind::Name) => {
                    if self.program.text(index) == b"function" {
                        rotations.boundary();
                    }
                    let mut uses = Vec::new();
                    self.program.visit(index, &mut |found| uses.push(found));
                    for found in &uses {
                        self.used(found);
                    }
                    if has_generator {
                        if let Some(call) = self.program.named_generator(index) {
                            self.generator(call);
                        }
                    }
                    self.code(index);
                    self.runs_wasm(index);
                    self.key(index);
                    self.checks(index);
                }
                Some(Kind::Text) => {
                    let text = self.program.quoted(index);
                    if text.len() <= 300 {
                        if self.budget.spend(1 + text.len() / 8).is_none() {
                            return;
                        }
                        marks.literal(text, index);
                    }
                    self.text(index, &mut numbers);
                    self.key(index);
                    self.checks(index);
                }
                Some(Kind::Number) => {
                    self.number(index, &mut numbers, &mut marks);
                    if let Some(rotation) = self.rotation(index, &helpers) {
                        rotations.push(rotation, index);
                    }
                }
                _ => {}
            }
        }
        self.origins.sort_unstable();
        self.constants(&numbers);
        self.cipher_marks(marks, rotations);
        for (module, token) in std::mem::take(&mut self.asked) {
            if self.used.contains(&module) {
                continue;
            }
            if TLS.iter().any(|(tls, _)| *tls == module) {
                self.add(tls(), None, format!("\"{module}\""), token);
                if let Some(found) = self.found.last_mut() {
                    found.present = Some(Evidence::LibraryName);
                }
            } else {
                let module = shortened(&module, 200);
                self.missed
                    .insert(format!("asks for {module:?}, and what for is not told"));
            }
        }
    }

    fn generator(&mut self, call: u32) {
        self.add(MATH_RANDOM, None, MATH_RANDOM.name.to_owned(), call);
    }

    fn add(
        &mut self,
        algorithm: Algorithm,
        function: Option<&'static str>,
        symbol: String,
        token: u32,
    ) {
        if self.found.len() < MAX_FOUND {
            self.found.push(Found {
                algorithm,
                function,
                padding: None,
                version: None,
                versions: TlsVersions::Unseen,
                symbol,
                token,
                present: None,
                checks: Checks::Unseen,
                work: Box::default(),
            });
        }
    }

    /// TLS where a setting turns its check of certificates off.
    fn checks(&mut self, index: u32) {
        match self.program.checks(index) {
            Some(None) => {
                self.missed.insert(MAYBE.to_owned());
            }
            Some(Some(checks)) if checks != Checks::Unseen => {
                let name = match self.program.kind(index) {
                    Some(Kind::Text) => self.program.quoted(index),
                    _ => self.program.text(index),
                };
                self.add(
                    tls(),
                    None,
                    String::from_utf8_lossy(name).into_owned(),
                    index,
                );
                if let Some(found) = self.found.last_mut() {
                    found.checks = checks;
                }
            }
            _ => {}
        }
    }

    fn later(&mut self) {
        self.open = true;
        self.missed.insert(CHOSEN.to_owned());
    }

    fn unknown(&mut self, name: &str) {
        let name = shortened(name, 200);
        self.missed
            .insert(format!("asks for {name:?}, which is not a known algorithm"));
    }

    /// Texts can be the names of modules, of algorithms, or of source files.
    fn text(&mut self, index: u32, numbers: &mut HashMap<u32, (u32, u32)>) {
        let text = self.program.quoted(index);
        let before = self.program.before(index);
        if let Some(module) = packed(text, self.budget) {
            self.packed(index, module);
        }
        if self.program.text(index + 1) == b":" {
            if let Some(dependency) = tokens::origin(text) {
                self.origins.push((index, dependency));
            }
        }
        if text.len() > 300 {
            return;
        }
        let Ok(text) = std::str::from_utf8(text) else {
            return;
        };
        let is_asked = matches!(before, b"from" | b"import")
            || before == b"("
                && index > 1
                && (is_asking(self.program.text(index - 2))
                    || text.starts_with("node:")
                    || self.program.is_helper(index - 2));
        if is_asked {
            let name = text.strip_prefix("node:").unwrap_or(text);
            let (module, _) = canonical(name.strip_suffix(".js").unwrap_or(name));
            // `require("a");` takes nothing from it, and only makes it run.
            let is_alone = index > 2
                && matches!(self.program.text(index + 2), b";" | b"}")
                && matches!(self.program.before(index - 2), b";" | b"{" | b"}");
            if connections::is_tls(name) {
                self.add(tls(), None, "import".to_owned(), index);
            }
            if is_known(&module) && !is_alone {
                self.asked.entry(module).or_insert(index);
            }
            return;
        }
        if let Some(digits) = text.strip_prefix("0x").filter(|digits| digits.len() == 16) {
            if let Ok(number) = u64::from_str_radix(digits, 16) {
                count(numbers, number, index);
            }
        }
        self.order(text, index);
        if text.len() < 40 && self.choices.len() < MAX_CHOICES {
            for algorithm in choice(text) {
                self.choices.push((algorithm, text.to_owned(), index));
            }
        }
    }

    /// The order of a curve.
    fn order(&mut self, text: &str, index: u32) {
        if text.len() < 60 {
            return;
        }
        let digits: String = text.split_whitespace().collect::<String>().to_lowercase();
        for (name, end) in CURVES {
            if digits.trim_end_matches('n').ends_with(end) {
                if let Some(curve) = named("EC").map(|curve| curve.with(self::curve(name))) {
                    self.present(curve, index, Evidence::LibraryName);
                }
            }
        }
    }

    fn present(&mut self, algorithm: Algorithm, token: u32, evidence: Evidence) {
        if self.found.len() < MAX_FOUND {
            self.add(algorithm, None, "(its constants)".to_owned(), token);
            if let Some(found) = self.found.last_mut() {
                found.present = Some(evidence);
            }
        }
    }

    fn number(
        &mut self,
        index: u32,
        numbers: &mut HashMap<u32, (u32, u32)>,
        marks: &mut ScriptMarks,
    ) {
        let text = self.program.text(index);
        if let Some(number) = self.program.number(index) {
            count(numbers, number as u64, index);
            if self.program.before(index) == b"-" {
                marks.word(number.wrapping_neg(), index);
                marks.word(i64::from((number as u32).wrapping_neg()), index);
            } else {
                marks.word(number, index);
            }
            if matches!(number, 101 | 14) {
                self.mark_list(index, marks);
            }
            if number == 0 && self.program.number(index + 2) == Some(97) {
                self.listed(index);
            }
            // The table that AES replaces bytes with, in the form of a list.
            if number == 99 {
                let rest = [124, 119, 123, 242, 107, 111, 197];
                let is_table = (1..)
                    .zip(rest)
                    .all(|(at, wanted)| self.program.number(index + at * 2) == Some(wanted));
                if let Some(aes) = named("AES").filter(|_| is_table) {
                    self.present(aes, index, Evidence::LibraryName);
                }
            }
        } else if let Ok(text) = std::str::from_utf8(text) {
            self.order(text, index);
        }
    }

    fn mark_list(&self, index: u32, marks: &mut ScriptMarks) {
        if !matches!(self.program.before(index), b"[" | b",") || self.budget.spend(16).is_none() {
            return;
        }
        let mut bytes = [0; 16];
        for (offset, byte) in bytes.iter_mut().enumerate() {
            let at = index + offset as u32 * 2;
            let Some(value) = self
                .program
                .number(at)
                .and_then(|value| u8::try_from(value).ok())
            else {
                return;
            };
            if !(offset == 15 && self.program.text(at + 1) == b"]")
                && self.program.text(at + 1) != b","
            {
                return;
            }
            *byte = value;
        }
        marks.literal(&bytes, index);
    }

    /// A short helper whose return computes a rotate, including the masked
    /// form emitted by asm.js. The spelling of its parameters is immaterial.
    fn rotate_helper(&self, index: u32) -> Option<u32> {
        let p = &self.program;
        if p.text(index + 2) != b"("
            || p.text(index + 4) != b","
            || p.text(index + 6) != b")"
            || p.text(index + 7) != b"{"
            || p.kind(index + 3) != Some(Kind::Name)
            || p.kind(index + 5) != Some(Kind::Name)
        {
            return None;
        }
        let (x, n) = (p.text(index + 3), p.text(index + 5));
        if x == n || self.budget.spend(64 + x.len() + n.len()).is_none() {
            return None;
        }
        let t = p.text(index + 9);
        let stop = p.pair(index + 7);
        let bare = "return x << n | x >>> 32 - n";
        let grouped = "return x << n | x >>> ( 32 - n )";
        let masked = "var t = 0 ; return ( - 1 >>> ( t = 31 & n ) & x ) << t | ( ( t = x ) & - 1 << ( x = 0 - n & 31 ) ) >>> x";
        let end = stop - u32::from(p.before(stop) == b";");
        let matches = |shape: &str| {
            let words = shape.split_ascii_whitespace();
            end == index + 8 + words.clone().count() as u32
                && words.enumerate().all(|(offset, word)| {
                    let expected = match word {
                        "x" => x,
                        "n" => n,
                        "t" => t,
                        _ => word.as_bytes(),
                    };
                    p.text(index + 8 + offset as u32) == expected
                })
        };
        (matches(bare)
            || matches(grouped)
            || (p.kind(index + 9) == Some(Kind::Name) && t != x && t != n && matches(masked)))
        .then(|| p.function_binding(index + 1))
        .flatten()
    }

    /// The shifts of a minified rotate, or the constant argument to a helper
    /// whose definition computes one.
    fn rotation(&self, index: u32, helpers: &BTreeSet<u32>) -> Option<u8> {
        let program = &self.program;
        let before = program.before(index);
        if before != b"<<" && (helpers.is_empty() || before != b",") {
            return None;
        }
        let n = program.number(index).and_then(|n| u8::try_from(n).ok())?;
        if !matches!(n, 7 | 8 | 9 | 12 | 13 | 16 | 18) {
            return None;
        }
        if before == b"," {
            let close = index + 1;
            if program.text(close) != b")" {
                return None;
            }
            let open = program.pair(close);
            let callee = open.checked_sub(1)?;
            if program.text(open) != b"(" || open + 1 >= index - 1 {
                return None;
            }
            if !program
                .function_binding(callee)
                .is_some_and(|id| helpers.contains(&id))
            {
                return None;
            }
            return match program.parts(open + 1, close).as_slice() {
                [_, (start, end)] if *start == index && *end == close => Some(n),
                _ => None,
            };
        }
        if program.text(index + 1) != b"|"
            || program.kind(index + 2) != Some(Kind::Name)
            || program.text(index + 3) != b">>>"
        {
            return None;
        }
        let right = index + 4;
        let distance = if program.text(right) == b"("
            && program.pair(right) == right + 4
            && program.text(right + 2) == b"-"
        {
            program
                .number(right + 1)?
                .checked_sub(program.number(right + 3)?)
        } else {
            program.number(right)
        };
        if distance != Some(i64::from(32 - n)) {
            return None;
        }
        let left = index.checked_sub(2)?;
        let variable = if program.text(left) == b")" {
            let open = program.pair(left);
            if program.text(open + 2) == b"=" || open + 2 == left {
                open + 1
            } else {
                return None;
            }
        } else {
            left
        };
        (program.kind(variable) == Some(Kind::Name)
            && program.text(variable) == program.text(index + 2))
        .then_some(n)
    }

    fn cipher_marks(&mut self, marks: ScriptMarks, rotations: Rotations) {
        if self.budget.spend(self.found.len()).is_none() {
            return;
        }
        let known = self.found.iter().map(|found| found.algorithm.name);
        let mut shown = BTreeSet::new();
        for mark in marks.marks(rotations, known) {
            if !shown.insert(mark.name) {
                continue;
            }
            if mark.name == STREAM {
                self.missed.insert(format!(
                    "has code of its own for {STREAM}, and which is not told"
                ));
            }
            if let Some(algorithm) = named(mark.name) {
                self.present(algorithm, mark.at as u32, Evidence::Linked);
            }
        }
    }

    /// WebAssembly as a list of its bytes.
    fn listed(&mut self, index: u32) {
        // The rest of one that was read.
        if index < self.listed {
            return;
        }
        let mut module = Vec::new();
        let mut at = index;
        while let Some(byte) = self.program.number(at) {
            let Ok(byte) = u8::try_from(byte) else {
                return;
            };
            module.push(byte);
            if module.len() == 4 && !wasm::is_wasm(&module) || self.budget.spend(1).is_none() {
                return;
            }
            at += 2;
            if self.program.text(at - 1) != b"," {
                break;
            }
        }
        self.listed = at;
        // Code that puts a module together begins with such a list, too.
        if module.len() >= MIN_MODULE {
            self.packed(index, Some(module));
        }
    }

    fn packed(&mut self, index: u32, module: Option<Vec<u8>>) {
        match module {
            Some(module) => self.modules.push((index, module)),
            None => {
                self.missed.insert(PACKED.to_owned());
            }
        }
    }

    /// Whether code here runs WebAssembly.
    fn runs_wasm(&mut self, index: u32) {
        self.runs_module |= self.program.text(index) == b"WebAssembly"
            && matches!(self.program.text(index + 1), b"." | b"?.")
            && matches!(
                self.program.text(index + 2),
                b"Module"
                    | b"compile"
                    | b"compileStreaming"
                    | b"instantiate"
                    | b"instantiateStreaming"
            );
    }

    /// Code that does the work itself has numbers in it that nothing else has.
    fn constants(&mut self, numbers: &HashMap<u32, (u32, u32)>) {
        let first = |wanted: &[u32]| {
            let all = wanted.iter().all(|number| numbers.contains_key(number));
            all.then(|| numbers[&wanted[0]].1)
        };
        for (name, wanted) in CONSTANTS {
            let Some(token) = first(wanted) else { continue };
            // SHA-512 has all numbers of SHA-256 as the first halves of its own.
            let is_half = *name == "SHA-256"
                && numbers.contains_key(&0xd728_ae22)
                && numbers[&wanted[0]].0 < 2;
            if let Some(algorithm) = named(name).filter(|_| !is_half) {
                self.present(algorithm, token, Evidence::LibraryName);
            }
        }
        for (names, wanted) in FAMILIES {
            if first(wanted).is_some() {
                self.missed.insert(format!(
                    "has code of its own for {names}, and which is not told"
                ));
            }
        }
    }

    /// A property that names algorithms, whatever takes it.
    fn key(&mut self, index: u32) {
        let program = &self.program;
        if program.text(index + 1) != b":" || !matches!(program.before(index), b"{" | b",") {
            return;
        }
        let name = match program.kind(index) {
            Some(Kind::Text) => program.quoted(index),
            _ => program.text(index),
        };
        let start = index + 2;
        let symbol = |value: &str| {
            let name = String::from_utf8_lossy(name);
            format!("{name}: {:?}", shortened(value, 100))
        };
        match name {
            b"padding" => {
                let end = program.value_end(start);
                let padding = program.text(end.saturating_sub(1));
                let algorithm = match padding {
                    b"RSA_PKCS1_PSS_PADDING" => "RSASSA-PSS",
                    b"RSA_PKCS1_OAEP_PADDING" => "RSAES-OAEP",
                    _ => return,
                };
                let symbol = String::from_utf8_lossy(padding).into_owned();
                if let Some(algorithm) = named(algorithm) {
                    self.add(algorithm, None, symbol, index);
                }
            }
            b"minVersion" | b"maxVersion" => {
                let values = program.value_of(start, program.value_end(start));
                for text in texts(&values) {
                    let version = match text {
                        "TLSv1" => "1.0",
                        "TLSv1.1" => "1.1",
                        "TLSv1.2" => "1.2",
                        "TLSv1.3" => "1.3",
                        _ => continue,
                    };
                    let symbol = symbol(text);
                    self.add(tls(), None, symbol, index);
                    if let Some(found) = self.found.last_mut() {
                        found.version = Some(version);
                    }
                }
            }
            // A private key that is saved with a password.
            b"cipher" if program.has_beside(index, b"passphrase") => {
                let values = program.value_of(start, program.value_end(start));
                let (mut all, mut is_open) = (Vec::new(), values.open);
                for value in &values.known {
                    match value {
                        Value::Text(text) if text.contains(HOLE) => is_open = true,
                        Value::Text(text) => all.push(text.clone()),
                        // `undefined` and `null` leave it without one.
                        _ => {}
                    }
                }
                if is_open {
                    self.later();
                }
                for text in all {
                    let known = cipher(&text);
                    if known.is_empty() {
                        self.unknown(&text);
                    }
                    let symbol = symbol(&text);
                    for algorithm in known {
                        self.add(algorithm, Some("encrypt"), symbol.clone(), index);
                    }
                }
            }
            b"ciphers" | b"cipherSuites" | b"secureProtocol" | b"sigalgs" | b"ecdhCurve" => {
                let values = program.value_of(start, program.value_end(start));
                if texts(&values).next().is_some() {
                    self.missed
                        .insert("sets what TLS may use, and that is not listed yet".to_owned());
                }
            }
            _ if TOKEN_KEYS.contains(&name) => {
                let values = program.value_of(start, program.value_end(start));
                let mut all = Vec::new();
                for value in &values.known {
                    match value {
                        Value::Text(text) => all.push(text.clone()),
                        Value::Array(open) => {
                            all.extend(texts(&program.listed(*open)).map(Into::into));
                        }
                        _ => {}
                    }
                }
                for text in all {
                    let symbol = symbol(&text);
                    for algorithm in token(&text) {
                        self.add(algorithm, None, symbol.clone(), index);
                    }
                }
            }
            _ => {}
        }
    }

    fn used(&mut self, found: &Use) {
        let (callee, name) = (&found.callee, found.name);
        let (token, last) = (found.token, found.last);
        let arguments = found.arguments.as_deref();
        let mut asked = Asked {
            symbol: String::new(),
            function: None,
            arguments,
            token,
            last,
            is_open: callee.open,
        };
        let is_free = token == last && callee.open && callee.known.is_empty();
        if let Some(arguments) = arguments.filter(|_| is_free) {
            if name == b"Function" {
                return self.runs(arguments.last(), token);
            }
        }
        for (module, path) in callee.modules() {
            self.module(module, path, &mut asked);
        }
        self.connects(found, &mut asked);
        // A function that is there without being declared.
        if !is_free || arguments.is_none_or(<[_]>::is_empty) {
            return;
        }
        let known = CRYPTO
            .iter()
            .find(|function| function.3 && function.0.as_bytes() == name);
        if let Some((name, ask, function, _)) = known {
            asked.symbol = (*name).to_owned();
            asked.function = *function;
            self.ask(*ask, &asked);
        }
    }

    /// Something that can open a connection without a module, or that isn't known.
    fn connects(&mut self, found: &Use, asked: &mut Asked) {
        let (callee, name) = (&found.callee, found.name);
        let mut of = callee.modules().peekable();
        let is_unknown = match of.peek() {
            Some(_) => of.all(|(module, _)| !(MARKS.is_module)(module) && !module.starts_with('.')),
            None => callee.open && callee.known.is_empty(),
        };
        if !is_unknown {
            return;
        }
        let is_free = found.token == found.last;
        // What `name` is taken from, if that is only one word.
        let object = match found.token + 2 == found.last {
            true => self.program.text(found.token),
            false => b"",
        };
        let is_global = callee.known.is_empty() && (is_free || is_window(object));
        let Some(arguments) = asked.arguments else {
            if is_global && connections::is_global(name) && self.is_handed(found) {
                self.missed.insert(ADDRESS.to_owned());
            }
            return;
        };
        asked.symbol = shortened(&String::from_utf8_lossy(name), 200).into_owned();
        // `window.fetch.bind(window)` and `fetch.call(window, address)`
        let is_bound = matches!(name, b"bind" | b"call" | b"apply");
        let bound = self.program.text(found.last.saturating_sub(2));
        if is_bound && !is_free && connections::is_global(bound) {
            asked.symbol = String::from_utf8_lossy(bound).into_owned();
            return match name {
                b"call" => self.address(arguments.get(1..).unwrap_or_default(), asked),
                _ => {
                    self.missed.insert(ADDRESS.to_owned());
                }
            };
        }
        let is_known = is_global && connections::is_global(name)
            || !is_free && name == b"sendBeacon"
            || connections::is_jquery(object, name);
        if is_known {
            return self.address(arguments, asked);
        }
        // `request.open("GET", address)`
        if name == b"open" && !is_free && arguments.len() > 1 {
            let (start, end) = arguments[0];
            let method = self.program.value_of(start, end);
            let is_verb = texts(&method).any(connections::is_verb);
            if is_verb || method.open && self.program.has_word(b"XMLHttpRequest") {
                self.address(&arguments[1..2], asked);
            }
            return;
        }
        let is_method = !is_free && connections::is_method(name);
        let is_library = callee.modules().next().is_some();
        if is_method && name != b"open" || is_library {
            let addresses = self.program.addresses(arguments);
            if addresses.contains(&Address::Tls) {
                self.missed.insert(HANDED.to_owned());
            }
        }
    }

    /// Whether something that is not called here goes to where it can be.
    fn is_handed(&self, found: &Use) -> bool {
        let program = &self.program;
        let (before, next) = (program.before(found.token), program.text(found.last + 1));
        let is_test = matches!(
            before,
            b"typeof" | b"!" | b"instanceof" | b"extends" | b"in" | b"delete" | b"void" | b"new"
        ) || matches!(
            next,
            b"=" | b"?" | b"&&" | b"." | b"?." | b"===" | b"!==" | b"==" | b"!=" | b"in"
        );
        let is_condition = before == b"("
            && next == b")"
            && found.token > 1
            && program.text(found.token - 2) == b"if";
        !is_test && !is_condition
    }

    fn address(&mut self, arguments: &[(u32, u32)], asked: &Asked) {
        for address in self.program.addresses(arguments) {
            match address {
                Address::Plain => {}
                Address::Tls => self.hit(tls(), asked),
                Address::Open => {
                    self.missed.insert(ADDRESS.to_owned());
                }
            }
        }
    }

    /// `eval("code")`, `window.eval("code")`, `setTimeout("code")` and those of the
    /// module `vm`.
    fn code(&mut self, index: u32) {
        let program = &self.program;
        let Some(arguments) = program.called_with(index) else {
            return;
        };
        let of = match program.is_member(index) {
            true => program.text(index.saturating_sub(2)),
            false => b"",
        };
        let is_global = of.is_empty() || is_window(of);
        let Some(first) = arguments.first().copied() else {
            return;
        };
        match program.text(index) {
            b"eval" | b"execScript" if is_global => {}
            b"runInThisContext" | b"runInNewContext" | b"runInContext" | b"compileFunction" => {}
            // Mostly these are given a function.
            b"setTimeout" | b"setInterval" | b"setImmediate" if is_global => {
                let is_text = program.kind(first.0) == Some(Kind::Text)
                    || texts(&program.value_of(first.0, first.1)).next().is_some();
                if !is_text {
                    return;
                }
            }
            b"Script" if of == b"vm" || program.kind(first.0) == Some(Kind::Text) => {}
            _ => return,
        }
        self.runs(Some(&first), index);
    }

    /// Code in a text, as in `new Function("a", "code")`.
    fn runs(&mut self, code: Option<&(u32, u32)>, token: u32) {
        let Some((start, end)) = code else {
            return;
        };
        let program = &self.program;
        if program.kind(*start) == Some(Kind::Text) && end - start == 1 {
            if let Some(text) = tokens::unescaped(program.quoted(*start)) {
                return self.nested.push((token, text));
            }
        }
        let values = program.value_of(*start, *end);
        let all: Vec<_> = texts(&values).filter(|text| !text.contains(HOLE)).collect();
        if values.open || all.is_empty() || all.len() < values.known.len() {
            self.missed.insert(MADE.to_owned());
        }
        let all = all
            .into_iter()
            .map(|text| (token, text.as_bytes().to_vec()));
        self.nested.extend(all);
    }

    /// Something of a module that may be one for cryptography.
    fn module(&mut self, module: &str, path: &[Arc<str>], asked: &mut Asked) {
        let (module, part) = canonical(module);
        let mut path: Vec<&str> = part
            .as_deref()
            .into_iter()
            .chain(path.iter().map(|part| &**part))
            .collect();
        // The same functions again, and those that give back promises.
        while path.len() > 1 && matches!(path[0], "default" | "webcrypto" | "promises") {
            path.remove(0);
        }
        let known = [&[&*module], &path[..]].concat().join(".");
        asked.symbol = match path.last() {
            Some(name) if asked.is_open && module == "crypto" && path[0] != "subtle" => {
                (*name).to_owned()
            }
            _ => shortened(&known, 200).into_owned(),
        };
        asked.function = None;
        if connections::opens(&module, &path) {
            self.used.insert(module);
            match asked.arguments {
                Some(arguments) => self.address(arguments, asked),
                None if path.is_empty() || self.program.is_followed(asked.token, asked.last) => {}
                None => {
                    self.missed.insert(ADDRESS.to_owned());
                }
            }
            return;
        }
        if let Some((_, members)) = TLS.iter().find(|(name, _)| *name == module) {
            let Some(name) = path.first() else { return };
            if members.contains(name) {
                self.used.insert(module);
                let before = self.found.len();
                self.ask(Ask::Tls, asked);
                if !asked.is_open && self.found.len() > before {
                    self.found[before].versions = self.tls_bounds(asked);
                }
            } else if !asked.is_open {
                self.used.insert(module);
            }
            return;
        }
        if module == "crypto" {
            if !asked.is_open && self.program.has_random_source() {
                let positions: &[usize] = match path[..] {
                    ["createSecretKey"] => &[0],
                    ["createHmac"] => &[1],
                    ["createCipheriv" | "createDecipheriv"] => &[1, 2],
                    ["subtle", "importKey"] => &[1],
                    _ => &[],
                };
                for (start, end) in positions.iter().filter_map(|index| asked.place(*index)) {
                    let value = self.program.value_of(start, end);
                    if let Some(call) = self.program.generator_reaches(value, asked.token) {
                        self.generator(call);
                    }
                }
            }
            if asked.arguments.is_none() && matches!(path[..], [] | ["subtle"]) {
                return self.handed_on(&module, asked);
            }
            let Some(name) = path.first() else { return };
            if let ("subtle", Some(method)) = (*name, path.get(1)) {
                self.used.insert(module.clone());
                return self.subtle(&module, method, asked);
            }
            match CRYPTO.iter().find(|function| function.0 == *name) {
                // The one function of this class that checks a signature.
                Some(("Certificate", ..)) if path.get(1) == Some(&"verifySpkac") => {
                    self.used.insert(module);
                    self.ask(Ask::ByKey, asked);
                }
                // What follows the function belongs to its result.
                Some((_, ask, function, _)) => {
                    self.used.insert(module);
                    asked.function = *function;
                    self.ask(*ask, asked);
                }
                None => self.not_known(&module, asked),
            }
            return;
        }
        if module == "liboqs-node" && asked.arguments.is_some() {
            let family = match path.as_slice() {
                ["KeyEncapsulation"] => "OQS_KEM",
                ["Signature"] => "OQS_SIG",
                _ => return self.not_known(&module, asked),
            };
            self.used.insert(module);
            let Some(values) = self.argument(asked, 0) else {
                return self.later();
            };
            if values.open || values.known.is_empty() {
                self.later();
            }
            for value in &values.known {
                let known = match value {
                    Value::Text(text) => super::native::oqs_parameter(family, text),
                    _ => None,
                };
                match known {
                    Some(algorithm) => self.hit(algorithm, asked),
                    None => self.later(),
                }
            }
            return;
        }
        if module == "@noble/post-quantum/hybrid" && asked.arguments.is_some() {
            let group = match path.first().copied() {
                Some("ml_kem768_x25519") => {
                    Some(("X25519 + ML-KEM-768", "ML-KEM-768", "X25519", None))
                }
                Some("ml_kem768_p256") => Some((
                    "secp256r1 + ML-KEM-768",
                    "ML-KEM-768",
                    "ECDH",
                    Some("P-256"),
                )),
                Some("ml_kem1024_p384") => Some((
                    "secp384r1 + ML-KEM-1024",
                    "ML-KEM-1024",
                    "ECDH",
                    Some("P-384"),
                )),
                _ => None,
            };
            if let Some((pair, kem, classic, on)) = group {
                self.used.insert(module);
                for algorithm in [named(pair), named(kem), named(classic).map(|a| a.with(on))]
                    .into_iter()
                    .flatten()
                {
                    self.hit(algorithm, asked);
                }
                return;
            }
        }
        if module.starts_with("@noble/") {
            let Some(name) = path.first() else { return };
            if module.ends_with("/utils") {
                self.used.insert(module);
                return;
            }
            match NOBLE.iter().find(|(known, _)| known == name) {
                Some((name, algorithm)) => {
                    let hashes = is_noble_hashes(&module);
                    self.used.insert(module);
                    self.noble(name, algorithm, hashes, asked);
                }
                None => self.not_known(&module, asked),
            }
            return;
        }
        let known = PACKAGES.iter().filter(|package| package.0 == module);
        let mut known = known.peekable();
        if known.peek().is_none() && !is_library(&module) {
            return;
        }
        // The module by itself, which is only something if it can be called.
        if path.is_empty() && asked.arguments.is_none() {
            return;
        }
        let path = path.join(".").to_lowercase();
        let ask = known.find(|(_, member, ..)| {
            let rest = path.strip_prefix(member);
            member.is_empty() || rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
        });
        match ask {
            // `__importDefault(a)` is no use of `a`.
            Some((_, "", ..)) if path.is_empty() && self.is_wrapped(asked) => {}
            Some((_, _, ask, function)) => {
                self.used.insert(module.clone());
                asked.function = *function;
                self.ask(*ask, asked);
            }
            None if path.is_empty() => {}
            None => self.not_known(&module, asked),
        }
    }

    /// Whether what is called is what gave the module, and not the module.
    fn is_wrapped(&self, asked: &Asked) -> bool {
        asked.arguments.is_some_and(<[_]>::is_empty)
    }

    /// Something with many functions goes to where it isn't followed.
    fn handed_on(&mut self, module: &str, asked: &Asked) {
        if !asked.is_open && !self.program.is_followed(asked.token, asked.last) {
            self.used.insert(module.to_owned());
            let what = &asked.symbol;
            self.missed
                .insert(format!("hands on {what}, and what for is not told"));
        }
    }

    fn not_known(&mut self, module: &str, asked: &Asked) {
        if asked.is_open {
            return;
        }
        self.used.insert(module.to_owned());
        if asked.arguments.is_some() || !self.program.is_followed(asked.token, asked.last) {
            let what = &asked.symbol;
            self.missed
                .insert(format!("uses {what}, and what that does is not known"));
        }
    }

    fn noble(&mut self, name: &str, algorithm: &str, from_hashes: bool, asked: &Asked) {
        let mut on = match name {
            "p256" => curve("P-256"),
            "p384" => curve("P-384"),
            "p521" => curve("P-521"),
            _ => None,
        };
        // `hmac(sha256, …)` is given the function.
        let given = asked.arguments.and_then(|arguments| arguments.first());
        let hashes = given.filter(|_| matches!(algorithm, "HMAC" | "HKDF" | "PBKDF2"));
        let mut digests = Vec::new();
        if let Some((start, end)) = hashes {
            let values = self.program.value_of(*start, *end);
            for (module, path) in values.modules() {
                let known = NOBLE
                    .iter()
                    .find(|(name, _)| Some(*name) == path.first().map(|p| &**p));
                digests.extend(known.and_then(|(_, hash)| hmac(hash)));
                if from_hashes
                    && algorithm == "PBKDF2"
                    && !values.open
                    && values.known.len() == 1
                    && is_noble_hashes(module)
                {
                    on = known
                        .and_then(|(_, digest)| hash(digest))
                        .map(|digest| digest.name);
                }
            }
        }
        let required: &[&[u8]] = match (from_hashes, algorithm) {
            (true, "PBKDF2") => &[b"c"],
            (true, "scrypt") => &[b"N", b"r", b"p"],
            (true, "Argon2") => &[b"t", b"m", b"p"],
            _ => &[],
        };
        let mut unread_work = false;
        if !required.is_empty() {
            let index = if algorithm == "PBKDF2" { 3 } else { 2 };
            let is_open = match asked.arguments {
                Some(arguments) => {
                    arguments.len() != index + 1
                        || has_spread(&self.program, arguments, index)
                        || self.noble_options_missing(asked, index, required)
                }
                None => !asked.is_open && !self.program.is_followed(asked.token, asked.last),
            };
            if is_open {
                unread_work = true;
                self.missed.insert(format!(
                    "uses {}, whose work parameters could not be read",
                    asked.symbol
                ));
            }
        }
        for digest in digests.iter().copied() {
            self.hit(digest, asked);
        }
        if algorithm != "HMAC" || digests.is_empty() {
            if let Some(algorithm) = named(algorithm) {
                let algorithm = algorithm.with(on);
                if unread_work {
                    self.add(algorithm, asked.function, asked.symbol.clone(), asked.token);
                } else {
                    self.hit(algorithm, asked);
                }
            }
        }
    }

    fn noble_options_missing(&self, asked: &Asked, index: usize, required: &[&[u8]]) -> bool {
        let Some(options) = self.argument(asked, index) else {
            return true;
        };
        let here = asked.place(index);
        options.open && !options.known.is_empty()
            || options.known.iter().any(|option| match option {
                Value::Object(open) => required.iter().any(|&key| {
                    let (known, open_keys) = self.program.property(*open, key);
                    known.is_none()
                        && (open_keys
                            || self
                                .program
                                .option(*open, key, here, Program::DEPTH)
                                .is_none()
                                && !self.program.is_changed(*open, key, here))
                }),
                Value::Null | Value::Number(_) | Value::Text(_) | Value::Array(_) => true,
                _ => false,
            })
    }

    fn hit(&mut self, algorithm: Algorithm, asked: &Asked) {
        let before = self.found.len();
        self.add(algorithm, asked.function, asked.symbol.clone(), asked.token);
        if self.found.len() > before
            && matches!(algorithm.name, "PBKDF2" | "scrypt" | "Argon2" | "bcrypt")
        {
            let work = self.work(asked);
            self.found[before].work = work;
        }
    }

    fn tls_bounds(&mut self, asked: &Asked) -> TlsVersions {
        let arguments = asked.arguments.unwrap_or_default();
        let symbol = asked.symbol.as_str();
        let is_request = matches!(symbol, "https.request" | "https.get");
        let options = match symbol {
            "tls.connect" => &arguments[..arguments.len().min(3)],
            "https.get" | "https.request" => &arguments[..arguments.len().min(2)],
            "tls.TLSSocket" => arguments.get(1..2).unwrap_or_default(),
            _ => arguments.get(..1).unwrap_or_default(),
        };
        let Some((slot, &(open, _))) = options.iter().enumerate().find(|&(_, &(start, end))| {
            self.program.text(start) == b"{" && self.program.pair(start) + 1 == end
        }) else {
            return TlsVersions::Open(0);
        };
        let uncertain = |(start, end), known: fn(&Value) -> bool| {
            let values = self.program.value_of(start, end);
            values.open || values.known.is_empty() || !values.known.iter().all(known)
        };
        let unresolved_options = match symbol {
            "tls.connect" => options.iter().enumerate().any(|(index, &part)| {
                index != slot
                    && (slot != 1 || index != 2)
                    && uncertain(part, |value| {
                        matches!(
                            value,
                            Value::Text(_) | Value::Number(_) | Value::Null | Value::Function(_)
                        )
                    })
            }),
            "https.get" | "https.request" if slot == 1 => {
                uncertain(options[0], |value| matches!(value, Value::Text(_)))
            }
            "tls.TLSSocket" => self.program.text(arguments[0].0) == b"...",
            _ => false,
        };
        if unresolved_options {
            self.missed
                .insert("uses TLS options that could not be read".to_owned());
            return TlsVersions::Conflict;
        }
        if is_request
            && [b"agent".as_slice(), b"createConnection"]
                .into_iter()
                .any(|key| {
                    let (value, overwritten) = self.program.tls_property(open, key);
                    overwritten
                        || value.is_some_and(|(start, end)| {
                            if key == b"agent"
                                && end == start + 1
                                && self.program.text(start) == b"false"
                            {
                                return false;
                            }
                            uncertain((start, end), |value| matches!(value, Value::Null))
                        })
                })
        {
            self.missed
                .insert("uses an HTTPS connection provider that could not be read".to_owned());
            return TlsVersions::Conflict;
        }
        let (context, open_context) = self.program.tls_property(open, b"secureContext");
        if matches!(
            symbol,
            "tls.connect" | "tls.TLSSocket" | "https.request" | "https.get" | "https.Agent"
        ) && (context.is_some() || open_context)
        {
            self.missed
                .insert("uses TLS options from a context that could not be read".to_owned());
            return TlsVersions::Conflict;
        }
        let (protocol, open_protocol) = self.program.tls_property(open, b"secureProtocol");
        let (flags, open_flags) = self.program.tls_property(open, b"secureOptions");
        if protocol.is_some()
            || open_protocol
            || open_flags
            || flags.is_some_and(|part| uncertain(part, |value| matches!(value, Value::Number(0))))
        {
            self.missed
                .insert("uses TLS protocol options that could not be read".to_owned());
            return TlsVersions::Conflict;
        }
        let mut bound = |key: &[u8]| -> Result<Option<u8>, ()> {
            let (value, overwritten) = self.program.tls_property(open, key);
            if value.is_none() && !overwritten {
                return Ok(None);
            }
            if let Some((start, end)) = value.filter(|_| !overwritten) {
                let values = self.program.value_of(start, end);
                if !values.open && values.known.len() == 1 {
                    if let Some(Value::Text(text)) = values.known.first() {
                        let version = match &**text {
                            "TLSv1" => Some(2),
                            "TLSv1.1" => Some(3),
                            "TLSv1.2" => Some(4),
                            "TLSv1.3" => Some(5),
                            _ => None,
                        };
                        if version.is_some() {
                            return Ok(version);
                        }
                    }
                }
            }
            self.missed
                .insert("sets a TLS version that could not be read".to_owned());
            Err(())
        };
        match (bound(b"minVersion"), bound(b"maxVersion")) {
            (Ok(None), Ok(None)) | (Err(_), Err(_)) => TlsVersions::Open(0),
            _ if is_request => {
                self.missed
                    .insert("uses TLS options that could not be read".to_owned());
                TlsVersions::Conflict
            }
            (Err(_), Ok(max)) => TlsVersions::bounds(None, max).open(),
            (Ok(min), Err(_)) => TlsVersions::bounds(min, None).open(),
            (Ok(min), Ok(max)) => TlsVersions::bounds(min, max),
        }
    }

    fn work(&self, asked: &Asked) -> WorkParameters {
        let Some(arguments) = asked.arguments else {
            return Box::default();
        };
        let positional: &[(&str, usize)] = match asked.symbol.as_str() {
            "crypto.pbkdf2"
            | "crypto.pbkdf2Sync"
            | "pbkdf2.pbkdf2"
            | "pbkdf2.pbkdf2Sync"
            | "node-forge.pkcs5.pbkdf2" => &[("iterations", 2)],
            "bcrypt.hash" | "bcrypt.hashSync" => &[("cost", 1)],
            "scrypt-js.scrypt" | "scrypt-js.syncScrypt" | "scryptsy" => {
                &[("n", 2), ("r", 3), ("p", 4)]
            }
            _ => &[],
        };
        if !positional.is_empty() {
            return positional
                .iter()
                .map(|&(name, index)| {
                    let value = if has_spread(&self.program, arguments, index) {
                        WorkValue::AtRuntime
                    } else {
                        work_number(self.argument(asked, index).as_ref())
                    };
                    (name, value)
                })
                .collect();
        }

        let (index, keys, default): (_, &[(&str, &str, Option<&str>)], _) = match asked
            .symbol
            .rsplit_once('.')
            .filter(|(module, _)| is_noble_hashes(module))
        {
            Some((_, "pbkdf2" | "pbkdf2Async")) => (3, &[("iterations", "c", None)], false),
            Some((_, "scrypt" | "scryptAsync")) => (
                2,
                &[("n", "N", None), ("r", "r", None), ("p", "p", None)],
                false,
            ),
            Some((_, "argon2d" | "argon2i" | "argon2id" | "argon2idAsync")) => (
                2,
                &[
                    ("passes", "t", None),
                    ("memory-kib", "m", None),
                    ("lanes", "p", None),
                ],
                false,
            ),
            _ => match asked.symbol.as_str() {
                "crypto.scrypt" | "crypto.scryptSync" => (
                    3,
                    &[
                        ("n", "N", Some("cost")),
                        ("r", "r", Some("blockSize")),
                        ("p", "p", Some("parallelization")),
                    ],
                    true,
                ),
                "crypto.argon2" | "crypto.argon2Sync" => (
                    1,
                    &[
                        ("memory-kib", "memory", None),
                        ("passes", "passes", None),
                        ("lanes", "parallelism", None),
                    ],
                    false,
                ),
                "argon2.hash" => (
                    1,
                    &[
                        ("memory-kib", "memoryCost", None),
                        ("passes", "timeCost", None),
                        ("lanes", "parallelism", None),
                    ],
                    true,
                ),
                "crypto-js.pbkdf2" | "crypto-js.PBKDF2" => {
                    (2, &[("iterations", "iterations", None)], true)
                }
                _ => return Box::default(),
            },
        };
        let options = self.argument(asked, index);
        let here = asked.place(index);
        keys.iter()
            .map(|&(name, key, alias)| {
                let work = if has_spread(&self.program, arguments, index) {
                    WorkValue::AtRuntime
                } else {
                    self.work_option(options.as_ref(), here, key, alias, default)
                };
                (name, work)
            })
            .collect()
    }

    fn work_option(
        &self,
        options: Option<&Values>,
        here: Option<(u32, u32)>,
        key: &str,
        alias: Option<&str>,
        default: bool,
    ) -> WorkValue {
        let absent = if default {
            WorkValue::Default
        } else {
            WorkValue::AtRuntime
        };
        let Some(options) = options else {
            return absent;
        };
        let mut values = options.known.iter();
        let Some(Value::Object(open)) = values.next() else {
            return WorkValue::AtRuntime;
        };
        if options.open || values.next().is_some() {
            return WorkValue::AtRuntime;
        }
        let property = |key: &str| {
            self.program
                .option(*open, key.as_bytes(), here, Program::DEPTH)
        };
        match (property(key), alias.and_then(property)) {
            (Some(value), None) | (None, Some(value)) => work_number(Some(&value)),
            (None, None) if !self.program.property(*open, key.as_bytes()).1 => absent,
            _ => WorkValue::AtRuntime,
        }
    }

    /// The values of an argument, or none if it isn't there.
    fn argument(&self, asked: &Asked, index: usize) -> Option<Values> {
        let (start, end) = *asked.arguments?.get(index)?;
        Some(self.program.value_of(start, end))
    }

    /// Finds what the texts of an argument mean, and says so if that isn't told.
    fn names(
        &mut self,
        asked: &Asked,
        index: usize,
        mean: impl Fn(&str) -> Vec<Algorithm>,
    ) -> Vec<Algorithm> {
        let Some(values) = self.argument(asked, index) else {
            return Vec::new();
        };
        let mut all = Vec::new();
        let mut is_open = values.open;
        for value in &values.known {
            let Value::Text(text) = value else {
                is_open = true;
                continue;
            };
            let known = mean(text);
            if known.is_empty() {
                if text.contains(HOLE) {
                    is_open = true;
                } else {
                    self.unknown(text);
                }
            }
            all.extend(known);
        }
        if is_open {
            self.later();
        }
        all
    }

    fn ask(&mut self, ask: Ask, asked: &Asked) {
        let is_plain = matches!(ask, Ask::Is(_) | Ask::Nothing | Ask::Tls);
        if asked.arguments.is_none() && !is_plain {
            if !self.program.is_followed(asked.token, asked.last) {
                self.later();
            }
            return;
        }
        match ask {
            Ask::Nothing => {}
            Ask::Tls => self.hit(tls(), asked),
            Ask::Is(name) => {
                if asked.arguments.is_none() && self.program.is_followed(asked.token, asked.last) {
                    return;
                }
                if let Some(algorithm) = named(name) {
                    self.hit(algorithm, asked);
                }
            }
            Ask::Hash(index) => {
                for algorithm in self.names(asked, index, digest) {
                    self.hit(algorithm, asked);
                }
            }
            Ask::Hmac(index) => {
                for algorithm in self.names(asked, index, |name| hmac(name).into_iter().collect()) {
                    self.hit(algorithm, asked);
                }
            }
            Ask::Cipher(index) => {
                for algorithm in self.names(asked, index, cipher) {
                    self.hit(algorithm, asked);
                }
            }
            Ask::Signature(index) => self.signature(index, asked),
            Ask::Pbkdf2(index) => self.derived("PBKDF2", index, asked),
            Ask::Hkdf(index) => self.derived("HKDF", index, asked),
            Ask::Argon2(index) => {
                for algorithm in self.names(asked, index, |name| {
                    let known = name.to_ascii_lowercase().starts_with("argon2");
                    named("Argon2").filter(|_| known).into_iter().collect()
                }) {
                    self.hit(algorithm, asked);
                }
            }
            Ask::KeyPair(index) | Ask::Key(index) => self.key_of(index, asked),
            Ask::Curve(index) => {
                let kind = if asked.symbol.starts_with("elliptic") {
                    "ECDSA"
                } else {
                    "ECDH"
                };
                for algorithm in self.names(asked, index, |name| on_curve(kind, name)) {
                    self.hit(algorithm, asked);
                }
            }
            Ask::PrimeSize(index) => {
                let bits = self.argument(asked, index);
                let bits = bits.as_ref().and_then(number).and_then(size);
                if let Some(algorithm) = named("DH") {
                    self.hit(algorithm.with(bits), asked);
                }
            }
            Ask::PrimeGroup(index) => {
                for algorithm in self.names(asked, index, group) {
                    self.hit(algorithm, asked);
                }
            }
            Ask::Rsa => self.rsa(asked),
            Ask::ByKey => {
                self.missed.insert(BY_KEY.to_owned());
            }
            Ask::MakeToken(index) | Ask::CheckToken(index) => {
                self.token_options(ask, index, asked);
            }
            Ask::CryptoJs(name) => self.crypto_js(name, asked),
        }
    }

    fn signature(&mut self, index: usize, asked: &Asked) {
        // `sign(null, …)` leaves the digest to the key too.
        let values = self.argument(asked, index).unwrap_or_default();
        let is_left = values.known.contains(&Value::Null);
        let mut is_told = false;
        let mut pss_padding = None;
        if values.known.len() > usize::from(is_left) || !is_left {
            for algorithm in self.names(asked, index, digest) {
                self.hit(algorithm.for_signature(), asked);
            }
        }
        for text in texts(&values) {
            if text.to_ascii_uppercase().starts_with("RSA-") {
                is_told = true;
                if let Some(algorithm) = named("RSASSA-PKCS1")
                    .filter(|_| !*pss_padding.get_or_insert_with(|| self.note_pss_padding(asked)))
                {
                    self.hit(algorithm.for_signature(), asked);
                }
            }
        }
        if !is_told {
            self.missed.insert(BY_KEY.to_owned());
        }
    }

    fn note_pss_padding(&mut self, asked: &Asked) -> bool {
        if asked.is_open || !matches!(asked.symbol.as_str(), "crypto.sign" | "crypto.verify") {
            return false;
        }
        let Some(arguments) = asked.arguments else {
            return false;
        };
        let Some(&(start, end)) = arguments.get(2) else {
            return false;
        };
        let (options, end) = self.without_groups(start, end);
        if self.program.text(options) != b"{"
            || self.program.pair(options) + 1 != end
            || has_spread(&self.program, arguments, 2)
        {
            return false;
        }
        // Use the strict property reader so an escaped key or later spread can
        // override the apparent padding, just as with TLS options.
        let (padding, overridden) = self.program.tls_property(options, b"padding");
        let Some((start, end)) = padding.filter(|_| !overridden) else {
            return false;
        };
        // Keep the ordinary property spelling that key() uses for evidence.
        let key = start.saturating_sub(2);
        let name = match self.program.kind(key) {
            Some(Kind::Text) => self.program.quoted(key),
            _ => self.program.text(key),
        };
        if name != b"padding"
            || self.program.text(key + 1) != b":"
            || !matches!(self.program.before(key), b"{" | b",")
            || self.program.value_end(start) != end
        {
            return false;
        }
        let (constant, end) = self.without_groups(start, end);
        if self.program.text(end.saturating_sub(1)) != b"RSA_PKCS1_PSS_PADDING" {
            return false;
        }
        let is_node_pss = |padding: &Values| {
            !padding.open
                && padding.known.len() == 1
                && padding.modules().any(|(module, path)| {
                    module.as_ref() == "crypto"
                        && path
                            .iter()
                            .map(|part| part.as_ref())
                            .eq(["constants", "RSA_PKCS1_PSS_PADDING"])
                })
        };
        let is_pss = if self.program.text(constant) == b"(" {
            // value_of() also recognizes the unbound global crypto. Require an
            // actual module binding before resolving a grouped receiver.
            self.dotted_name_root(constant, end)
                .is_some_and(|root| self.program.is_node_crypto_binding(root))
                && is_node_pss(&self.program.value_of(constant, end))
        } else {
            let mut is_pss = false;
            self.program.visit(constant, &mut |value| {
                is_pss |= value.arguments.is_none()
                    && value.last + 1 == end
                    && is_node_pss(&value.callee);
            });
            is_pss
        };
        // key() can report an ungrouped value, but sees a closing parenthesis
        // for a grouped value. Record the same evidence at the property here.
        if is_pss && constant != start {
            let Some(algorithm) = named("RSASSA-PSS") else {
                return false;
            };
            self.add(algorithm, None, "RSA_PKCS1_PSS_PADDING".to_owned(), key);
        }
        is_pss
    }

    fn without_groups(&self, mut start: u32, mut end: u32) -> (u32, u32) {
        while self.program.text(start) == b"("
            && self.program.pair(start) + 1 == end
            && self.budget.spend(1).is_some()
        {
            start += 1;
            end -= 1;
        }
        (start, end)
    }

    /// The root name of a dot-member chain, allowing complete groups around a receiver.
    fn dotted_name_root(&self, mut start: u32, mut end: u32) -> Option<u32> {
        loop {
            (start, end) = self.without_groups(start, end);
            if end == start + 1 {
                return (self.program.kind(start) == Some(Kind::Name)).then_some(start);
            }
            if end <= start + 2
                || self.program.text(end - 2) != b"."
                || self.program.kind(end - 1) != Some(Kind::Name)
                || self.budget.spend(1).is_none()
            {
                return None;
            }
            end -= 2;
        }
    }

    fn derived(&mut self, name: &str, index: usize, asked: &Asked) {
        if let Some(algorithm) = named(name) {
            self.hit(algorithm, asked);
        }
        for algorithm in self.names(asked, index, |name| hmac(name).into_iter().collect()) {
            self.hit(algorithm, asked);
        }
    }

    /// The property of an object that an argument is.
    fn option(&self, values: &Values, name: &str, here: Option<(u32, u32)>) -> Option<Values> {
        let mut all: Option<Values> = None;
        for value in &values.known {
            let Value::Object(open) = value else { continue };
            let found = self
                .program
                .option(*open, name.as_bytes(), here, Program::DEPTH);
            if let Some(found) = found {
                let all = all.get_or_insert_with(Values::default);
                all.known.extend(found.known);
                all.open |= found.open;
            }
        }
        all
    }

    fn key_of(&mut self, index: usize, asked: &Asked) {
        let options = self.argument(asked, index + 1).unwrap_or_default();
        let here = asked.place(index + 1);
        let bits = ["modulusLength", "length"].iter().find_map(|name| {
            let given = self.option(&options, name, here)?;
            number(&given).and_then(size)
        });
        let on = self.option(&options, "namedCurve", here);
        let on = on.as_ref().and_then(|on| texts(on).find_map(curve));
        for algorithm in self.names(asked, index, key_kind) {
            let detail = match algorithm.name {
                "EC" => on,
                "RSA" | "RSASSA-PSS" | "DSA" | "AES" => bits,
                _ => None,
            };
            self.hit(algorithm.with(detail), asked);
        }
    }

    fn rsa(&mut self, asked: &Asked) {
        let Some(key) = self.argument(asked, 0) else {
            return;
        };
        let mut is_told = false;
        for value in &key.known {
            let Value::Object(open) = value else { continue };
            let (padding, mut others) = self.program.property(*open, b"padding");
            others |= self.program.is_changed(*open, b"padding", asked.place(0));
            let name = match padding.map(|(_, end)| self.program.text(end - 1)) {
                None if !others => "RSAES-OAEP",
                _ if others => continue,
                Some(b"RSA_PKCS1_OAEP_PADDING") => "RSAES-OAEP",
                Some(b"RSA_PKCS1_PADDING") => "RSAES-PKCS1",
                _ => continue,
            };
            is_told = true;
            if let Some(algorithm) = named(name) {
                self.hit(algorithm, asked);
            }
        }
        // It can be the key by itself, or an object with a padding.
        if !is_told || key.open {
            if let Some(algorithm) = named("RSA") {
                self.hit(algorithm, asked);
            }
        }
    }

    fn token_options(&mut self, ask: Ask, index: usize, asked: &Asked) {
        let is_made = matches!(ask, Ask::MakeToken(_));
        let name = if is_made { "algorithm" } else { "algorithms" };
        let options = self.argument(asked, index);
        // A function to call with the result can stand in its place.
        let is_given = options.as_ref().is_some_and(|options| {
            options.open
                || options
                    .known
                    .iter()
                    .any(|value| !matches!(value, Value::Function(_) | Value::Null))
        });
        let named_there = options
            .as_ref()
            .and_then(|options| self.option(options, name, asked.place(index)));
        // Those that are set later, `options.algorithm = "HS256"`, are no part of it.
        let is_changed = options
            .iter()
            .flat_map(|options| &options.known)
            .any(|value| {
                let Value::Object(open) = value else {
                    return false;
                };
                self.program
                    .is_changed(*open, name.as_bytes(), asked.place(index))
            });
        if let Some(given) = named_there.as_ref().filter(|_| is_changed) {
            let all: Vec<_> = texts(given).flat_map(token).collect();
            for algorithm in all {
                self.hit(algorithm, asked);
            }
        }
        match named_there {
            // The property is read by itself.
            Some(given) if !given.open => {}
            Some(_) => self.later(),
            None if is_given && options.as_ref().is_some_and(|options| options.open) => {
                self.later();
            }
            // What jsonwebtoken takes when nothing is said.
            None if is_made => {
                if let Some(algorithm) = hmac("SHA256") {
                    self.hit(algorithm, asked);
                }
            }
            None => self.later(),
        }
    }

    fn crypto_js(&mut self, name: &str, asked: &Asked) {
        let options = self.argument(asked, 2);
        let mode = options
            .as_ref()
            .and_then(|options| self.option(options, "mode", asked.place(2)));
        let mode = match (&mode, &options) {
            (Some(mode), _) => mode.modules().find_map(|(_, path)| path.last().cloned()),
            (None, Some(options)) if options.open => None,
            _ => Some("cbc".into()),
        };
        let Some(algorithm) = named(name) else { return };
        match mode {
            Some(mode) => self.hit(algorithm.in_mode(&mode.to_lowercase()), asked),
            None => self.hit(algorithm, asked),
        }
    }

    /// The cryptography of browsers, which Node.js has too.
    fn subtle(&mut self, module: &str, method: &str, asked: &mut Asked) {
        let (function, given): (_, &[usize]) = match method {
            "digest" => (None, &[0]),
            "encrypt" => (Some("encrypt"), &[0]),
            "decrypt" => (Some("decrypt"), &[0]),
            "sign" => (Some("sign"), &[0]),
            "verify" => (Some("verify"), &[0]),
            "generateKey" => (Some("keygen"), &[0]),
            "deriveBits" => (Some("keyderive"), &[0]),
            "deriveKey" => (Some("keyderive"), &[0, 2]),
            "importKey" => (None, &[2]),
            "wrapKey" => (None, &[3]),
            "unwrapKey" => (None, &[3, 4]),
            "encapsulateBits" | "encapsulateKey" => (Some("encapsulate"), &[0]),
            "decapsulateBits" | "decapsulateKey" => (Some("decapsulate"), &[0]),
            "exportKey" | "getPublicKey" => return,
            _ => return self.not_known(module, asked),
        };
        if asked.arguments.is_none() {
            if !self.program.is_followed(asked.token, asked.last) {
                self.later();
            }
            return;
        }
        for index in given {
            asked.function = function.filter(|_| *index == 0);
            self.web(*index, asked);
        }
    }

    /// `"SHA-256"` or `{name: "HMAC", hash: "SHA-256"}`
    fn web(&mut self, index: usize, asked: &Asked) {
        let Some(values) = self.argument(asked, index) else {
            return;
        };
        let here = asked.place(index);
        let mut is_open = values.open;
        for value in &values.known {
            let whole = Values {
                known: [value.clone()].into(),
                open: false,
            };
            let name = match value {
                Value::Text(_) => Some(whole.clone()),
                _ => self.option(&whole, "name", here),
            };
            let Some(name) = name else {
                is_open = true;
                continue;
            };
            is_open |= name.open;
            let hashes = self.option(&whole, "hash", here).unwrap_or_default();
            let mut digests: Vec<String> = texts(&hashes).map(str::to_owned).collect();
            if let Some(inner) = self.option(&hashes, "name", here) {
                digests.extend(texts(&inner).map(str::to_owned));
                is_open |= inner.open;
            }
            is_open |= hashes.open;
            let bits = ["modulusLength", "length"].iter().find_map(|name| {
                let given = self.option(&whole, name, here)?;
                number(&given).and_then(size)
            });
            let on = self.option(&whole, "namedCurve", here).unwrap_or_default();
            is_open |= on.open;
            let on = texts(&on).find_map(curve);
            for name in texts(&name) {
                let known = web(name, bits, on, &digests);
                if known.is_empty() && !name.contains(HOLE) {
                    self.unknown(name);
                }
                is_open |= name.contains(HOLE);
                for algorithm in known {
                    self.hit(algorithm, asked);
                }
            }
        }
        if is_open {
            self.later();
        }
    }
}

/// How often each number is there, and where first. JavaScript often has them as
/// negative ones, and those of 64 bits in halves.
fn count(numbers: &mut HashMap<u32, (u32, u32)>, number: u64, index: u32) {
    let mut add = |half: u32| {
        if half > 0xffff {
            numbers.entry(half).or_insert((0, index)).0 += 1;
        }
    };
    let (high, low) = ((number >> 32) as u32, number as u32);
    add(low);
    if high == 0 {
        // Not one that is its own opposite.
        if low != low.wrapping_neg() {
            add(low.wrapping_neg());
        }
    } else {
        add(high);
    }
}

fn texts(values: &Values) -> impl Iterator<Item = &str> {
    values.known.iter().filter_map(|value| match value {
        Value::Text(text) => Some(&**text),
        _ => None,
    })
}

/// The names of the object that has everything that is there without a module.
fn is_window(name: &[u8]) -> bool {
    matches!(
        name,
        b"window" | b"self" | b"globalThis" | b"global" | b"top" | b"parent"
    )
}

fn has_spread(program: &Program, arguments: &[(u32, u32)], index: usize) -> bool {
    arguments
        .iter()
        .take(index + 1)
        .any(|&(start, _)| program.text(start) == b"...")
}

fn work_number(values: Option<&Values>) -> WorkValue {
    let number = values
        .filter(|values| !values.open && values.known.len() == 1)
        .and_then(|values| match values.known.first()? {
            Value::Number(number) => Some(*number),
            _ => None,
        });
    WorkValue::number(number)
}

fn number(values: &Values) -> Option<i32> {
    values.known.iter().find_map(|value| match value {
        Value::Number(number) => i32::try_from(*number).ok(),
        _ => None,
    })
}

/// The package that a module belongs to, and which part of it, where that says
/// what it does.
fn canonical(module: &str) -> (String, Option<String>) {
    if let Some((_, same)) = SAME.iter().find(|(name, _)| *name == module) {
        return ((*same).to_owned(), None);
    }
    if let Some(part) = module.strip_prefix("crypto-js/") {
        // `hmac-sha256` is the function `HmacSHA256`, and `enc-hex` one of `enc`.
        let part = match part.split_once('-') {
            Some((group @ ("enc" | "mode" | "pad" | "format" | "lib"), _)) => group.to_owned(),
            _ if part.ends_with("core") => "lib".to_owned(),
            _ if part == "crypto-js" || part == "index" => {
                return ("crypto-js".to_owned(), None);
            }
            _ => part.replace('-', ""),
        };
        return ("crypto-js".to_owned(), Some(part));
    }
    if module.starts_with("@noble/") {
        return (module.to_owned(), None);
    }
    let parts = if module.starts_with('@') { 2 } else { 1 };
    let name = module.match_indices('/').nth(parts - 1);
    let name = &module[..name.map_or(module.len(), |(end, _)| end)];
    let is_ours = is_library(name) || PACKAGES.iter().any(|package| package.0 == name);
    let same = SAME.iter().find(|(known, _)| *known == name);
    let name = match same {
        Some((_, same)) => same,
        None if is_ours => name,
        None => module,
    };
    (name.to_owned(), None)
}

fn is_noble_hashes(module: &str) -> bool {
    static NOBLE_HASHES: [u8; 13] = crate::turned(b"@noble/hashes");
    let prefix = crate::mark(&NOBLE_HASHES);
    module
        .as_bytes()
        .strip_prefix(prefix.as_slice())
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(b"/"))
}

/// A digest by the names OpenSSL has for it, some of which name a signature.
fn digest(name: &str) -> Vec<Algorithm> {
    let upper = name.to_ascii_uppercase();
    let name = upper.strip_prefix("RSA-").unwrap_or(&upper);
    let name = name.strip_suffix("WITHRSAENCRYPTION").unwrap_or(name);
    let known = match name {
        "WHIRLPOOL" => named("Whirlpool"),
        "RIPEMD" => named("RIPEMD-160"),
        "KECCAK256" => named("Keccak-256"),
        _ => hash(name),
    };
    known.into_iter().collect()
}

/// A cipher by the names OpenSSL has for it, with what isn't known left out:
/// `aes-?-gcm`.
fn cipher(name: &str) -> Vec<Algorithm> {
    let lower = name.to_ascii_lowercase();
    let name = lower.strip_prefix("id-").unwrap_or(&lower);
    // In the order that the longer of two comes first. Without a mode OpenSSL
    // takes CBC, except where it says something else.
    const FAMILIES: &[(&str, &str, &str)] = &[
        ("chacha20-poly1305", "ChaCha20-Poly1305", ""),
        ("chacha20", "ChaCha20", ""),
        ("des-ede3", "3DES", "ecb"),
        ("des-ede", "3DES", "ecb"),
        ("des3", "3DES", "cbc"),
        ("3des", "3DES", "cbc"),
        ("des", "DES", "cbc"),
        ("aes", "AES", "cbc"),
        ("aria", "ARIA", "cbc"),
        ("camellia", "Camellia", "cbc"),
        ("blowfish", "Blowfish", "cbc"),
        ("bf", "Blowfish", "cbc"),
        ("cast5", "CAST5", "cbc"),
        ("cast", "CAST5", "cbc"),
        ("idea", "IDEA", "cbc"),
        ("rc2", "RC2", "cbc"),
        ("rc4", "RC4", ""),
        ("seed", "SEED", "cbc"),
        ("sm4", "SM4", "cbc"),
    ];
    let known = FAMILIES
        .iter()
        .find_map(|(start, family, mode)| Some((name.strip_prefix(start)?, family, mode)));
    let Some((rest, family, usual)) = known else {
        return Vec::new();
    };
    let Some(algorithm) = named(family) else {
        return Vec::new();
    };
    let mut parts = rest.split('-').filter(|part| !part.is_empty()).peekable();
    let bits =
        parts.next_if(|part| part.bytes().all(|b| b.is_ascii_digit()) || part.contains(HOLE));
    let bits_given = bits;
    let bits = bits.and_then(|bits| bits.parse().ok()).and_then(size);
    // RC4 and ChaCha20 have none.
    if usual.is_empty() {
        let algorithm = algorithm.with(bits.filter(|_| *family == "RC4"));
        return if parts.next().is_none_or(|part| part.starts_with("hmac")) {
            vec![algorithm]
        } else {
            Vec::new()
        };
    }
    let rest_is_open = bits_given.is_some_and(|bits| bits.contains(HOLE));
    let mode = match parts.next() {
        Some(mode) => mode,
        // The part that isn't known can say it, and `aes` alone is no name.
        None if rest_is_open => return vec![algorithm],
        None if *family == "AES" && bits.is_none() => return Vec::new(),
        None => usual,
    };
    let mode = mode.trim_end_matches(|letter: char| letter.is_ascii_digit());
    let found = match mode {
        "wrap" | "kw" | "kwp" if *family == "AES" => named("AES-KW"),
        "gcm" | "ccm" | "cbc" | "ctr" | "cfb" | "ofb" | "ecb" => Some(algorithm.in_mode(mode)),
        // These have no word of their own in CycloneDX.
        "ocb" | "xts" | "siv" | "wrap" | "cts" => Some(algorithm),
        // The name isn't known to its end.
        _ if mode.contains(HOLE) => Some(algorithm),
        _ => None,
    };
    let mut all: Vec<_> = found.map(|found| found.with(bits)).into_iter().collect();
    // `aes-128-cbc-hmac-sha256`
    let rest: Vec<_> = parts.collect();
    if let ["hmac", hash] = rest[..] {
        all.extend(hmac(hash));
    }
    all
}

fn on_curve(kind: &str, name: &str) -> Vec<Algorithm> {
    let special = match name.to_ascii_lowercase().as_str() {
        "x25519" | "curve25519" => named("X25519"),
        "x448" => named("X448"),
        "ed25519" => named("Ed25519"),
        _ => None,
    };
    let on = || Some(named(kind)?.with(Some(curve(name)?)));
    special.or_else(on).into_iter().collect()
}

/// The groups of RFC 2409 and 3526.
fn group(name: &str) -> Vec<Algorithm> {
    let bits = match name {
        "modp1" => 768,
        "modp2" => 1024,
        "modp5" => 1536,
        "modp14" => 2048,
        "modp15" => 3072,
        "modp16" => 4096,
        "modp17" => 6144,
        "modp18" => 8192,
        _ => return Vec::new(),
    };
    named("DH")
        .map(|dh| dh.with(size(bits)))
        .into_iter()
        .collect()
}

/// The kinds of keys that Node.js makes.
fn key_kind(name: &str) -> Vec<Algorithm> {
    let known = match name {
        "rsa" => named("RSA"),
        "rsa-pss" => named("RSASSA-PSS"),
        "dsa" => named("DSA"),
        "ec" => named("EC"),
        "dh" => named("DH"),
        "aes" => named("AES"),
        "hmac" => named("HMAC"),
        "ed25519" => named("Ed25519"),
        "ed448" => named("Ed448"),
        "x25519" => named("X25519"),
        "x448" => named("X448"),
        _ if name.starts_with("slh-dsa") => super::algorithms::newer_name(name),
        _ if name.starts_with("ml-") => named(&name.to_ascii_uppercase()),
        _ => return token(name),
    };
    known.into_iter().collect()
}

/// The names of the Web Cryptography API, with what the object beside them says.
fn web(
    name: &str,
    bits: Option<&'static str>,
    on: Option<&'static str>,
    digests: &[String],
) -> Vec<Algorithm> {
    let upper = name.to_ascii_uppercase();
    let hashes = || digests.iter().filter_map(|name| hash(name));
    let macs = || digests.iter().filter_map(|name| hmac(name));
    let one = |name: &str, detail| named(name).map(|algorithm| algorithm.with(detail));
    let known = match upper.as_str() {
        "AES-GCM" | "AES-CBC" | "AES-CTR" | "AES-KW" => one(&upper, bits),
        "AES-OCB" => one("AES", bits),
        "CHACHA20-POLY1305" => one("ChaCha20-Poly1305", None),
        "RSASSA-PKCS1-V1_5" => one("RSASSA-PKCS1", bits),
        "RSA-PSS" => one("RSASSA-PSS", bits),
        "RSA-OAEP" => one("RSAES-OAEP", bits),
        "ECDSA" | "ECDH" => one(&upper, on),
        "ED25519" => one("Ed25519", None),
        "ED448" => one("Ed448", None),
        "X25519" | "X448" => one(&upper, None),
        "HMAC" => {
            let all: Vec<_> = macs().collect();
            return if all.is_empty() {
                one("HMAC", None).into_iter().collect()
            } else {
                all
            };
        }
        "HKDF" | "PBKDF2" => return one(&upper, None).into_iter().chain(macs()).collect(),
        "ARGON2D" | "ARGON2I" | "ARGON2ID" => one("Argon2", None),
        _ if upper.starts_with("SLH-DSA-") => super::algorithms::newer_name(name),
        _ if upper.starts_with("ML-") => one(&upper, None),
        _ => hash(name),
    };
    if known.is_some_and(|algorithm| algorithm.primitive == Some("signature")) {
        return known
            .into_iter()
            .chain(hashes())
            .map(Algorithm::for_signature)
            .collect();
    }
    known.into_iter().chain(hashes()).collect()
}

/// A text that can only be meant for one of the functions that take a name.
fn choice(name: &str) -> Vec<Algorithm> {
    if name.bytes().any(|byte| byte.is_ascii_uppercase()) {
        let is_web = name.starts_with("SHA-") || name.starts_with("AES-");
        return if is_web {
            web(name, None, None, &[])
        } else {
            token(name)
        };
    }
    let is_cipher =
        name.contains('-') && !name.ends_with('-') || name.starts_with("aes") || name == "des3";
    if is_cipher && cipher(name).iter().any(|cipher| cipher.name != "DES") {
        return cipher(name);
    }
    match name {
        // Words that are more often something else.
        "sha" | "md2" | "md4" => Vec::new(),
        _ => digest(name),
    }
}
