//! Go source. The compiler isn't needed to see what a file calls: every name of
//! another package has the package in front, and the imports say which one that
//! is. What takes knowing the type of a value is only read where the name of
//! the method leaves no doubt.

mod wrappers;

use super::{
    may_bring_its_own, package,
    table::{CIPHERS, CURVES, FUNCTIONS, MODES, PACKAGES, SSH, TLS},
};
use crate::crypto::linux_kernel as kernel;
use crate::crypto::{
    algorithms::{curve, hash, hmac, named, size, ssh, tls, Algorithm},
    checks::{Checks, MAYBE},
    name as short, Cryptography, Evidence, File, Occurrence, WorkParameters, WorkValue, MAX_KEPT,
    MORE_PLACES,
};
use crate::SPENT;
use std::{
    borrow::Cow,
    collections::{BTreeMap, HashMap, HashSet},
    rc::Rc,
    sync::LazyLock,
};
use wrappers::settings::{self, Condition, Field as SettingField};
use wrappers::{digest_argument, Flow, CHOSEN, NOT_FOLLOWED};

/// Each token takes many times what the text of a short one does. The largest
/// files that people generate have a tenth of these.
const MAX_TOKENS: usize = 4 << 20;
/// Paths of real packages have a few parts.
const MAX_FOLDERS: usize = 32;
/// How many words a type can have before the one that is asked for.
const MAX_TYPE: usize = 64;

/// Methods that only one kind of value has, by what they are called.
const METHODS: &[&str] = &[
    "Decapsulate",
    "ECDH",
    "Encapsulate",
    "ListenAndServeTLS",
    "ServeTLS",
];

/// Packages with another name than the end of their path.
const NAMES: &[(&str, &str)] = &[
    ("github.com/minio/md5-simd", "md5simd"),
    ("github.com/minio/sha256-simd", "sha256"),
];

/// The hashes that the package `crypto` has numbers for.
const HASHES: &[(&str, &str)] = &[
    ("crypto.BLAKE2b_256", "BLAKE2b"),
    ("crypto.BLAKE2b_384", "BLAKE2b"),
    ("crypto.BLAKE2b_512", "BLAKE2b"),
    ("crypto.BLAKE2s_256", "BLAKE2s"),
    ("crypto.MD4", "MD4"),
    ("crypto.MD5", "MD5"),
    ("crypto.MD5SHA1", "MD5"),
    ("crypto.RIPEMD160", "RIPEMD-160"),
    ("crypto.SHA1", "SHA-1"),
    ("crypto.SHA224", "SHA-224"),
    ("crypto.SHA256", "SHA-256"),
    ("crypto.SHA384", "SHA-384"),
    ("crypto.SHA3_224", "SHA3-224"),
    ("crypto.SHA3_256", "SHA3-256"),
    ("crypto.SHA3_384", "SHA3-384"),
    ("crypto.SHA3_512", "SHA3-512"),
    ("crypto.SHA512", "SHA-512"),
    ("crypto.SHA512_224", "SHA-512/224"),
    ("crypto.SHA512_256", "SHA-512/256"),
];

/// All that the tables say about one name.
#[derive(Default)]
struct Row {
    symbol: &'static str,
    cipher: Option<&'static str>,
    function: Option<(&'static str, Option<&'static str>)>,
    mode: Option<(&'static str, Option<&'static str>)>,
    curve: Option<&'static str>,
    protocol: Option<fn() -> Algorithm>,
    /// A number for a hash, which is no use of it by itself.
    is_number: bool,
}

/// By package, and by the name in it.
type Table = HashMap<&'static str, HashMap<&'static str, Row>>;

static TABLE: LazyLock<Table> = LazyLock::new(|| {
    let mut table = Table::new();
    let mut set = |symbol: &'static str, set: &dyn Fn(&mut Row)| {
        let package = package(symbol);
        let name = symbol[package.len()..].trim_start_matches('.');
        let row = table.entry(package).or_default().entry(name).or_default();
        row.symbol = symbol;
        set(row);
    };
    for (symbol, name) in CIPHERS.iter() {
        set(symbol, &|row| row.cipher = Some(name));
    }
    for (symbol, name, function) in FUNCTIONS.iter() {
        set(symbol, &|row| row.function = Some((name, *function)));
    }
    for (symbol, name) in HASHES {
        set(symbol, &|row| {
            row.function = Some((name, None));
            row.is_number = true;
        });
    }
    for (symbol, mode, function) in MODES.iter() {
        set(symbol, &|row| row.mode = Some((mode, *function)));
    }
    for (symbol, on) in CURVES.iter() {
        set(symbol, &|row| row.curve = Some(on));
    }
    for symbol in TLS.iter() {
        set(symbol, &|row| row.protocol = Some(tls));
    }
    for symbol in SSH.iter() {
        set(symbol, &|row| row.protocol = Some(ssh));
    }
    table
});

/// What waits until every `go.mod` is known.
#[derive(Default, serde::Serialize, serde::Deserialize)]
pub(in crate::crypto) struct Later {
    /// The path of each module, by its folder.
    #[serde(with = "crate::wire::path_values")]
    modules: HashMap<String, String>,
    uses: Vec<Pending>,
    /// Packages that may bring cryptography of their own, each with the first
    /// file that imports it.
    #[serde(with = "crate::wire::path_values")]
    unknown: BTreeMap<String, String>,
    #[serde(with = "crate::wire::path_keys")]
    sources: BTreeMap<String, BTreeMap<String, PackageFiles>>,
}

type SettingReasons = Vec<(Condition, SettingField, u32)>;

#[derive(Default, serde::Serialize, serde::Deserialize)]
struct PackageFiles {
    count: usize,
    #[serde(with = "crate::wire::path_pairs")]
    wrappers: Vec<(String, DigestCoverage)>,
    #[serde(default)]
    settings_imports: u8,
    #[serde(default)]
    declarations: u8,
    #[serde(default, with = "crate::wire::path_pairs")]
    settings: Vec<(String, SettingReasons)>,
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
struct DigestCoverage {
    chosen: bool,
    forwarded: bool,
    limited: bool,
}

impl DigestCoverage {
    fn reason(&self, siblings: bool) -> Option<&'static str> {
        if self.limited {
            Some(NOT_FOLLOWED)
        } else if self.forwarded && siblings {
            Some("a digest is chosen when it runs; calls from other Go files aren't followed")
        } else {
            self.chosen.then_some(CHOSEN)
        }
    }
}

impl Later {
    pub(in crate::crypto) fn absorb(&mut self, other: Self) -> usize {
        let Self {
            modules,
            uses,
            unknown,
            sources,
        } = other;
        self.modules.extend(modules);
        self.uses.extend(uses);
        let mut duplicate = 0;
        for (name, path) in unknown {
            match self.unknown.entry(name) {
                std::collections::btree_map::Entry::Occupied(known) => {
                    duplicate += known.key().len() + path.len() + size_of::<String>();
                }
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert(path);
                }
            }
        }
        for (folder, packages) in sources {
            let known = self.sources.entry(folder).or_default();
            for (package, incoming) in packages {
                let files = known.entry(package).or_default();
                files.count += incoming.count;
                files.wrappers.extend(incoming.wrappers);
                files.settings_imports |= incoming.settings_imports;
                files.declarations |= incoming.declarations;
                files.settings.extend(incoming.settings);
            }
        }
        duplicate
    }
}

#[derive(serde::Serialize)]
struct Pending {
    algorithm: Algorithm,
    function: Option<&'static str>,
    checks: Checks,
    #[serde(skip_serializing_if = "Option::is_none")]
    settings_scope: Option<(String, u8)>,
    /// Its caller is still without its package.
    place: Occurrence,
    is_main: bool,
    work: WorkParameters,
}

impl<'de> serde::Deserialize<'de> for Pending {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(serde::Deserialize)]
        struct Saved {
            algorithm: Algorithm,
            function: Option<crate::wire::Label>,
            checks: Checks,
            #[serde(default)]
            settings_scope: Option<(String, u8)>,
            place: Occurrence,
            is_main: bool,
            work: crate::crypto::SavedWork,
        }
        let Saved {
            algorithm,
            function,
            checks,
            settings_scope,
            place,
            is_main,
            work,
        } = serde::Deserialize::deserialize(deserializer)?;
        Ok(Self {
            algorithm,
            function: function.map(|one| one.0),
            checks,
            settings_scope,
            place,
            is_main,
            work: work.0,
        })
    }
}

fn folder(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(folder, _)| folder)
}

pub(in crate::crypto) fn module(into: &mut Cryptography, file: &File) {
    let text = String::from_utf8_lossy(file.bytes);
    let path = text.lines().find_map(|line| {
        let line = line.split("//").next()?.trim();
        let path = line.strip_prefix("module")?;
        path.starts_with([' ', '\t'])
            .then(|| short(path.trim().trim_matches(['"', '`'])))
    });
    if let Some(path) = path {
        if into.keep(file.path.len() + path.len()) {
            let folder = folder(file.path).to_owned();
            into.go.modules.insert(folder, path);
        }
    }
}

pub(in crate::crypto) fn finish(into: &mut Cryptography) {
    let later = std::mem::take(&mut into.go);
    for package in later.sources.values().flat_map(BTreeMap::values) {
        for (path, coverage) in &package.wrappers {
            if let Some(reason) = coverage.reason(package.count > 1) {
                into.missed(path, reason);
            }
        }
        for (path, settings) in &package.settings {
            for &(condition, field, line) in settings {
                let report = match condition {
                    Condition::OtherFile => package.count > 1,
                    Condition::PackageImport => package.settings_imports & field.import_bit() != 0,
                    Condition::PackageAppend => package.declarations & 1 != 0,
                };
                if report {
                    into.missed(path, format!("{} at line {line}", field.unread()));
                }
            }
        }
    }
    let own: HashSet<&str> = later.modules.values().map(String::as_str).collect();
    for (path, file) in &later.unknown {
        let ends = path.match_indices('/').map(|(at, _)| at);
        let mut around = ends.take(MAX_FOLDERS).chain([path.len()]);
        let is_own = around.any(|end| own.contains(&path[..end]));
        if !is_own {
            into.missed(
                file,
                format!("uses {path}, which may bring cryptography of its own"),
            );
        }
    }
    // Uses come file by file, so the last folder is mostly the next one too.
    let mut last = (String::new(), None);
    for mut pending in later.uses {
        let own = folder(&pending.place.location);
        if let Some((package, conditions)) = &pending.settings_scope {
            let info = later
                .sources
                .get(own)
                .and_then(|packages| packages.get(package));
            if info.is_none_or(|info| {
                conditions & 1 != 0 && info.count > 1
                    || conditions & 2 != 0 && info.declarations & 1 != 0
            }) {
                continue;
            }
        }
        if last.1.is_none() || last.0 != own {
            last = (
                own.to_owned(),
                Some(short(&package_of(own, &later.modules))),
            );
        }
        let package = match &last.1 {
            Some(package) if !pending.is_main => package,
            _ => "main",
        };
        let caller = pending.place.caller.unwrap_or_default();
        pending.place.caller = Some(format!("{package}.{caller}"));
        match pending.checks {
            Checks::Unseen => into.found_with_work(
                pending.algorithm,
                pending.function,
                pending.place,
                pending.work,
            ),
            checks => into.found_checked(checks, pending.place),
        };
    }
}

/// The path of the package in a folder, by the nearest module around it.
fn package_of<'a>(own: &'a str, modules: &HashMap<String, String>) -> Cow<'a, str> {
    let ups = own.rmatch_indices('/').map(|(at, _)| at).take(MAX_FOLDERS);
    let mut around = [own.len()].into_iter().chain(ups);
    let module = around.find_map(|end| Some((modules.get(&own[..end])?, end)));
    match module {
        Some((module, end)) => format!("{module}{}", &own[end..]).into(),
        // At least the folder is certain.
        None => own.split_once('/').map_or("", |(_, own)| own).into(),
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum What<'a> {
    Name(&'a str),
    Text(&'a str),
    Number(&'a str),
    Sign(u8),
}

#[derive(Clone, Copy, Debug)]
struct Token<'a> {
    what: What<'a>,
    line: u32,
    end_line: u32,
}

/// The tokens of a file, without its comments.
fn tokens(text: &str) -> Result<Vec<Token<'_>>, &'static str> {
    let mut out = Vec::new();
    let whole = scan(text, &mut |token| {
        out.push(token);
        out.len() < MAX_TOKENS
    });
    match whole {
        Some(()) if out.len() < MAX_TOKENS => Ok(out),
        Some(()) => Err("has more code in it than is read of one file"),
        None => Err("is not whole, so it could not be read as Go"),
    }
}

/// Gives each token to `each`, until that says to stop.
fn scan<'a>(text: &'a str, each: &mut dyn FnMut(Token<'a>) -> bool) -> Option<()> {
    let bytes = text.as_bytes();
    let (mut at, mut line) = (0, 1_u32);
    let is_word = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_' || *b >= 0x80;
    while let Some(&byte) = bytes.get(at) {
        let (start, from) = (at, line);
        let rest = &bytes[at..];
        let what = match byte {
            _ if rest.starts_with(b"//") => {
                at += rest.iter().position(|b| *b == b'\n').unwrap_or(rest.len());
                continue;
            }
            _ if rest.starts_with(b"/*") => {
                let end = text[at + 2..].find("*/")? + 4;
                line += count_lines(&bytes[at..at + end]);
                at += end;
                continue;
            }
            b'\n' => {
                line += 1;
                at += 1;
                continue;
            }
            _ if byte.is_ascii_whitespace() => {
                at += 1;
                continue;
            }
            b'`' => {
                at += text[at + 1..].find('`')? + 2;
                line += count_lines(&bytes[start..at]);
                What::Text(&text[start + 1..at - 1])
            }
            b'"' | b'\'' => {
                at += 1;
                loop {
                    match *bytes.get(at)? {
                        b'\\' => at += 2,
                        b'\n' => return None,
                        other => {
                            at += 1;
                            if other == byte {
                                break;
                            }
                        }
                    }
                }
                What::Text(text.get(start + 1..at - 1)?)
            }
            _ if byte.is_ascii_digit() => {
                at += rest.iter().take_while(|b| is_word(b)).count();
                What::Number(text.get(start..at)?)
            }
            _ if is_word(&byte) => {
                at += rest.iter().take_while(|b| is_word(b)).count();
                What::Name(text.get(start..at)?)
            }
            _ => {
                at += 1;
                What::Sign(byte)
            }
        };
        if !each(Token {
            what,
            line: from,
            end_line: line,
        }) {
            break;
        }
    }
    Some(())
}

fn count_lines(bytes: &[u8]) -> u32 {
    let lines = bytes.iter().filter(|b| **b == b'\n').count();
    u32::try_from(lines).unwrap_or(u32::MAX)
}

/// The name that a file calls a package by when it doesn't choose one.
fn usual_name(path: &str) -> &str {
    if let Some((_, name)) = NAMES.iter().find(|(known, _)| *known == path) {
        return name;
    }
    let mut parts = path.rsplit('/');
    let last = parts.next().unwrap_or(path);
    let is_version = |part: &str| {
        part.strip_prefix('v')
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
    };
    let name = match parts.next() {
        Some(before) if is_version(last) => before,
        _ => last,
    };
    // `gopkg.in/yaml.v3`
    name.rsplit_once('.')
        .filter(|(_, version)| is_version(version))
        .map_or(name, |(name, _)| name)
}

/// A package that a file imports.
#[derive(Clone, Copy)]
struct Import<'a> {
    path: &'a str,
    /// What the tables have of it.
    names: Option<&'static HashMap<&'static str, Row>>,
    /// The one algorithm that it is.
    algorithm: Option<&'static str>,
}

impl<'a> Import<'a> {
    fn new(path: &'a str) -> Self {
        // No path in the tables is longer, and this one could be very long.
        let path = if path.len() < 256 { path } else { "" };
        let mut packages = PACKAGES.iter().filter(|(known, _)| *known == path);
        Self {
            path,
            names: TABLE.get(path),
            algorithm: packages.next().map(|(_, name)| *name),
        }
    }

    fn is_known(&self) -> bool {
        self.names.is_some() || self.algorithm.is_some()
    }
}

struct Source<'a> {
    tokens: Vec<Token<'a>>,
    /// The path of every import.
    paths: Vec<&'a str>,
    /// One of them is `crypto/tls`.
    has_tls: bool,
    /// Names of types that are `tls.Config`.
    configs: HashSet<&'a str>,
    /// Each package by the name it has here.
    imports: HashMap<&'a str, Import<'a>>,
    /// Known ones whose names need nothing in front.
    open: Vec<Import<'a>>,
    /// Known ones that say nothing of their name, which can't be what their
    /// path ends with.
    unnamed: Vec<Import<'a>>,
    /// What each of `METHODS` is with these imports.
    methods: HashMap<&'static str, &'static Row>,
    /// Constants, of which some aren't plain numbers.
    numbers: HashMap<&'a str, Option<i32>>,
}

pub(in crate::crypto) fn read(into: &mut Cryptography, file: &File) -> Result<(), &'static str> {
    let text = std::str::from_utf8(file.bytes).map_err(|_| "is not text that Go can read")?;
    let mut source = Source {
        tokens: tokens(text.trim_start_matches('\u{feff}'))?,
        paths: Vec::new(),
        has_tls: false,
        configs: HashSet::new(),
        imports: HashMap::new(),
        open: Vec::new(),
        unnamed: Vec::new(),
        methods: HashMap::new(),
        numbers: HashMap::new(),
    };
    let is_main = source.header();
    source.kernel(into, file).ok_or(SPENT)?;
    if source.paths.contains(&"C") {
        into.missed(file.path, "the C code in it is not read yet");
    }
    if source.paths.iter().any(|path| path.contains('\\')) {
        into.missed(
            file.path,
            "writes the path of an import in a way that is not read",
        );
    }
    if source.open.iter().any(|open| open.algorithm.is_some()) {
        into.missed(file.path, "uses names of a package without saying of which");
    }
    for path in &source.paths {
        let path = short(path);
        if may_bring_its_own(&path)
            && !into.go.unknown.contains_key(&path)
            && into.keep(path.len() + file.path.len())
        {
            into.go.unknown.insert(path, file.path.to_owned());
        }
    }
    source.methods();
    source.numbers();
    source.configs();
    let size = size_of::<Pending>() + size_of::<Found>() + file.path.len();
    let mut room = |found: &Found| {
        let caller = found.caller.as_ref().map_or(0, |caller| caller.len());
        into.keep(size + found.symbol.len() + caller + size_of_val(&*found.work))
    };
    let (mut found, coverage) = source.uses(file, &mut room)?;
    let imports = settings::import_bits(&source);
    let declarations = u8::from(source.tokens.windows(3).any(|tokens| {
        tokens[0].what == What::Name("func")
            && tokens[1].what == What::Name("append")
            && tokens[2].what == What::Sign(b'(')
    }));
    let package = match source.what(1) {
        Some(What::Name(package)) => Some(short(package)),
        _ => None,
    };
    let mut settings_scope = HashMap::new();
    if remember_source(into, file, &source, coverage, imports, declarations).is_err() {
        into.missed(file.path, MORE_PLACES);
    } else {
        let mut retained = 0;
        let mut settings = settings::read(&source, file, imports, &mut |found| {
            let size = size
                + found.symbol.len()
                + found.caller.as_ref().map_or(0, |caller| caller.len())
                + size_of_val(&*found.work)
                + package.as_ref().map_or(0, String::len);
            let next = retained + size + size_of::<String>();
            if !into.has_room(next + MAX_KEPT / 8) {
                return false;
            }
            retained = next;
            true
        });
        if !settings.limited {
            let already_read: HashSet<_> = found
                .iter()
                .filter(|item| item.symbol == "crypto/tls.Config" && !item.is_open)
                .map(|item| item.at)
                .collect();
            found.retain(|item| {
                item.symbol != "crypto/tls.Config"
                    || !(settings.unrelated.contains(&item.at)
                        || item.is_open && settings.checks.contains(&item.at))
            });
            settings
                .found
                .retain(|item| !already_read.contains(&item.at));
        }
        let conditions: Vec<_> = settings
            .conditional
            .into_iter()
            .map(|((condition, field), line)| (condition, field, line))
            .collect();
        if let Some(package) = package.as_ref() {
            let reserve = file.path.len() + size_of_val(conditions.as_slice());
            if conditions.is_empty()
                || into.has_room(retained + reserve + size_of::<String>() + MAX_KEPT / 8)
            {
                if !conditions.is_empty() && into.keep(reserve) {
                    if let Some(info) = into
                        .go
                        .sources
                        .get_mut(folder(file.path))
                        .and_then(|packages| packages.get_mut(package))
                    {
                        info.settings.push((file.path.to_owned(), conditions));
                    }
                }
                settings_scope = settings.package_values;
            } else {
                settings
                    .found
                    .retain(|item| !settings.package_values.contains_key(&item.at));
                into.missed(file.path, MORE_PLACES);
            }
        } else {
            settings
                .found
                .retain(|item| !settings.package_values.contains_key(&item.at));
        }
        if retained != 0 && into.has_room(retained + size_of::<String>()) {
            into.keep(retained);
            found.extend(settings.found);
        }
        for (reason, line) in settings.unread {
            into.missed(file.path, format!("{reason} at line {line}"));
        }
    }
    if found.iter().any(|found| found.is_open) {
        into.missed(file.path, MAYBE);
    }
    let is_vendored = file.path.split('/').any(|part| part == "vendor");
    for used in found.into_iter().filter(|found| !found.is_open) {
        into.go.uses.push(Pending {
            algorithm: used.algorithm,
            function: used.function,
            checks: used.checks,
            settings_scope: settings_scope
                .get(&used.at)
                .and_then(|&conditions| package.clone().map(|package| (package, conditions))),
            place: Occurrence {
                evidence: match is_vendored {
                    true => Evidence::DependencyCall,
                    false => Evidence::Source,
                },
                location: file.path.to_owned(),
                line: Some(used.line),
                symbol: used.symbol.into_owned(),
                caller: Some(used.caller.as_deref().unwrap_or("init").to_owned()),
                source: None,
            },
            is_main,
            work: used.work,
        });
    }
    Ok(())
}

fn remember_source(
    into: &mut Cryptography,
    file: &File,
    source: &Source<'_>,
    coverage: DigestCoverage,
    imports: u8,
    declarations: u8,
) -> Result<(), &'static str> {
    let Some(What::Name(package)) = source.what(1) else {
        if let Some(reason) = coverage.reason(false) {
            into.missed(file.path, reason);
        }
        return Ok(());
    };
    let package = short(package);
    let folder = folder(file.path);
    let known = into
        .go
        .sources
        .get(folder)
        .is_some_and(|group| group.contains_key(&package));
    let report = coverage.forwarded || coverage.reason(false).is_some();
    let reserve = if known {
        0
    } else {
        folder.len() + package.len() + size_of::<PackageFiles>()
    } + if report {
        file.path.len() + size_of::<DigestCoverage>()
    } else {
        0
    };
    if reserve != 0 && (!into.has_room(reserve + size_of::<String>()) || !into.keep(reserve)) {
        return Err(MORE_PLACES);
    }
    let files = into
        .go
        .sources
        .entry(folder.to_owned())
        .or_default()
        .entry(package)
        .or_default();
    files.count += 1;
    files.settings_imports |= imports;
    files.declarations |= declarations;
    if report {
        files.wrappers.push((file.path.to_owned(), coverage));
    }
    Ok(())
}

#[derive(Clone)]
struct Found {
    at: usize,
    algorithm: Algorithm,
    function: Option<&'static str>,
    checks: Checks,
    /// It isn't known, and only what it could be.
    is_open: bool,
    symbol: Cow<'static, str>,
    line: u32,
    caller: Option<Rc<str>>,
    work: WorkParameters,
}

type SignatureUse = (
    &'static str,
    Option<Algorithm>,
    Cow<'static, str>,
    Option<&'static str>,
);

/// A name of another package, and the first token behind it.
struct Reference<'a> {
    what: Known<'a>,
    behind: usize,
}

enum Known<'a> {
    Row(&'static Row),
    /// Something of a package that is one algorithm: its path, the name in it,
    /// and the algorithm.
    Package(&'a str, &'a str, &'static str),
}

impl Reference<'_> {
    fn row(&self) -> Option<&'static Row> {
        match self.what {
            Known::Row(row) => Some(row),
            Known::Package(..) => None,
        }
    }
}

impl<'a> Source<'a> {
    fn kernel(&self, into: &mut Cryptography, file: &File) -> Option<()> {
        const UNIX: &str = "golang.org/x/sys/unix";
        if !self.paths.contains(&UNIX) {
            return Some(());
        }
        file.budget.spend(self.tokens.len())?;
        let open = self.open.iter().any(|import| import.path == UNIX);
        let (mut uses, mut read, mut open_address) = (false, false, false);
        for (at, token) in self.tokens.iter().enumerate() {
            if !matches!(token.what, What::Name("Socket" | "SockaddrALG")) {
                continue;
            }
            let from_unix = match at.checked_sub(2).and_then(|index| self.what(index)) {
                Some(What::Name(package)) if self.is(at - 1, b'.') => self
                    .imports
                    .get(package)
                    .is_some_and(|import| import.path == UNIX),
                _ => open,
            };
            if !from_unix {
                continue;
            }
            if token.what == What::Name("Socket") {
                if self.is(at + 1, b'(') {
                    uses |= matches!(self.what(at + 2), Some(What::Number(number)) if value(number) == Some(i32::from(kernel::FAMILY)))
                        || matches!(self.what(at + 2), Some(What::Name(package)) if self.imports.get(package).is_some_and(|import| import.path == UNIX))
                            && self.is(at + 3, b'.')
                            && self.what(at + 4) == Some(What::Name("AF_ALG"))
                        || open && self.what(at + 2) == Some(What::Name("AF_ALG"));
                }
                continue;
            }
            uses = true;
            if !self.is(at + 1, b'{') {
                // A pointer to one is given what another place makes.
                let first = if at >= 2 && self.is(at - 1, b'.') {
                    at - 2
                } else {
                    at
                };
                open_address |= !first
                    .checked_sub(1)
                    .is_some_and(|before| self.is(before, b'*'));
                continue;
            }
            let (kind, name) = self.kernel_fields(at + 1, file)?;
            if let Some(kind) = kind.and_then(|text| kernel::class(text.as_bytes())) {
                kernel::source(into, file, name, Some(kind), token.line, "unix.SockaddrALG")
                    .ok()?;
            } else {
                into.missed(
                    file.path,
                    if kind.is_some() {
                        kernel::UNREAD
                    } else {
                        kernel::CHOSEN
                    },
                );
            }
            read = true;
        }
        if open_address || uses && !read {
            kernel::source_code::handled(into, file.path);
            into.missed(file.path, kernel::CHOSEN);
        }
        Some(())
    }

    fn kernel_fields(
        &self,
        open: usize,
        file: &File,
    ) -> Option<(Option<&'a str>, Option<&'a str>)> {
        let (mut kind, mut name) = (None, None);
        let first = open + 1;
        let (mut depth, mut start) = (0_usize, first);
        for at in first..self.tokens.len().min(first + 128) {
            file.budget.spend(4)?;
            match self.tokens[at].what {
                What::Sign(b'(' | b'[' | b'{') => depth += 1,
                What::Sign(b')' | b']' | b'}') if depth > 0 => depth -= 1,
                What::Sign(b',' | b'}') if depth == 0 => {
                    let field = &self.tokens[start..at];
                    if let [key, Token {
                        what: What::Sign(b':'),
                        ..
                    }, Token {
                        what: What::Text(text),
                        ..
                    }] = field
                    {
                        match key.what {
                            What::Name("Type") => kind = Some(*text),
                            What::Name("Name") => name = Some(*text),
                            _ => {}
                        }
                    }
                    if self.is(at, b'}') {
                        return Some((kind, name));
                    }
                    start = at + 1;
                }
                _ => {}
            }
        }
        Some((None, None))
    }

    fn what(&self, at: usize) -> Option<What<'a>> {
        self.tokens.get(at).map(|token| token.what)
    }

    fn is(&self, at: usize, sign: u8) -> bool {
        self.what(at) == Some(What::Sign(sign))
    }

    /// Reads the imports, and says whether the package is a program.
    fn header(&mut self) -> bool {
        let is_main =
            self.what(0) == Some(What::Name("package")) && self.what(1) == Some(What::Name("main"));
        let mut at = 2;
        loop {
            match self.what(at) {
                Some(What::Sign(b';')) => at += 1,
                Some(What::Name("import")) => {
                    at += 1;
                    let is_list = self.is(at, b'(');
                    at += usize::from(is_list);
                    loop {
                        let name = match self.what(at) {
                            Some(What::Name(name)) => {
                                at += 1;
                                Some(name)
                            }
                            Some(What::Sign(b'.')) => {
                                at += 1;
                                Some(".")
                            }
                            _ => None,
                        };
                        let Some(What::Text(path)) = self.what(at) else {
                            break;
                        };
                        at += 1;
                        self.paths.push(path);
                        let import = Import::new(path);
                        match name {
                            Some("_") => {}
                            Some(".")
                                if import.is_known()
                                    || import.path == "golang.org/x/sys/unix"
                                    || path.ends_with("/utls") =>
                            {
                                self.open.push(import)
                            }
                            Some(".") => {}
                            _ => {
                                let usual = usual_name(path);
                                self.imports.insert(name.unwrap_or(usual), import);
                                if name.is_none() && import.is_known() && usual.contains('-') {
                                    self.unnamed.push(import);
                                }
                            }
                        }
                        if !is_list {
                            break;
                        }
                        while self.is(at, b';') {
                            at += 1;
                        }
                    }
                    at += usize::from(is_list && self.is(at, b')'));
                }
                _ => break,
            }
        }
        // The same one many times says no more than once.
        for known in [&mut self.open, &mut self.unnamed] {
            known.sort_unstable_by_key(|import| import.path);
            known.dedup_by_key(|import| import.path);
        }
        is_main
    }

    fn methods(&mut self) {
        let paths: HashSet<&str> = self.paths.iter().copied().collect();
        for method in METHODS {
            let end = format!(").{method}");
            let packages = TABLE.iter().filter(|(path, _)| paths.contains(*path));
            let rows = packages.flat_map(|(_, names)| names.values());
            let mut rows = rows.filter(|row| row.symbol.ends_with(&end));
            // One of several sizes. Making the key says which.
            if let (Some(row), None) = (rows.next(), rows.next()) {
                self.methods.insert(method, row);
            }
        }
    }

    /// The number that is given to the name here, in `bits := 2048`. The inner
    /// `None` is for something else than a number.
    fn assignment(&self, at: usize) -> Option<Option<i32>> {
        // `x.size = 2048` is about something else.
        if at > 0 && self.is(at - 1, b'.') {
            return None;
        }
        let mut behind = at + 1;
        if self.what(behind) == Some(What::Name("int")) || self.is(behind, b':') {
            behind += 1;
        }
        if !self.is(behind, b'=') || self.is(behind + 1, b'=') {
            return None;
        }
        let (start, end) = (behind + 1, behind + 5);
        if let Some(number) = self
            .small_shift(start, end)
            .filter(|_| !self.continues(end))
        {
            return Some(Some(number));
        }
        Some(match self.what(start) {
            Some(What::Number(number)) if !self.continues(start + 1) => value(number),
            _ => None,
        })
    }

    fn continues(&self, at: usize) -> bool {
        matches!(
            self.what(at),
            Some(What::Sign(
                b'*' | b'+' | b'-' | b'/' | b'<' | b'>' | b'%' | b'|' | b'&' | b'^' | b'.'
            ))
        )
    }

    fn small_shift(&self, from: usize, to: usize) -> Option<i32> {
        if to != from + 4 || !self.is(from + 1, b'<') || !self.is(from + 2, b'<') {
            return None;
        }
        let (Some(What::Number(left)), Some(What::Number(right))) =
            (self.what(from), self.what(from + 3))
        else {
            return None;
        };
        let bits = u32::try_from(value(right)?).ok()?;
        i32::try_from(
            i64::from(value(left)?).checked_mul(
                1_i64
                    .checked_shl(bits)
                    .filter(|multiplier| *multiplier > 0)?,
            )?,
        )
        .ok()
    }

    /// Those that all of the file knows.
    fn numbers(&mut self) {
        let mut depth = 0_usize;
        // `const (` is at the top of the file too.
        let mut is_list = false;
        for at in 0..self.tokens.len() {
            match self.tokens[at].what {
                What::Sign(b'(' | b'[' | b'{') => {
                    is_list |=
                        depth == 0 && at > 0 && self.what(at - 1) == Some(What::Name("const"));
                    depth += 1;
                }
                What::Sign(b')' | b']' | b'}') => {
                    depth = depth.saturating_sub(1);
                    is_list &= depth > 0;
                }
                What::Name(name) if depth == 0 || is_list && depth == 1 => {
                    let is_const =
                        is_list || at > 0 && self.what(at - 1) == Some(What::Name("const"));
                    if let Some(number) = self.assignment(at).filter(|_| is_const) {
                        self.numbers.insert(name, number);
                    }
                }
                _ => {}
            }
        }
    }

    /// The name of a package's function, if one stands here that is known.
    fn reference(&self, at: usize) -> Option<Reference<'a>> {
        let Some(What::Name(name)) = self.what(at) else {
            return None;
        };
        if at > 0 && self.is(at - 1, b'.') {
            let row = self.methods.get(name).filter(|_| self.is(at + 1, b'('))?;
            // `box.ECDH(` of a package is a function and was seen before.
            let is_package = at > 1
                && matches!(self.what(at - 2), Some(What::Name(of)) if self.imports.contains_key(of));
            return (!is_package).then_some(Reference {
                what: Known::Row(row),
                behind: at + 1,
            });
        }
        if let (true, Some(What::Name(member))) = (self.is(at + 1, b'.'), self.what(at + 2)) {
            let row = |import: &Import| Some(Known::Row(import.names?.get(member)?));
            let what = match self.imports.get(name) {
                Some(import) => match import.algorithm {
                    Some(algorithm) => Known::Package(import.path, member, algorithm),
                    None => row(import)?,
                },
                None => self.unnamed.iter().find_map(row)?,
            };
            return Some(Reference {
                what,
                behind: at + 3,
            });
        }
        let row = |import: &Import| import.names?.get(name);
        Some(Reference {
            what: Known::Row(self.open.iter().find_map(row)?),
            behind: at + 1,
        })
    }

    /// What it costs to ask that about a token.
    fn price(&self, at: usize) -> usize {
        let length = match self.tokens[at].what {
            What::Name(name) => name.len(),
            _ => 0,
        };
        6 + length / 16 + (self.open.len() + self.unnamed.len()) * 2
    }

    /// Whether the number of a hash is used here, and not only one of several
    /// that could be, as in `case crypto.SHA1:`.
    fn is_used(&self, at: usize, behind: usize, in_call: bool) -> bool {
        let is_given = in_call && (self.is(behind, b',') || self.is(behind, b')'));
        let is_kept = at > 0
            && (self.is(at - 1, b'=') && !(at > 1 && self.is(at - 2, b'='))
                || self.what(at - 1) == Some(What::Name("return")));
        let is_made = self.is(behind, b'.')
            && matches!(self.what(behind + 1), Some(What::Name("New" | "HashFunc")));
        is_given || is_kept || is_made
    }

    /// Where the bracket that opens here ends, and where the commas in it are.
    fn arguments(&self, open: usize, file: &File) -> Option<Vec<(usize, usize)>> {
        let mut out = Vec::new();
        if !self.is(open, b'(') {
            return Some(out);
        }
        let (mut depth, mut start) = (0_usize, open + 1);
        for at in open..self.tokens.len() {
            file.budget.spend(1)?;
            match self.tokens[at].what {
                What::Sign(b'(' | b'[' | b'{') => depth += 1,
                What::Sign(b')' | b']' | b'}') => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        out.push((start, at));
                        break;
                    }
                }
                What::Sign(b',') if depth == 1 => {
                    out.push((start, at));
                    start = at + 1;
                }
                _ => {}
            }
        }
        Some(out)
    }

    /// The first of the known names between two places that fits. `None` when it
    /// is too much work.
    fn within<T>(
        &self,
        (from, to): (usize, usize),
        file: &File,
        fits: impl Fn(&'static Row) -> Option<T>,
    ) -> Option<Option<T>> {
        for at in from..to {
            file.budget.spend(self.price(at))?;
            let row = self.reference(at).and_then(|reference| reference.row());
            if let Some(found) = row.and_then(&fits) {
                return Some(Some(found));
            }
        }
        Some(None)
    }

    /// The number of an argument, in the function that starts at `start`.
    fn number(&self, (from, to): (usize, usize), start: usize) -> Option<i32> {
        if let Some(number) = self.small_shift(from, to) {
            return Some(number);
        }
        if to != from + 1 {
            return None;
        }
        let name = match self.what(from)? {
            What::Number(number) => return value(number),
            What::Name(name) => name,
            _ => return None,
        };
        let mut inside = (start..from).filter(|at| self.what(*at) == Some(What::Name(name)));
        let Some(first) = inside.next() else {
            return *self.numbers.get(name)?;
        };
        let number = self.assignment(first)??;
        // It could have become something else, or be another one of this name.
        let changes = |at: usize| {
            let step = matches!(self.what(at + 1), Some(What::Sign(sign)) if b"+-*/%&|^<>:,".contains(&sign));
            self.is(at + 1, b'=') || step
        };
        (!inside.any(changes)).then_some(number)
    }

    fn work(
        &self,
        symbol: &str,
        behind: usize,
        start: usize,
        file: &File,
    ) -> Option<WorkParameters> {
        let slots: &[(&str, usize)] = match symbol {
            "crypto/pbkdf2.Key" => &[("iterations", 3)],
            "golang.org/x/crypto/pbkdf2.Key" => &[("iterations", 2)],
            "golang.org/x/crypto/bcrypt.GenerateFromPassword" => &[("cost", 1)],
            "golang.org/x/crypto/scrypt.Key" => &[("n", 2), ("r", 3), ("p", 4)],
            "golang.org/x/crypto/argon2.Key" | "golang.org/x/crypto/argon2.IDKey" => {
                &[("passes", 2), ("memory-kib", 3), ("lanes", 4)]
            }
            _ => return Some(Box::default()),
        };
        let args = self.arguments(behind, file)?;
        file.budget
            .spend(behind.saturating_sub(start) * slots.len())?;
        Some(
            slots
                .iter()
                .map(|&(name, index)| {
                    let number = args.get(index).and_then(|arg| self.number(*arg, start));
                    (name, WorkValue::number(number.map(i64::from)))
                })
                .collect(),
        )
    }

    /// Every use of something known, as long as there is room for it.
    fn uses(
        &self,
        file: &File,
        room: &mut dyn FnMut(&Found) -> bool,
    ) -> Result<(Vec<Found>, DigestCoverage), &'static str> {
        let mut out = Vec::new();
        let has_hash_type = self.paths.contains(&"crypto");
        let mut methods = Vec::new();
        let mut method_limit = false;
        // Ciphers by the variable they are in, and all of the same function.
        let mut ciphers: HashMap<&str, &'static str> = HashMap::new();
        let mut of_function: Vec<&'static str> = Vec::new();
        // Modes of ciphers that are only known at the end of the function.
        let mut waiting: Vec<(usize, &'static str)> = Vec::new();
        // For each open bracket, whether it is that of a call.
        let mut brackets: Vec<bool> = Vec::new();
        // Where the settings of a connection with TLS begin, and how deep.
        let mut configs: Vec<(usize, usize)> = Vec::new();
        let mut signature_open = false;
        // Qualified uses alone cannot declare a binding of the package name.
        file.budget.spend(self.tokens.len()).ok_or(SPENT)?;
        let possible_shadow: HashSet<_> = self
            .tokens
            .iter()
            .enumerate()
            .filter_map(|(at, token)| {
                let What::Name(name) = token.what else {
                    return None;
                };
                (self.imports.contains_key(name)
                    && !(self.is(at + 1, b'.') && matches!(self.what(at + 2), Some(What::Name(_)))))
                .then_some(name)
            })
            .collect();
        let scopes = std::cell::OnceCell::new();
        let binding_open = std::cell::Cell::new(false);
        let binding = |at| {
            let What::Name(name) = self.what(at)? else {
                return None;
            };
            if self.imports.contains_key(name) && !possible_shadow.contains(name) {
                return Some(true);
            }
            let resolved = scopes
                .get_or_init(|| Flow::read(self, file))
                .as_ref()
                .and_then(|flow| flow.imported(at));
            binding_open.set(binding_open.get() || resolved.is_none());
            resolved
        };
        // How deep the items of lists of them are, and how many lists are in
        // each other from there on.
        let mut lists: Vec<(usize, usize)> = Vec::new();
        let (mut caller, mut start) = (None, 0);
        for at in 0..self.tokens.len() {
            file.budget.spend(self.price(at)).ok_or(SPENT)?;
            match self.tokens[at].what {
                What::Sign(b'(') => brackets.push(self.is_call(at)),
                What::Sign(sign @ (b'[' | b'{')) => {
                    if sign == b'{' {
                        // `{` or `"name": {` in a list of them.
                        let item = lists.last().filter(|(depth, _)| *depth == brackets.len());
                        let within = match self.is_config(at) {
                            true => Some(self.lists(at)),
                            false => item.map(|(_, lists)| lists - 1),
                        };
                        match within {
                            Some(0) => configs.push((at, brackets.len())),
                            Some(more) => lists.push((brackets.len() + 1, more)),
                            None => {}
                        }
                    }
                    brackets.push(false);
                }
                What::Sign(b')' | b']' | b'}') => {
                    brackets.pop();
                    configs.pop_if(|(_, depth)| *depth >= brackets.len());
                    lists.pop_if(|(depth, _)| *depth > brackets.len());
                }
                What::Name("InsecureSkipVerify") => {
                    let inside = configs
                        .last()
                        .filter(|(_, depth)| depth + 1 == brackets.len());
                    let inside = inside.map(|(from, _)| *from);
                    let is_off = self.is_unchecked(at, inside, start, file).ok_or(SPENT)?;
                    if let Some(is_certain) = is_off {
                        let found = Found {
                            at,
                            algorithm: tls(),
                            function: None,
                            checks: Checks::Off,
                            is_open: !is_certain,
                            symbol: "crypto/tls.Config".into(),
                            line: self.tokens[at].line,
                            caller: caller.clone(),
                            work: Box::default(),
                        };
                        if !room(&found) {
                            return Err(MORE_PLACES);
                        }
                        out.push(found);
                    }
                }
                What::Name(word @ ("func" | "var" | "const" | "type")) if brackets.is_empty() => {
                    // `var f = func() {` stays where it is.
                    let next = match word {
                        "func" => self.declared(at),
                        _ => None,
                    };
                    if word != "func" || next.is_some() {
                        settle(&mut out, &mut waiting, &of_function);
                        ciphers.clear();
                        of_function.clear();
                        (caller, start) = (next.map(Rc::from), at);
                    }
                }
                _ => {}
            }
            if let Some((scheme, digest, symbol, function)) =
                self.signature_at(at, file, &binding).ok_or(SPENT)?
            {
                for algorithm in [named(scheme), digest].into_iter().flatten() {
                    let found = Found {
                        at,
                        algorithm: algorithm.for_signature(),
                        function: function.filter(|_| algorithm.primitive == Some("signature")),
                        checks: Checks::Unseen,
                        is_open: false,
                        symbol: symbol.clone(),
                        line: self.tokens[at].line,
                        caller: caller.clone(),
                        work: Box::default(),
                    };
                    if !room(&found) {
                        return Err(MORE_PLACES);
                    }
                    out.push(found);
                }
                signature_open |= function.is_some() && digest.is_none();
                continue;
            }
            if brackets.last() == Some(&true)
                && self.qualified(at, "crypto/x509").is_some_and(|member| {
                    matches!(
                        member,
                        "MD5WithRSA" | "SHA1WithRSA" | "DSAWithSHA1" | "ECDSAWithSHA1"
                    )
                })
            {
                signature_open = true;
            }
            if has_hash_type
                && self.is(at + 1, b'.')
                && self.what(at + 2) == Some(What::Name("New"))
                && self.is(at + 3, b'(')
            {
                if methods.len() == 128 << 10 {
                    method_limit = true;
                } else {
                    methods.push((at, caller.clone()));
                }
            }
            let Some(reference) = self.reference(at) else {
                continue;
            };
            if !(at > 0 && self.is(at - 1, b'.')) && binding(at) != Some(true) {
                continue;
            }
            let behind = reference.behind;
            let (algorithm, function, symbol): (_, _, Cow<'static, str>) = match reference.what {
                Known::Package(path, member, algorithm) if self.is(behind, b'(') => {
                    let algorithm = named(algorithm).expect("the table names known algorithms");
                    (
                        algorithm,
                        None,
                        short(&format!("{path}.{}", short(member))).into(),
                    )
                }
                Known::Package(..) => continue,
                Known::Row(row) => {
                    if let Some(name) = row.cipher {
                        of_function.push(name);
                        if let Some(variable) = self.assigned(at) {
                            ciphers.insert(variable, name);
                        }
                    }
                    let in_call = brackets.last() == Some(&true);
                    if row.is_number && !self.is_used(at, behind, in_call) {
                        continue;
                    }
                    let used = self.used(row, behind, start, file, &ciphers).ok_or(SPENT)?;
                    let Some((algorithm, function)) = used else {
                        continue;
                    };
                    if let (Some((mode, _)), true) = (row.mode, algorithm == unknown(row)) {
                        waiting.push((out.len(), mode));
                    }
                    (algorithm, function, row.symbol.into())
                }
            };
            let work = self.work(&symbol, behind, start, file).ok_or(SPENT)?;
            let found = Found {
                at,
                algorithm,
                function,
                checks: Checks::Unseen,
                is_open: false,
                symbol,
                line: self.tokens[at].line,
                caller: caller.clone(),
                work,
            };
            if !room(&found) {
                return Err(MORE_PLACES);
            }
            out.push(found);
        }
        settle(&mut out, &mut waiting, &of_function);
        let mut coverage = if method_limit {
            DigestCoverage {
                limited: true,
                ..DigestCoverage::default()
            }
        } else {
            self.follow_digests(file, &mut out, methods, room)
        };
        coverage.chosen |= signature_open;
        coverage.limited |= binding_open.get();
        Ok((out, coverage))
    }

    fn qualified(&self, at: usize, path: &str) -> Option<&'a str> {
        if at > 0 && self.is(at - 1, b'.') {
            return None;
        }
        let What::Name(alias) = self.what(at)? else {
            return None;
        };
        if self.imports.get(alias)?.path != path || !self.is(at + 1, b'.') {
            return None;
        }
        match self.what(at + 2)? {
            What::Name(member) => Some(member),
            _ => None,
        }
    }

    fn signature_at(
        &self,
        at: usize,
        file: &File,
        binding: &impl Fn(usize) -> Option<bool>,
    ) -> Option<Option<SignatureUse>> {
        if self.is(at + 3, b'(') {
            if let Some(method) = self.qualified(at, "crypto/rsa") {
                let (scheme, index, function) = match method {
                    "SignPKCS1v15" => ("RSASSA-PKCS1", 2, "sign"),
                    "VerifyPKCS1v15" => ("RSASSA-PKCS1", 1, "verify"),
                    "SignPSS" => ("RSASSA-PSS", 2, "sign"),
                    "VerifyPSS" => ("RSASSA-PSS", 1, "verify"),
                    _ => return Some(None),
                };
                if binding(at) != Some(true) {
                    return Some(None);
                }
                let args = self.arguments(at + 3, file)?;
                let digest = args.get(index).and_then(|&(from, to)| {
                    if to != from + 3 || binding(from) != Some(true) {
                        return None;
                    }
                    let member = self.qualified(from, "crypto")?;
                    HASHES.iter().find_map(|(symbol, digest)| {
                        (symbol.strip_prefix("crypto.") == Some(member))
                            .then(|| hash(digest))
                            .flatten()
                    })
                });
                return Some(Some((
                    scheme,
                    digest,
                    format!("crypto/rsa.{method}").into(),
                    Some(function),
                )));
            }
        }
        Some(None)
    }

    fn follow_digests(
        &self,
        file: &File,
        found: &mut Vec<Found>,
        methods: Vec<(usize, Option<Rc<str>>)>,
        room: &mut dyn FnMut(&Found) -> bool,
    ) -> DigestCoverage {
        let mut coverage = DigestCoverage::default();
        if methods.is_empty()
            && !found
                .iter()
                .any(|used| digest_argument(&used.symbol).is_some())
        {
            return coverage;
        }
        let Some(mut flow) = Flow::read(self, file) else {
            coverage.limited = true;
            return coverage;
        };
        let mut extra = Vec::new();
        let mut changes = Vec::new();
        for (place, used) in found.iter().enumerate() {
            let Some(argument) = digest_argument(&used.symbol) else {
                continue;
            };
            match flow.imported(used.at) {
                Some(false) => {
                    changes.push((place, None));
                    continue;
                }
                Some(true) => {}
                None => {
                    coverage.limited = true;
                    break;
                }
            }
            let Some(reference) = self.reference(used.at) else {
                continue;
            };
            let Some(digests) = flow.digests(reference.behind, argument) else {
                coverage.limited = true;
                break;
            };
            let open = digests.open || digests.known.is_empty();
            coverage.chosen |= open;
            coverage.forwarded |= digests.forwarded;
            let Known::Row(row) = reference.what else {
                continue;
            };
            let Some((name, _)) = row.function else {
                continue;
            };
            let base = named(name).expect("the table names known algorithms");
            let mut algorithms = digests.known.into_iter().map(|digest| {
                if base.name == "HMAC" {
                    hmac(digest).unwrap_or_else(|| base.with(Some(digest)))
                } else {
                    base.with(Some(digest))
                }
            });
            if !open {
                if let Some(first) = algorithms.next() {
                    changes.push((place, Some(first)));
                }
            }
            for algorithm in algorithms {
                if !open || algorithm != used.algorithm {
                    let candidate = Found {
                        algorithm,
                        ..used.clone()
                    };
                    if !room(&candidate) {
                        coverage.limited = true;
                        break;
                    }
                    extra.push(candidate);
                }
            }
            if coverage.limited {
                break;
            }
        }
        if !coverage.limited {
            for (at, caller) in methods {
                match flow.hash_new(at) {
                    Some(Some(digests)) => {
                        coverage.chosen |= digests.open || digests.known.is_empty();
                        coverage.forwarded |= digests.forwarded;
                        for digest in digests.known {
                            let candidate = Found {
                                at,
                                algorithm: hash(digest).expect("the table names known digests"),
                                function: None,
                                checks: Checks::Unseen,
                                is_open: false,
                                symbol: "crypto.Hash.New".into(),
                                line: self.tokens[at].line,
                                caller: caller.clone(),
                                work: WorkParameters::default(),
                            };
                            if !room(&candidate) {
                                coverage.limited = true;
                                break;
                            }
                            extra.push(candidate);
                        }
                        if coverage.limited {
                            break;
                        }
                    }
                    Some(None) => {}
                    None => {
                        coverage.limited = true;
                        break;
                    }
                }
            }
        }
        if !coverage.limited {
            for (place, algorithm) in changes {
                if let Some(algorithm) = algorithm {
                    found[place].algorithm = algorithm;
                } else {
                    found[place].at = usize::MAX;
                }
            }
            found.retain(|used| used.at != usize::MAX);
            found.extend(extra);
        }
        coverage
    }

    /// See which names stand for `tls.Config`: `type C = tls.Config`, `type C tls.Config`.
    fn configs(&mut self) {
        self.has_tls = self.paths.contains(&"crypto/tls");
        for at in 1..self.tokens.len() {
            if self.what(at) != Some(What::Name("Config")) || !self.names_config(at + 1) {
                continue;
            }
            let from = if self.is(at - 1, b'.') { at - 2 } else { at };
            let is_same = from > 0 && self.is(from - 1, b'=');
            let name = from.checked_sub(1 + usize::from(is_same));
            if let Some(What::Name(name)) = name.and_then(|name| self.what(name)) {
                self.configs.insert(name);
            }
        }
    }

    /// Whether the settings of a connection begin with the bracket here.
    fn is_config(&self, at: usize) -> bool {
        self.names_config(at) || {
            let is_own = at < 2 || !self.is(at - 2, b'.');
            let name = at.checked_sub(1).and_then(|name| self.what(name));
            matches!(name, Some(What::Name(name)) if is_own && self.configs.contains(name))
        }
    }

    /// How many lists and maps they are in that begin with the bracket here: one
    /// in `[]*tls.Config{{…}}`, two in `map[string][]tls.Config{"a": {{…}}}`.
    fn lists(&self, at: usize) -> usize {
        let mut from = at.saturating_sub(1);
        if from > 1 && self.is(from - 1, b'.') {
            from -= 2;
        }
        let (mut lists, mut depth) = (0, 0_usize);
        for at in (0..from).rev().take(MAX_TYPE) {
            match self.what(at) {
                Some(What::Sign(b']')) => {
                    lists += usize::from(depth == 0);
                    depth += 1;
                }
                Some(What::Sign(b'[')) if depth > 0 => depth -= 1,
                Some(What::Sign(b'*') | What::Name("map")) => {}
                _ if depth > 0 => {}
                _ => break,
            }
        }
        lists
    }

    /// Whether what is before this place is `tls.Config`.
    fn names_config(&self, at: usize) -> bool {
        let [Some(of), Some(dot), Some(name)] = [3, 2, 1].map(|back| at.checked_sub(back)) else {
            return false;
        };
        let is_tls =
            |import: &&Import| import.path == "crypto/tls" || import.path.ends_with("/utls");
        self.what(name) == Some(What::Name("Config"))
            && match self.what(of) {
                Some(What::Name(of)) if self.is(dot, b'.') => {
                    self.imports.get(of).filter(is_tls).is_some()
                }
                _ => !self.is(dot, b'.') && self.open.iter().any(|import| is_tls(&import)),
            }
    }

    /// Whether the check of certificates is turned off here, and if that is
    /// certain. `inside` is where the settings around this begin. The outer
    /// `None` is for too much work.
    fn is_unchecked(
        &self,
        at: usize,
        inside: Option<usize>,
        start: usize,
        file: &File,
    ) -> Option<Option<bool>> {
        let behind = match inside {
            Some(_) if self.is(at + 1, b':') => at + 2,
            // `config.InsecureSkipVerify = true`, where only the name says what
            // `config` is.
            _ if at > 1
                && self.is(at - 1, b'.')
                && self.is(at + 1, b'=')
                && !self.is(at + 2, b'=')
                && (self.has_tls
                    || matches!(
                        self.what(at - 2),
                        Some(What::Name("TLSClientConfig" | "TLSConfig"))
                    )) =>
            {
                at + 2
            }
            _ => return Some(None),
        };
        let line = |at: usize| self.tokens.get(at).map(|token| token.line);
        let is_end = matches!(
            self.what(behind + 1),
            None | Some(What::Sign(b',' | b'}' | b';'))
        ) || line(behind) != line(behind + 1);
        let is_certain = match self.what(behind) {
            Some(What::Name("false")) if is_end => return Some(None),
            Some(What::Name("true")) => is_end,
            _ => false,
        };
        Some(Some(
            !self.has_own_check(inside.unwrap_or(start), file)? && is_certain,
        ))
    }

    /// A connection can check certificates with its own function.
    fn has_own_check(&self, start: usize, file: &File) -> Option<bool> {
        let (mut depth, mut has_own) = (0_usize, false);
        for at in start..self.tokens.len() {
            file.budget.spend(1)?;
            match self.tokens[at].what {
                What::Sign(b'{') => depth += 1,
                What::Sign(b'}') if depth <= 1 => break,
                What::Sign(b'}') => depth -= 1,
                _ => {
                    has_own |= matches!(
                        self.what(at),
                        Some(What::Name("VerifyConnection" | "VerifyPeerCertificate"))
                    );
                }
            }
        }
        Some(has_own)
    }

    /// Whether the bracket here has what a function is given.
    fn is_call(&self, at: usize) -> bool {
        match at.checked_sub(1).and_then(|before| self.what(before)) {
            Some(What::Name(name)) => !matches!(
                name,
                "func" | "if" | "for" | "switch" | "return" | "const" | "var"
            ),
            Some(What::Sign(b')' | b']')) => true,
            _ => false,
        }
    }

    /// What a use of something in the tables is. The outer `None` is for too
    /// much work.
    fn used(
        &self,
        row: &'static Row,
        behind: usize,
        start: usize,
        file: &File,
        ciphers: &HashMap<&str, &'static str>,
    ) -> Option<Option<(Algorithm, Option<&'static str>)>> {
        if let Some((name, function)) = row.function {
            let arguments = self.arguments(behind, file)?;
            let algorithm = named(name).expect("the table names known algorithms");
            let parameter = match row.symbol {
                "crypto/rsa.GenerateKey" => {
                    file.budget.spend(behind - start)?;
                    let bits = arguments.get(1).and_then(|bits| self.number(*bits, start));
                    bits.filter(|bits| *bits >= 512).and_then(size)
                }
                "crypto/ecdsa.GenerateKey" => match arguments.first() {
                    Some(on) => self.within(*on, file, |row| row.curve)?,
                    None => None,
                },
                _ if matches!(name, "HMAC" | "HKDF" | "PBKDF2") => {
                    let mut digest = None;
                    for part in arguments {
                        digest = self.within(part, file, |row| {
                            let (name, _) = row.function?;
                            hash(name).map(|_| name)
                        })?;
                        if digest.is_some() {
                            break;
                        }
                    }
                    digest
                }
                _ => None,
            };
            let own = parameter.filter(|_| name == "HMAC").and_then(hmac);
            return Some(Some((
                own.unwrap_or_else(|| algorithm.with(parameter)),
                function,
            )));
        }
        if let Some((mode, function)) = row.mode {
            let cipher = match self.arguments(behind, file)?.first() {
                None => None,
                Some(part) => {
                    let variable = match self.what(part.0) {
                        Some(What::Name(name)) if part.1 == part.0 + 1 => ciphers.get(name),
                        _ => None,
                    };
                    match variable {
                        Some(cipher) => Some(*cipher),
                        None => self.within(*part, file, |row| row.cipher)?,
                    }
                }
            };
            let known = match cipher {
                Some(cipher) => named(cipher).expect("it has a row").in_mode(mode),
                None => unknown(row),
            };
            return Some(Some((known, function)));
        }
        if let Some(on) = row.curve.filter(|_| row.symbol.starts_with("crypto/ecdh.")) {
            let algorithm = match curve(on) {
                Some(on) => named("ECDH").map(|ecdh| ecdh.with(Some(on))),
                None => named(on),
            };
            return Some(Some((algorithm.expect("known curves"), None)));
        }
        Some(row.protocol.map(|protocol| (protocol(), None)))
    }

    /// The function that is declared here, as the compiler calls it, without
    /// its package: `Login`, `(*Server).Login`.
    fn declared(&self, at: usize) -> Option<String> {
        match (self.what(at + 1)?, self.what(at + 2)?) {
            (What::Name(name), What::Sign(b'(' | b'[')) => Some(short(name)),
            (What::Sign(b'('), _) => {
                let mut names = Vec::new();
                let (mut end, mut is_pointer, mut depth) = (at + 2, false, 0_usize);
                loop {
                    match self.what(end)? {
                        What::Sign(b')') if depth == 0 => break,
                        What::Sign(b'*') => is_pointer = true,
                        What::Sign(b'[') => depth += 1,
                        What::Sign(b']') => depth = depth.saturating_sub(1),
                        What::Name(name) if depth == 0 => names.push(name),
                        _ => {}
                    }
                    end += 1;
                    if end > at + 64 {
                        return None;
                    }
                }
                let of = names.last()?;
                let What::Name(name) = self.what(end + 1)? else {
                    return None;
                };
                let (of, name) = (short(of), short(name));
                Some(match is_pointer {
                    true => format!("(*{of}).{name}"),
                    false => format!("{of}.{name}"),
                })
            }
            _ => None,
        }
    }

    /// The variable in `block, err := aes.NewCipher(key)`, for where `aes` is.
    fn assigned(&self, at: usize) -> Option<&'a str> {
        let mut at = at.checked_sub(1).filter(|at| self.is(*at, b'='))?;
        at = at.checked_sub(1)?;
        if self.is(at, b':') {
            at = at.checked_sub(1)?;
        }
        while at >= 2 && self.is(at - 1, b',') {
            at -= 2;
        }
        match self.what(at)? {
            What::Name(name) => Some(name),
            _ => None,
        }
    }
}

/// The modes of a function where only one cipher is made are that cipher's.
fn settle(out: &mut [Found], waiting: &mut Vec<(usize, &'static str)>, ciphers: &[&'static str]) {
    let only = ciphers
        .first()
        .filter(|first| ciphers.iter().all(|other| other == *first));
    for (index, mode) in waiting.drain(..) {
        if let Some(cipher) = only.and_then(|only| named(only)) {
            out[index].algorithm = cipher.in_mode(mode);
        }
    }
}

/// A mode of a cipher that nothing says.
fn unknown(row: &Row) -> Algorithm {
    let cipher = named("Unknown cipher").expect("it has a row");
    row.mode.map_or(cipher, |(mode, _)| cipher.in_mode(mode))
}

fn zero_signature(token: Option<What<'_>>) -> bool {
    matches!(token, Some(What::Number(number)) if value(number) == Some(0))
}

fn value(number: &str) -> Option<i32> {
    let plain = number.replace('_', "");
    match plain.strip_prefix("0x").or(plain.strip_prefix("0X")) {
        Some(hex) => i32::from_str_radix(hex, 16).ok(),
        None => plain.parse().ok(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_hash_is_a_known_one() {
        for (symbol, name) in HASHES {
            assert!(hash(name).is_some(), "{symbol}: {name}");
        }
    }
}
