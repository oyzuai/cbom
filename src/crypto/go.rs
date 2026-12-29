//! Go programs. Each one carries the names of its functions for stack traces,
//! also when it was stripped, and the linker drops what can't be reached. A
//! name that is there is code the program can run.

mod program;
mod source;
mod table;

use super::{
    algorithms::{curve, hash, hmac, named, size, ssh, tls, Algorithm},
    checks::{Checks, MAYBE},
    knowledge::{
        key_exchange::{self, BuildSettings, Library},
        list, text,
    },
    name, native, Cryptography, Evidence, File, Occurrence,
};
use aho_corasick::AhoCorasick;
use object::{Object, ObjectSection, ObjectSegment};
use program::{GroupChoices, Program, Use};
pub(super) use source::{finish, module, read as source, Later};
use std::{
    collections::{hash_map::Entry, BTreeMap, BTreeSet, HashMap},
    sync::LazyLock,
};
use table::{
    Release, Unchecked, CIPHERS, CURVES, FUNCTIONS, MODES, NOTHING, ONLY_CALLED, PACKAGES,
    REGISTERED, SSH, TLS,
};

/// In every Go program, so without it the names were taken out.
const NAMES: &str = "runtime.main";
/// Before the version and the list of modules.
static BUILD: [u8; 14] = crate::turned(b"\xff Go buildinf:");

/// Everything that is looked for, in this order.
static WANTED: LazyLock<Vec<&'static str>> = LazyLock::new(|| {
    let functions = FUNCTIONS.iter().map(|(function, ..)| *function);
    let modes = MODES.iter().map(|(function, ..)| *function);
    let curves = CURVES.iter().map(|(function, _)| *function);
    functions
        .chain(modes)
        .chain(curves)
        .chain(TLS.iter().copied())
        .chain(SSH.iter().copied())
        .chain([NAMES])
        .collect()
});
static SEARCH: LazyLock<AhoCorasick> =
    LazyLock::new(|| AhoCorasick::new(WANTED.iter()).expect("the names are fixed and few"));
static BUILD_INFO: LazyLock<AhoCorasick> = LazyLock::new(|| {
    AhoCorasick::new([crate::mark(&BUILD)]).expect("one fixed build information mark")
});

pub(super) fn is_program(bytes: &[u8]) -> bool {
    crate::contains(bytes, &crate::mark(&BUILD))
}

/// What the program says about its own build.
struct Build<'a> {
    release: Option<Release>,
    version: &'a str,
    /// The path of the project's own module.
    module: Option<&'a str>,
    /// Settings that change the defaults of the standard library.
    debug: &'a str,
    modules: &'a str,
}

impl<'a> Build<'a> {
    fn read(file: &File<'a>) -> Self {
        Self::texts(file).unwrap_or(Self {
            release: None,
            version: "",
            module: None,
            debug: "",
            modules: "",
        })
    }

    fn texts(file: &File<'a>) -> Option<Self> {
        if !native::is_fat(file.bytes) {
            return Self::of_program(file);
        }
        // Go builds each of them by itself, usually from the same source.
        let mut parts = native::processors(file.bytes)?.into_iter();
        parts.find_map(|bytes| Self::of_program(&File { bytes, ..*file }))
    }

    /// Build information lives in a named section or in mapped program data.
    fn of_program(file: &File<'a>) -> Option<Self> {
        let object = object::File::parse(file.bytes).ok()?;
        let section = object
            .section_by_name(".go.buildinfo")
            .or_else(|| object.section_by_name("__go_buildinfo"))
            .or_else(|| {
                (object.format() == object::BinaryFormat::Pe)
                    .then(|| object.section_by_name(".data"))
                    .flatten()
            });
        if let Some(info) = section
            .and_then(|section| section.data().ok())
            .and_then(|data| Self::find_info(file, &object, data))
        {
            return Some(info);
        }
        object
            .segments()
            .find_map(|segment| Self::find_info(file, &object, segment.data().ok()?))
    }

    fn find_info(file: &File<'a>, object: &object::File<'a>, data: &'a [u8]) -> Option<Self> {
        file.budget.spend(data.len())?;
        for found in BUILD_INFO.find_iter(data) {
            file.budget.spend(64)?;
            if found.start() % 16 != 0 {
                continue;
            }
            if let Some(info) = Self::info(file, object, &data[found.start()..]) {
                return Some(info);
            }
        }
        None
    }

    fn info(file: &File<'a>, object: &object::File<'a>, info: &'a [u8]) -> Option<Self> {
        let flags = *info.get(15)?;
        let (version, modules) = if flags & 2 != 0 {
            let mut rest = info.get(32..)?;
            let mut text = || {
                let mut length = 0_usize;
                for shift in (0..28).step_by(7) {
                    let (byte, after) = rest.split_first()?;
                    rest = after;
                    length |= usize::from(byte & 0x7f) << shift;
                    if byte & 0x80 == 0 {
                        let (text, after) = rest.split_at_checked(length)?;
                        rest = after;
                        file.budget.spend(length)?;
                        return Some(text);
                    }
                }
                None
            };
            (text()?, text())
        } else {
            // Earlier linkers wrote virtual pointers to two Go string headers.
            let width = usize::from(*info.get(14)?);
            if !matches!(width, 4 | 8) {
                return None;
            }
            let pointer = |bytes: &[u8]| {
                let mut word = [0_u8; 8];
                let bytes = bytes.get(..width)?;
                Some(if flags & 1 == 0 {
                    word[..width].copy_from_slice(bytes);
                    u64::from_le_bytes(word)
                } else {
                    word[8 - width..].copy_from_slice(bytes);
                    u64::from_be_bytes(word)
                })
            };
            let at = |address, size| {
                object
                    .segments()
                    .take(64)
                    .find_map(|segment| segment.data_range(address, size).ok().flatten())
            };
            let text = |header| {
                let header = at(header, 2 * width as u64)?;
                let length = pointer(&header[width..])?;
                if length == 0 {
                    return Some(&[][..]);
                }
                file.budget.spend(usize::try_from(length).ok()?)?;
                at(pointer(header)?, length)
            };
            (
                text(pointer(info.get(16..)?)?)?,
                pointer(info.get(16 + width..)?).and_then(text),
            )
        };
        let version = std::str::from_utf8(version).ok()?;
        let release = Release::read(version)?;
        let modules = modules.and_then(|bytes| {
            let end = bytes.len().checked_sub(16)?;
            let contents = bytes.get(16..end)?.strip_suffix(b"\n")?;
            std::str::from_utf8(contents).ok()
        });
        let modules = modules.unwrap_or_default();
        let line = |key: &str| modules.lines().find_map(|line| line.strip_prefix(key));
        Some(Self {
            release: Some(release),
            version: version.strip_prefix("go").unwrap_or(version),
            module: line("mod\t").and_then(|rest| rest.split('\t').next()),
            debug: line("build\tDefaultGODEBUG=").unwrap_or_default(),
            modules,
        })
    }

    fn module_version(&self, module: &str) -> Option<&str> {
        let mut lines = self.modules.lines().peekable();
        let mut found = None;
        while let Some(line) = lines.next() {
            let Some(line) = line.strip_prefix("dep\t") else {
                continue;
            };
            let mut fields = line.split('\t');
            if fields.next()? != module {
                continue;
            }
            if found.is_some() || lines.peek().is_some_and(|line| line.starts_with("=>\t")) {
                return None;
            }
            found = fields.next().filter(|version| version.starts_with('v'));
        }
        found
    }

    fn tls_settings(&self) -> BTreeMap<&str, &str> {
        self.debug
            .split(',')
            .filter_map(|setting| {
                let key = setting.split_once('=')?.0;
                matches!(
                    key,
                    "tlsmlkem"
                        | "tlssecpmlkem"
                        | "tlsdemote256ecc"
                        | "tlskex"
                        | "tlskyber"
                        | "fips140"
                )
                .then_some((key, setting))
            })
            .collect()
    }

    fn groups(&self, settings: &BTreeMap<&str, &str>) -> Option<Vec<&'static str>> {
        let row = key_exchange::known("crypto/tls", self.version)?;
        let mut groups: Vec<_> = list(&row["groups"]).map(text).collect();
        let minor = self.release?.minor;
        let mut demote = true;
        for setting in settings.values().copied() {
            match setting {
                "tlsmlkem=0" => groups.retain(|group| !group.contains("MLKEM")),
                "tlssecpmlkem=0" => {
                    groups.retain(|group| !(group.starts_with("SecP") && group.contains("MLKEM")))
                }
                "tlskyber=0" => groups.retain(|group| *group != "X25519Kyber768Draft00"),
                "tlskex=no256ecc" if row["kex-policy"] == true => {
                    groups.retain(|group| !matches!(*group, "X25519" | "P-256"))
                }
                "tlskex=pq" if row["kex-policy"] == true => {
                    groups.retain(|group| group.contains("MLKEM"))
                }
                "fips140=on" | "fips140=only" if minor >= 24 => {
                    let allowed = row["fips-groups"].as_array()?;
                    groups
                        .retain(|group| allowed.iter().map(text).any(|allowed| allowed == *group));
                }
                "tlsdemote256ecc=0" => demote = false,
                "tlskex=all" | "fips140=on" | "fips140=only" | "fips140=off" | "fips140=debug"
                | "tlsmlkem=1" | "tlssecpmlkem=1" | "tlskyber=1" | "tlsdemote256ecc=1" => {}
                _ => return None,
            }
        }
        if !demote {
            let classical = ["X25519", "P-256", "P-384", "P-521"];
            groups.sort_by_key(|group| {
                classical
                    .iter()
                    .position(|entry| entry == group)
                    .map_or(0, |at| at + 1)
            });
        }
        Some(groups)
    }

    /// Whose code a function is.
    fn whose(&self, function: &str) -> Whose {
        let package = package(function);
        let own = self.module.is_some_and(|module| {
            let rest = package.strip_prefix(module);
            rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        });
        if own || package == "main" {
            Whose::Own
        } else if package
            .split('/')
            .next()
            .is_some_and(|first| first.contains('.'))
        {
            Whose::Dependency
        } else {
            Whose::Standard
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Whose {
    Own,
    Dependency,
    Standard,
}

/// `github.com/a/b` of `github.com/a/b.(*Type).Method[...]`. A method that is
/// there because a type is part of another has a second path behind its first.
fn package(function: &str) -> &str {
    // What the compiler makes for a type is part of the type's package.
    let function = ["type:.eq.", "type:.hash.", "go:"]
        .iter()
        .find_map(|start| function.strip_prefix(start))
        .unwrap_or(function);
    // The types it is made for have packages of their own.
    let function = function.split('[').next().unwrap_or(function);
    let mut end = 0;
    for (index, part) in function.split('/').enumerate() {
        // Only the name of the host may have a dot and go on.
        let host = index == 0 && function.len() > part.len() && !part.starts_with("main.");
        match part.find(['.', '(']) {
            Some(dot) if !host => return &function[..end + dot],
            _ => end += part.len() + 1,
        }
    }
    function
}

/// Whether a function only runs to set up its package.
fn sets_up(function: &str) -> bool {
    let package = package(function);
    let Some(rest) = function.strip_prefix(package) else {
        return false;
    };
    let rest = rest.trim_start_matches('.');
    rest == "init" || rest.starts_with("init.") || rest.starts_with("map.init")
}

fn presence(bytes: &[u8]) -> Vec<bool> {
    let mut present = vec![false; WANTED.len()];
    for found in SEARCH.find_overlapping_iter(bytes) {
        // Only the whole name counts: `aes.NewCipher`, not `aes.NewCipherX`.
        // The standard library keeps its own copy of x/crypto in `vendor/`.
        let before = &bytes[..found.start()];
        let whole = before.last() == Some(&0) || before.ends_with(b"\0vendor/");
        // One that takes types has them behind its name.
        if whole && matches!(bytes.get(found.end()), Some(&(0 | b'['))) {
            present[found.pattern().as_usize()] = true;
        }
    }
    present
}

pub(super) fn read(into: &mut Cryptography, file: &File) -> Result<(), &'static str> {
    let present = presence(file.bytes);
    if present.last() != Some(&true) {
        return Err("the names of its Go functions were taken out");
    }
    let build = Build::read(file);
    super::libraries::go_build(into, file, build.modules);
    match build.release.map(|release| (release, release.unchecked())) {
        None => into.missed(
            file.path,
            "doesn't say which Go built it, so its names may have been changed",
        ),
        Some((release, Some(Unchecked::Line(known)))) => into.missed(
            file.path,
            format!("was built with {release}, and only {known} and older were checked"),
        ),
        Some((release, Some(Unchecked::Patch(known)))) => into.note(
            file.path,
            format!(
                "was built with {release}, and of that line only {known} and older were checked"
            ),
        ),
        Some((_, None)) => {}
    }
    let program = Program::read(file.bytes, file.budget);
    let mut callers: HashMap<usize, Vec<Use>> = HashMap::new();
    let mut in_data = vec![true; WANTED.len()];
    if let Some(program) = &program {
        let uses = program.uses(&WANTED);
        in_data = uses.in_data;
        for used in uses.uses {
            let own = package(WANTED[used.wanted]) == package(used.caller);
            if !own && !(sets_up(used.caller) && REGISTERED.contains(&WANTED[used.wanted])) {
                callers.entry(used.wanted).or_default().push(used);
            }
        }
        packages(into, file, program, &build);
        if program
            .functions()
            .any(|name| name == "x_cgo_init" || name.starts_with("_cgo_"))
        {
            into.missed(file.path, "the C code linked into it is not read yet");
        }
    } else {
        into.missed(file.path, "which of its code uses what could not be told");
    }
    let seen = Seen {
        file,
        build: &build,
        present: &present,
        callers: &callers,
        in_data: &in_data,
        traced: program.is_some(),
        program: program.as_ref(),
        curves: Near::new(&callers, &CURVES),
        ciphers: Near::new(&callers, &CIPHERS),
        digests: digests(&callers),
    };
    seen.functions(into);
    seen.modes(into);
    seen.protocols(into);
    if let Some(program) = program
        .as_ref()
        .filter(|_| present[FUNCTIONS.len() + MODES.len() + CURVES.len()])
    {
        for (used, is_certain) in program.unchecked() {
            let evidence = match build.whose(used.caller) {
                Whose::Own => Evidence::OwnCall,
                Whose::Dependency => Evidence::DependencyCall,
                Whose::Standard => continue,
            };
            if !is_certain {
                into.missed(file.path, MAYBE);
                continue;
            }
            let mut place = seen.place(evidence, "crypto/tls.Config", Some(used.caller));
            let source = used.source;
            place.source = source.map(|(file, line)| format!("{}:{line}", name(file)));
            into.found_checked(Checks::Off, place);
        }
    }
    Ok(())
}

/// What was learned about each wanted function.
struct Seen<'a, 'b> {
    file: &'a File<'a>,
    build: &'a Build<'b>,
    present: &'a [bool],
    callers: &'a HashMap<usize, Vec<Use<'b>>>,
    in_data: &'a [bool],
    traced: bool,
    program: Option<&'a Program<'b>>,
    curves: Near<'b>,
    ciphers: Near<'b>,
    digests: HashMap<Line<'b>, Option<&'static str>>,
}

/// A line of the source, and the function it is in.
type Line<'b> = (&'b str, (&'b str, u32));

/// The digest that each line uses, or `None` where it uses several.
fn digests<'b>(callers: &HashMap<usize, Vec<Use<'b>>>) -> HashMap<Line<'b>, Option<&'static str>> {
    let mut digests = HashMap::new();
    for (index, (_, name, _)) in FUNCTIONS.iter().enumerate() {
        if hash(name).is_none() {
            continue;
        }
        for used in callers.get(&index).into_iter().flatten() {
            let Some(source) = used.source else { continue };
            match digests.entry((used.caller, source)) {
                Entry::Vacant(entry) => {
                    entry.insert(Some(*name));
                }
                Entry::Occupied(mut entry) if *entry.get() != Some(*name) => {
                    entry.insert(None);
                }
                Entry::Occupied(_) => {}
            }
        }
    }
    digests
}

/// What each function uses of a few things, in order.
struct Near<'b>(HashMap<&'b str, Vec<(u64, &'static str)>>);

impl<'b> Near<'b> {
    fn new(callers: &HashMap<usize, Vec<Use<'b>>>, of: &[(&str, &'static str)]) -> Self {
        let mut near: HashMap<_, Vec<_>> = HashMap::new();
        for (function, name) in of {
            let index = WANTED.iter().position(|wanted| wanted == function);
            let uses = index.and_then(|index| callers.get(&index));
            for used in uses.into_iter().flatten() {
                near.entry(used.caller).or_default().push((used.at, *name));
            }
        }
        for near in near.values_mut() {
            near.sort_unstable();
            // Where all are the same, the first says it for any place.
            if near.iter().all(|(_, name)| *name == near[0].1) {
                near.truncate(1);
            }
        }
        Self(near)
    }

    /// The one that belongs to a use of something else: the only one in the
    /// same function, or the last one before it.
    fn belonging(&self, to: &Use) -> Option<&'static str> {
        let near = self.0.get(to.caller)?;
        let before = match near[..] {
            [_] => 0,
            _ => near
                .partition_point(|(at, _)| *at <= to.at)
                .checked_sub(1)?,
        };
        Some(near[before].1)
    }
}

/// The protocol that a package of Go is the code of.
fn protocol(package: &str) -> Option<&'static str> {
    let is_in = |whole: &str| {
        let rest = package.strip_prefix(whole);
        rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    };
    [
        ("crypto/tls", "TLS"),
        ("crypto/internal/hpke", "HPKE"),
        ("crypto/hpke", "HPKE"),
        ("golang.org/x/crypto/ssh", "SSH"),
    ]
    .iter()
    .find_map(|(whole, protocol)| is_in(whole).then_some(*protocol))
}

impl<'b> Seen<'_, 'b> {
    /// The protocols whose own code has every use of a function. Empty when
    /// anything else uses it, or can.
    fn protocols_of(&self, index: usize) -> BTreeSet<&'static str> {
        let packages = self.callers.get(&index).into_iter().flatten();
        let packages = packages.map(|used| package(used.caller));
        // Whoever reads a key names its curve, and exchanges nothing with it.
        let reads_keys =
            |package: &&str| *package == "crypto/x509" && WANTED[index].starts_with("crypto/ecdh.");
        let all: Option<_> = packages
            .filter(|package| !reads_keys(package))
            .map(protocol)
            .collect();
        all.filter(|_| self.traced && !self.in_data[index])
            .unwrap_or_default()
    }

    /// The places a function is used from, best evidence only for each caller.
    /// One at a time, since there can be very many.
    fn places(&self, index: usize) -> impl Iterator<Item = (Occurrence, Option<&Use<'b>>)> {
        let symbol = WANTED[index];
        let uses = self.callers.get(&index).into_iter().flatten();
        let mut outside = uses
            .filter_map(move |used| {
                let evidence = match self.build.whose(used.caller) {
                    Whose::Own => Evidence::OwnCall,
                    Whose::Dependency => Evidence::DependencyCall,
                    Whose::Standard => return None,
                };
                let mut place = self.place(evidence, symbol, Some(used.caller));
                let source = used.source;
                place.source = source.map(|(file, line)| format!("{}:{line}", name(file)));
                Some((place, Some(used)))
            })
            .peekable();
        let otherwise = outside.peek().is_none().then(|| {
            let used = self.callers.contains_key(&index) || self.in_data[index];
            let only_registered = REGISTERED.contains(&symbol) && !(self.traced && used);
            let evidence = if only_registered {
                Evidence::LibraryName
            } else {
                Evidence::Linked
            };
            // One of the standard library's own functions, to show the way.
            let callers = self.callers.get(&index).into_iter().flatten();
            let caller = callers.map(|used| used.caller).min();
            (self.place(evidence, symbol, caller), None)
        });
        outside.chain(otherwise)
    }

    fn place(&self, evidence: Evidence, symbol: &str, caller: Option<&str>) -> Occurrence {
        Occurrence {
            evidence,
            location: self.file.path.to_owned(),
            line: None,
            symbol: symbol.to_owned(),
            caller: caller.map(name),
            source: None,
        }
    }

    fn functions(&self, into: &mut Cryptography) {
        for (index, (symbol, name, function)) in FUNCTIONS.iter().enumerate() {
            if !self.present[index] {
                continue;
            }
            let algorithm = named(name).expect("the table names known algorithms");
            let within = self.protocols_of(index);
            let only_called = ONLY_CALLED.contains(symbol);
            for (place, used) in self.places(index) {
                if only_called && used.is_none() {
                    continue;
                }
                let parameter = used.and_then(|used| match *symbol {
                    "crypto/rsa.GenerateKey" => {
                        let bits = used
                            .numbers
                            .iter()
                            .rev()
                            .find(|(argument, _)| *argument == 2)?;
                        size(bits.1).filter(|_| bits.1 >= 512)
                    }
                    "crypto/ecdsa.GenerateKey" => self.curves.belonging(used),
                    _ if matches!(*name, "HMAC" | "HKDF" | "PBKDF2") => {
                        let digest = self.digests.get(&(used.caller, used.source?));
                        digest.copied().flatten()
                    }
                    _ => None,
                });
                let own = parameter.filter(|_| *name == "HMAC").and_then(hmac);
                let algorithm = own.unwrap_or_else(|| algorithm.with(parameter));
                into.found_in(algorithm, *function, place, &within);
            }
        }
        // A curve by itself is a key exchange when it comes from crypto/ecdh.
        for (at, (symbol, on)) in CURVES.iter().enumerate() {
            let index = FUNCTIONS.len() + MODES.len() + at;
            if !symbol.starts_with("crypto/ecdh.") || !self.present[index] {
                continue;
            }
            let algorithm = match curve(on) {
                Some(on) => named("ECDH").map(|ecdh| ecdh.with(Some(on))),
                None => named(on),
            };
            let within = self.protocols_of(index);
            for (place, _) in self.places(index) {
                into.found_in(algorithm.expect("known curves"), None, place, &within);
            }
        }
    }

    fn modes(&self, into: &mut Cryptography) {
        let linked: Vec<_> = CIPHERS
            .iter()
            .filter(|(function, _)| {
                let index = WANTED.iter().position(|wanted| wanted == function);
                index.is_some_and(|index| self.present[index])
            })
            .collect();
        for (at, (_, mode, function)) in MODES.iter().enumerate() {
            let index = FUNCTIONS.len() + at;
            if !self.present[index] {
                continue;
            }
            let within = self.protocols_of(index);
            for (place, used) in self.places(index) {
                let cipher =
                    used.and_then(|used| self.ciphers.belonging(used))
                        .or(match linked[..] {
                            [(_, only)] => Some(*only),
                            _ => None,
                        });
                let known: Option<Algorithm> = cipher.and_then(named);
                match known {
                    Some(cipher) => {
                        into.found_in(cipher.in_mode(mode), *function, place, &within);
                    }
                    // The standard library's own use is that of TLS and keys.
                    None if place.evidence == Evidence::Linked => {}
                    None => {
                        let unknown = named("Unknown cipher").expect("it has a row");
                        into.found_in(unknown.in_mode(mode), *function, place, &within);
                    }
                }
            }
        }
    }

    fn protocols(&self, into: &mut Cryptography) {
        let start = FUNCTIONS.len() + MODES.len() + CURVES.len();
        for (protocol, first, count) in [
            (tls(), start, TLS.len()),
            (ssh(), start + TLS.len(), SSH.len()),
        ] {
            // Without the handshake nothing can speak it.
            if !self.present[first] {
                continue;
            }
            let mut any = false;
            for index in (first + 1..first + count).filter(|index| self.present[*index]) {
                for (place, _) in self.places(index) {
                    if place.evidence != Evidence::Linked {
                        into.found(protocol, None, place);
                        any = true;
                    }
                }
            }
            if !any {
                let place = self.place(Evidence::Linked, WANTED[first], None);
                into.found(protocol, None, place);
            }
            let (library, version) = if protocol == tls() {
                ("crypto/tls", self.build.version)
            } else {
                let library = "golang.org/x/crypto";
                (
                    library,
                    self.build.module_version(library).unwrap_or_default(),
                )
            };
            let settings = if protocol == tls() {
                self.build.tls_settings()
            } else {
                BTreeMap::new()
            };
            let names: Vec<_> = settings.values().copied().collect();
            let choices = self.program.filter(|_| protocol == tls()).map_or_else(
                || GroupChoices {
                    unread: true,
                    ..GroupChoices::default()
                },
                |program| {
                    program
                        .tls_group_choices(|function| self.build.whose(function) != Whose::Standard)
                },
            );
            for function in &choices.complete {
                into.missed(
                    self.file.path,
                    format!(
                        "may set Go TLS groups in {} that are not followed",
                        name(function)
                    ),
                );
            }
            for function in &choices.partial {
                into.missed(
                    self.file.path,
                    format!(
                        "could not check the possible Go TLS group choice in {}",
                        name(function)
                    ),
                );
            }
            if choices.omitted != 0 {
                into.missed(
                    self.file.path,
                    format!("has {} more possible Go TLS group choices", choices.omitted),
                );
            }
            let row = key_exchange::known(library, version);
            let adjusted = if protocol == ssh() {
                row.filter(|row| row["mlkem-from-go-1.24"] == true)
                    .and_then(|row| {
                        let go = self.build.release?;
                        let mut groups: Vec<_> = list(&row["groups"]).map(text).collect();
                        if go.minor >= 24 && self.build.version != "1.24rc1" {
                            groups.insert(0, "mlkem768x25519-sha256");
                        }
                        Some(groups)
                    })
            } else if settings.is_empty() {
                None
            } else {
                self.build.groups(&settings)
            };
            let status = if protocol == ssh() {
                if row.is_some_and(|row| row["mlkem-from-go-1.24"] == true) && adjusted.is_none() {
                    Some(key_exchange::BUILD_DEPENDENT)
                } else {
                    row.map(|_| key_exchange::UNCONFIRMED)
                }
            } else if row.is_some() {
                let doubt = choices.unread || (!settings.is_empty() && !choices.partial.is_empty());
                match (settings.is_empty(), adjusted.is_some(), doubt) {
                    (true, _, _) if version.is_empty() => None,
                    (true, _, true) => Some(key_exchange::UNCONFIRMED),
                    (true, _, false) => None,
                    (false, true, true) => Some(key_exchange::BUILD_UNCONFIRMED),
                    (false, true, false) => Some(key_exchange::BUILD),
                    (false, false, _) => Some(key_exchange::PROGRAM),
                }
            } else {
                None
            };
            Library {
                name: library,
                version,
                version_from: self.file.path,
                version_source: "Go build information",
                provider: None,
                provider_candidates: &[],
                protocols: (settings.get("tlskex") == Some(&"tlskex=pq"))
                    .then_some(&["TLS 1.3"][..]),
                role: None,
            }
            .record_build(
                into,
                protocol,
                self.file.path,
                status,
                (!names.is_empty()
                    || !choices.complete.is_empty()
                    || !choices.partial.is_empty()
                    || adjusted.is_some())
                .then_some(BuildSettings {
                    names: &names,
                    groups: adjusted.as_deref(),
                    program_choices: &choices.complete,
                    possible_program_choices: &choices.partial,
                    omitted_program_choices: choices.omitted,
                }),
            );
        }
    }
}

/// Words in the path of a package that brings cryptography of its own.
const TELLING: &[&str] = &[
    "aes",
    "bls12381",
    "blake2b",
    "blake2s",
    "blake3",
    "blst",
    "bn256",
    "chacha20",
    "circl",
    "crypto",
    "curve25519",
    "dilithium",
    "ecdsa",
    "ed25519",
    "edwards25519",
    "kyber",
    "md5",
    "mldsa",
    "mlkem",
    "openpgp",
    "pgp",
    "ristretto255",
    "rsa",
    "secp256k1",
    "sha1",
    "sha256",
    "sha3",
    "sm2",
    "sm3",
    "sm4",
    "sphincs",
    "x25519",
];

/// These use the cryptography of others, which is found where it is.
const HELPERS: &[&str] = &[
    "github.com/ProtonMail/go-crypto/openpgp",
    "github.com/golang-jwt/jwt",
    "go.step.sm/crypto",
    "github.com/cloudflare/circl/internal",
    "github.com/cloudflare/circl/math",
    "github.com/cloudflare/circl/pke/kyber",
    "github.com/cloudflare/circl/simd",
    "golang.org/x/crypto/acme",
    "golang.org/x/crypto/cryptobyte",
    "golang.org/x/crypto/ocsp",
    "golang.org/x/crypto/openpgp",
    "golang.org/x/crypto/ssh",
    "golang.org/x/net",
    "golang.org/x/oauth2",
    "golang.org/x/sys",
    "golang.org/x/text",
];

/// Packages that bring one algorithm of their own are known by their path, and
/// others that sound like cryptography are named as not known.
/// Whether a dependency's name says that it is about cryptography, and it isn't
/// one that is known.
fn may_bring_its_own(package: &str) -> bool {
    static KNOWN: LazyLock<BTreeSet<&str>> = LazyLock::new(|| {
        let all = WANTED.iter().map(|name| self::package(name));
        all.chain(PACKAGES.iter().map(|(path, _)| *path)).collect()
    });
    let is_standard = !package.split('/').next().unwrap_or(package).contains('.');
    let telling = package
        .split(['/', '-', '_'])
        .skip(1)
        .any(|part| TELLING.contains(&part));
    telling
        && !is_standard
        && !HELPERS.iter().any(|helper| package.starts_with(helper))
        && !package.contains("/internal/")
        && !KNOWN.iter().any(|known| known.starts_with(package))
}

/// A function of the standard library that anyone can call, in a package with
/// algorithms, and which the tables don't have: that of a newer Go.
fn is_new(function: &str) -> bool {
    static KNOWN: LazyLock<BTreeSet<&str>> = LazyLock::new(|| {
        let all = WANTED.iter().copied().chain(NOTHING.iter().copied());
        let all = all.filter(|name| name.starts_with("crypto/"));
        all.flat_map(|name| [name, package(name)]).collect()
    });
    let package = package(function);
    let name = function[package.len()..].strip_prefix('.');
    // Those of a type can only be reached through others.
    let is_public = name.is_some_and(|name| {
        name.starts_with(|c: char| c.is_ascii_uppercase()) && !name.contains(['.', '['])
    });
    is_public && KNOWN.contains(package) && !KNOWN.contains(function)
}

fn packages(into: &mut Cryptography, file: &File, program: &Program, build: &Build<'_>) {
    let (mut found, mut unknown) = (BTreeSet::new(), BTreeSet::new());
    let mut last = "";
    for function in program.functions() {
        if is_new(function) {
            into.missed(
                file.path,
                format!(
                    "has {}, a function of a newer Go that is not known",
                    name(function)
                ),
            );
        }
        let package = package(function);
        if package == last || sets_up(function) {
            continue;
        }
        last = package;
        if let Some((_, name)) = PACKAGES.iter().find(|(path, _)| *path == package) {
            found.insert((package, *name));
            continue;
        }
        // Those of the standard library are only reached through its public
        // ones, and the project's own code calls what is known.
        if build.whose(function) == Whose::Dependency && may_bring_its_own(package) {
            unknown.insert(package);
        }
    }
    for (package, algorithm) in found {
        let place = Occurrence {
            evidence: Evidence::Linked,
            location: file.path.to_owned(),
            line: None,
            symbol: name(package),
            caller: None,
            source: None,
        };
        into.found(
            named(algorithm).expect("the table names known algorithms"),
            None,
            place,
        );
    }
    // A package within another one is a part of it.
    let whole: Vec<_> = unknown
        .iter()
        .filter(|package| {
            !unknown.iter().any(|other| {
                package
                    .strip_prefix(other)
                    .is_some_and(|rest| rest.starts_with('/'))
            })
        })
        .copied()
        .collect();
    if !whole.is_empty() {
        let more = whole.len().saturating_sub(8);
        let mut names = whole[..whole.len() - more].join(", ");
        if more > 0 {
            names = format!("{names} and {more} more");
        }
        into.missed(
            file.path,
            format!("has packages that may bring cryptography of their own: {names}"),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_build_can_leave_out_key_exchanges() {
        let groups = |minor, debug: &str| {
            let version = match minor {
                22 => "1.22.12",
                23 => "1.23.12",
                24 => "1.24.0",
                27 => "1.27.5",
                _ => unreachable!(),
            };
            let build = Build {
                release: Release::read(&format!("go{version}")),
                version,
                module: None,
                debug,
                modules: "",
            };
            build.groups(&build.tls_settings()).unwrap().len()
        };
        for (minor, debug, expected) in [
            (22, "", 4),
            (24, "tlsmlkem=0", 4),
            (27, "", 7),
            (27, "tlskex=all", 7),
            (27, "gotestjsonbuildtext=1,tlskex=no256ecc", 5),
            (27, "tlskex=pq", 3),
            (27, "fips140=on", 6),
            (27, "fips140=only,tlskex=no256ecc", 5),
            (27, "fips140=debug", 7),
            (23, "fips140=on", 5),
            (23, "tlskyber=0", 4),
            (27, "tlssecpmlkem=0", 5),
        ] {
            assert_eq!(groups(minor, debug), expected, "go1.{minor} {debug}");
        }
    }

    #[test]
    fn go_build_settings_match_the_measured_offers() {
        for input in [
            include_str!("../../watch/measured/go-1.26.json"),
            include_str!("../../watch/measured/go-1.27.json"),
            include_str!("../../watch/measured/go-1.28.json"),
        ] {
            let measured: serde_json::Value = serde_json::from_str(input).unwrap();
            let version = measured["version"].as_str().unwrap();
            for (setting, offer) in measured["offers"].as_object().unwrap() {
                if !setting.contains('=') {
                    continue;
                }
                let build = Build {
                    release: Release::read(&format!("go{version}")),
                    version,
                    module: None,
                    debug: setting,
                    modules: "",
                };
                let expected: BTreeSet<_> = offer["groups"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|group| group.as_str().unwrap())
                    .collect();
                let actual: BTreeSet<_> = build
                    .groups(&build.tls_settings())
                    .unwrap()
                    .into_iter()
                    .collect();
                assert_eq!(actual, expected, "{version} {setting}");
            }
        }
    }

    #[test]
    fn every_function_names_a_known_algorithm() {
        for (function, name, _) in FUNCTIONS.iter() {
            assert!(named(name).is_some(), "{function}: {name}");
        }
        for (_, name) in CIPHERS.iter().chain(PACKAGES.iter()) {
            assert!(named(name).is_some(), "{name}");
        }
    }

    #[test]
    fn a_build_can_set_tls_policy() {
        for (debug, expected) in [
            ("", false),
            ("tlsmlkem=0", true),
            ("tlskex=all", true),
            ("gotestjsonbuildtext=1,tlskex=no256ecc", true),
            ("tlskex=pq", true),
            ("fips140=on", true),
            ("fips140=only,tlskex=no256ecc", true),
            ("fips140=debug", true),
            ("gotestjsonbuildtext=1", false),
        ] {
            let build = Build {
                release: None,
                version: "",
                module: None,
                debug,
                modules: "",
            };
            assert_eq!(!build.tls_settings().is_empty(), expected, "{debug}");
        }
    }

    #[test]
    fn functions_of_a_newer_go_are_told() {
        for (function, expected) in [
            ("crypto/sha3.Sum512", false),
            ("crypto/sha3.Sum1024", true),
            ("crypto/hmac.Equal", false),
            ("crypto/hmac.equal", false),
            ("crypto/hmac.New.func1", false),
            ("crypto/ecdh.(*PrivateKey).New", false),
            ("crypto/tls.New", true),
            ("crypto/tls.Listen", false),
            ("crypto/x509.ParseCertificate", false),
            ("crypto/rand.Read", false),
            ("example.com/crypto/sha3.Sum1024", false),
        ] {
            assert_eq!(is_new(function), expected, "{function}");
        }
    }

    #[test]
    fn many_uses_in_one_function_are_told_apart() {
        const LAST: usize = 4_000;
        let index = |wanted: &str| WANTED.iter().position(|name| *name == wanted).unwrap();
        let (long, file) = ("main.f", "f.go");
        let used = |function: &str, line: usize| Use {
            wanted: index(function),
            caller: long,
            at: line as u64,
            source: Some((file, line as u32)),
            numbers: Vec::new(),
        };
        // Each line has one of them, and the last one has both.
        let every = |function: &'static str, odd: usize| {
            let lines = (0..1_000).map(move |line| line * 2 + odd).chain([LAST]);
            (
                index(function),
                lines.map(|line| used(function, line)).collect(),
            )
        };
        let callers: HashMap<usize, Vec<Use>> = HashMap::from([
            every("crypto/sha256.New", 0),
            every("crypto/sha512.New", 1),
            every("crypto/elliptic.P256", 0),
            every("crypto/elliptic.P384", 1),
        ]);
        let digests = digests(&callers);
        let digest = |line: usize| digests[&(long, (file, line as u32))];
        assert_eq!(digest(10), Some("SHA-256"));
        assert_eq!(digest(11), Some("SHA-512"));
        assert_eq!(digest(LAST), None);
        let near = Near::new(&callers, &CURVES);
        assert_eq!(
            near.belonging(&used("crypto/sha256.New", 10)),
            Some("P-256")
        );
        assert_eq!(
            near.belonging(&used("crypto/sha256.New", 11)),
            Some("P-384")
        );
    }

    #[test]
    fn a_function_belongs_to_its_package() {
        for (function, expected) in [
            ("main.main", "main"),
            ("crypto/tls.(*Conn).Read", "crypto/tls"),
            (
                "github.com/a/b/v2.New[go.shape.int/x.y]",
                "github.com/a/b/v2",
            ),
        ] {
            assert_eq!(package(function), expected);
        }
        assert!(sets_up("crypto/sha256.init.0"));
        assert!(!sets_up("main.initialise"));
    }
}
