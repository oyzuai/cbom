//! Compiled programs and libraries of C, C++ and whatever else has no names of
//! its own for its functions: ELF, Mach-O and PE files.
//!
//! A program that uses a library has to name each function it calls, also when
//! it was stripped. A library that brings cryptography offers it by name. What a
//! program was built with stays in it with its names, until it is stripped of
//! them, and then only that it is there can be told.

mod calls;
mod lines;
mod names;
pub(super) mod source;

use super::{
    algorithms::{curve, named, tls, Algorithm},
    marks, Cryptography, Evidence, File, Occurrence,
};
use crate::{contains, shortened};
use calls::{Argument, Arguments, Code};
use names::{function, implementation, spelled, windows, By, Known, Meaning, LATER};
use object::{
    read::macho::{FatArch, MachOFatFile32, MachOFatFile64},
    Object, ObjectKind, ObjectSection, ObjectSymbol, SectionKind, SymbolKind,
};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet, HashMap},
};

const BROKEN: &str = "is not a program that can be read";
const DAMAGED: &str = "has a damaged list of its functions";
const PACKED: &str = "is a packed program, whose code is not read";
const WORK: &str = "has more in it than could be looked at";
const NAMELESS: &str =
    "has no names of its own functions, so of the cryptography it brings itself only what has fixed tables is told, and not RC4 or X25519";
const BY_PROCESSOR: &str =
    "uses the AES instructions of the processor, for encryption or only to spread a hash table";
/// The names of a file are read once, and no real one has this many.
const MAX_SYMBOLS: usize = 4_000_000;
const MAX_PROCESSORS: usize = 32;
/// The same for the libraries it needs.
const MAX_NEEDS: usize = 4_096;
const MAX_NAMED: usize = 12;

/// What waits until all files are known.
#[derive(Default)]
pub(super) struct Later {
    /// Libraries that aren't known to be without cryptography, and the first
    /// program that needs each.
    needs: BTreeMap<String, String>,
    /// The libraries that were read, by their file names and by the names they
    /// give themselves.
    has: BTreeSet<String>,
}

pub(super) fn is_program(bytes: &[u8]) -> bool {
    [
        &b"\x7fELF"[..],
        b"MZ",
        &[0xcf, 0xfa, 0xed, 0xfe],
        &[0xce, 0xfa, 0xed, 0xfe],
        &[0xca, 0xfe, 0xba, 0xbe],
        &[0xca, 0xfe, 0xba, 0xbf],
    ]
    .iter()
    .any(|start| bytes.starts_with(start))
}

pub(super) fn read(into: &mut Cryptography, file: &File) -> crate::Look {
    if is_fat(file.bytes) {
        return each_processor(file, |part| read(into, part));
    }
    // UPX, by far the most common of its kind, and it signs what it packs.
    if contains(file.bytes, b"UPX!") && contains(file.bytes, b"$Info: This file is packed") {
        return Err(PACKED.into());
    }
    let object = object::File::parse(file.bytes).map_err(|_| Cow::from(BROKEN))?;
    let mut code = object
        .sections()
        .filter(|part| part.kind() == SectionKind::Text)
        .peekable();
    if code.peek().is_some() && code.all(|part| holds_nothing(&part)) {
        // Only what a debugger needs to know about a program elsewhere.
        return Ok(());
    }
    let names = Names::read(&object, file)?;
    into.needs(&object, file);
    found(into, file, &object, &names);
    if !names.says_what_it_has {
        into.missed(file.path, NAMELESS);
    }
    Ok(())
}

/// The libraries of C and C++ in a program, or used by it, for the readers of
/// other languages: what they can't tell is reported.
// The reader of Rust programs comes with a change of its own.
#[allow(dead_code)]
pub(super) fn libraries(into: &mut Cryptography, file: &File) {
    if is_fat(file.bytes) {
        let _ = each_processor(file, |part| {
            libraries(into, part);
            Ok(())
        });
        return;
    }
    let Ok(object) = object::File::parse(file.bytes) else {
        return into.missed(file.path, BROKEN);
    };
    match Names::read(&object, file) {
        Ok(names) => found(into, file, &object, &names),
        Err(why) => into.missed(file.path, why),
    }
}

fn is_fat(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0xca, 0xfe, 0xba, 0xbe]) || bytes.starts_with(&[0xca, 0xfe, 0xba, 0xbf])
}

/// A file of macOS can have the same program for several processors.
fn each_processor(file: &File, mut each: impl FnMut(&File) -> crate::Look) -> crate::Look {
    fn parts<'a, Arch: FatArch>(bytes: &'a [u8], all: &[Arch]) -> Option<Vec<&'a [u8]>> {
        let parts = all.iter().map(|part| part.data(bytes).ok());
        parts.take(MAX_PROCESSORS + 1).collect()
    }
    let parts = match file.bytes[3] {
        0xbe => MachOFatFile32::parse(file.bytes)
            .ok()
            .and_then(|fat| parts(file.bytes, fat.arches())),
        _ => MachOFatFile64::parse(file.bytes)
            .ok()
            .and_then(|fat| parts(file.bytes, fat.arches())),
    };
    let parts = parts.filter(|parts| (1..=MAX_PROCESSORS).contains(&parts.len()));
    for bytes in parts.ok_or(BROKEN)? {
        file.budget.spend(bytes.len()).ok_or(crate::SPENT)?;
        if is_fat(bytes) {
            return Err(BROKEN.into());
        }
        each(&File { bytes, ..*file })?;
    }
    Ok(())
}

fn holds_nothing<'a>(section: &impl ObjectSection<'a>) -> bool {
    section.size() > 0 && section.data().is_ok_and(<[u8]>::is_empty)
}

/// The functions that a file names.
struct Names {
    /// Of others, that it calls.
    calls: BTreeSet<String>,
    /// Its own, that it offers to others.
    offers: BTreeSet<String>,
    /// Its own that nobody else sees, and where each is.
    has: BTreeMap<String, u64>,
    /// Whether it would name what it has.
    says_what_it_has: bool,
}

impl Names {
    fn read(object: &object::File, file: &File) -> Result<Self, Cow<'static, str>> {
        let mut names = Self {
            calls: BTreeSet::new(),
            offers: BTreeSet::new(),
            has: BTreeMap::new(),
            says_what_it_has: false,
        };
        let apple = object.format() == object::BinaryFormat::MachO;
        let plain = |name: &str| -> String {
            let name = if apple {
                name.strip_prefix('_').unwrap_or(name)
            } else {
                name
            };
            name.split('@').next().unwrap_or(name).to_owned()
        };
        let relocatable = object.kind() == ObjectKind::Relocatable;
        names.says_what_it_has = relocatable;
        let mut count = 0;
        let all = object.symbols().map(|symbol| (symbol, false));
        let dynamic = object.dynamic_symbols().map(|symbol| (symbol, true));
        for (symbol, is_dynamic) in all.chain(dynamic) {
            count += 1;
            // Reading a name goes through it to its end.
            let name = symbol.name().unwrap_or_default();
            if count > MAX_SYMBOLS || file.budget.spend(name.len() + 32).is_none() {
                return Err(WORK.into());
            }
            if name.is_empty() {
                continue;
            }
            if symbol.is_undefined() {
                names.calls.insert(plain(name));
            } else if symbol.is_definition() {
                let is_code = symbol.kind() == SymbolKind::Text;
                // Those it offers stay when the others are taken out. A program
                // for macOS has both in one list.
                let offered = is_dynamic || apple && symbol.is_global();
                names.says_what_it_has |= is_code && !offered;
                if (offered || relocatable) && symbol.is_global() {
                    names.offers.insert(plain(name));
                } else if is_code && !name.ends_with("__thunk") {
                    // A thunk is the linker's way to somewhere far.
                    names.has.insert(plain(name), symbol.address());
                }
            }
        }
        for symbol in object.exports().map_err(|_| DAMAGED)? {
            let symbol = symbol.map_err(|_| DAMAGED)?;
            let name = symbol.name();
            let name = String::from_utf8_lossy(name.name().unwrap_or_default());
            file.budget.spend(name.len() + 32).ok_or(WORK)?;
            names.offers.insert(plain(&name));
        }
        if object.format() == object::BinaryFormat::Pe {
            for import in object.imports().map_err(|_| DAMAGED)? {
                let import = import.map_err(|_| DAMAGED)?;
                let name = import.name();
                let name = String::from_utf8_lossy(name.name().unwrap_or_default());
                file.budget.spend(name.len() + 32).ok_or(WORK)?;
                names.calls.insert(plain(&name));
            }
        }
        let offered = std::mem::take(&mut names.offers);
        names.has.retain(|name, _| !offered.contains(name));
        names.offers = offered;
        Ok(names)
    }
}

/// Whether a library that is part of something bigger, and not made for it.
fn is_dependency(path: &str, is_library: bool) -> bool {
    let Some((_, inner)) = path.rsplit_once("!/") else {
        return is_library && path.contains('/');
    };
    // Where Linux distributions put what they bring. What is built for an image
    // goes elsewhere.
    let inner = inner.trim_start_matches("./");
    let system = ["bin/", "sbin/", "lib/", "lib64/", "usr/"];
    let is_package = path.contains("!/data.tar");
    let of_system = system.iter().any(|start| inner.starts_with(start))
        && !inner.starts_with("usr/local/")
        && !is_package;
    is_library || of_system
}

/// Everything that the names tell, and the fixed tables of what has no name.
fn found(into: &mut Cryptography, file: &File, object: &object::File, names: &Names) {
    let code = Code::read(object, file.budget);
    let used = match is_dependency(file.path, is_library(object, file)) {
        true => Evidence::DependencyCall,
        false => Evidence::OwnCall,
    };
    // Who asks, and where that is in the source.
    type Site = (Option<String>, Option<String>);
    let nobody: Site = (None, None);
    let place = |evidence, symbol: &str, (caller, source): &Site| Occurrence {
        evidence,
        location: file.path.to_owned(),
        line: None,
        symbol: symbol.to_owned(),
        caller: caller.clone(),
        source: source.clone(),
    };
    let mut reasons = BTreeSet::new();
    let mut any = false;
    // What is in the file itself, by a name.
    let mut own: Vec<Algorithm> = Vec::new();

    // What it calls, in the order of the names.
    let called: Vec<(&str, Meaning, Evidence)> = names
        .calls
        .iter()
        .map(|name| (name, used))
        .chain(names.has.keys().map(|name| (name, Evidence::Linked)))
        .filter_map(|(name, evidence)| Some((&**name, function(name)?, evidence)))
        .collect();
    let index: HashMap<String, usize> = called
        .iter()
        .enumerate()
        .map(|(index, (name, ..))| ((*name).to_owned(), index))
        .collect();
    let calls = code.as_ref().and_then(|code| {
        let slots = calls::slots(object, file.bytes, &index, file.budget)?;
        let starts = called.iter().enumerate().filter_map(|(index, (name, ..))| {
            let address = names.has.get(*name).filter(|address| **address != 0)?;
            Some((*address, index))
        });
        code.calls(&slots, starts.collect(), file.budget)
    });
    if code.is_some() && calls.is_none() {
        reasons.insert(WORK);
    }
    let mut by_name: HashMap<usize, Vec<calls::Call>> = HashMap::new();
    for call in calls.into_iter().flatten() {
        by_name.entry(call.wanted).or_default().push(call);
    }
    let at: Vec<_> = by_name.values().flatten().map(|call| call.at).collect();
    let lines = lines::of(object, &at, file.budget);
    let mut chooses = false;
    for (index, (name, meaning, evidence)) in called.iter().enumerate() {
        any = true;
        let calls = by_name.remove(&index).unwrap_or_default();
        let caller = |call: &calls::Call| -> Site {
            let function = code.as_ref().and_then(|code| code.function(call.at));
            (function.map(names::readable), lines.get(&call.at).cloned())
        };
        let mut callers: BTreeSet<Site> = calls.iter().map(caller).collect();
        if callers.is_empty() || callers.len() > 1 {
            // Those that have a name say more than one that has none.
            callers.remove(&nobody);
        }
        if callers.is_empty() {
            callers.insert(nobody.clone());
        }
        let mut uses = |into: &mut Cryptography, all: &[Known], callers: &BTreeSet<Site>| {
            for (algorithm, function) in all {
                if *evidence == Evidence::Linked {
                    own.push(*algorithm);
                }
                for caller in callers {
                    into.found(*algorithm, *function, place(*evidence, name, caller));
                }
            }
        };
        match meaning {
            Meaning::Uses(all) => uses(into, all, &callers),
            Meaning::Tls(version) => {
                for caller in &callers {
                    let finding = into.found(tls(), None, place(*evidence, name, caller));
                    finding.versions.extend(version);
                }
            }
            Meaning::Later => {
                reasons.insert(LATER);
            }
            Meaning::Unread(what) => {
                reasons.insert(what);
            }
            Meaning::Control => {
                for call in &calls {
                    // The lowest and the highest version of TLS.
                    if !matches!(call.arguments[1], Some(Argument::Number(123 | 124))) {
                        continue;
                    }
                    let Some(Argument::Number(number)) = call.arguments[2] else {
                        reasons.insert("sets the versions of TLS when it runs");
                        continue;
                    };
                    if let Some(version) = names::version(number) {
                        let place = place(*evidence, name, &caller(call));
                        into.found(tls(), None, place).versions.insert(version);
                    }
                }
            }
            Meaning::Chooses(argument, by) => {
                chooses = true;
                let mut all_told = !calls.is_empty();
                for call in &calls {
                    let told = code
                        .as_ref()
                        .map(|code| chosen(code, &call.arguments, *argument, *by))
                        .unwrap_or_default();
                    all_told &= !told.is_empty();
                    uses(into, &told, &BTreeSet::from([caller(call)]));
                }
                if let (false, By::Bits(name)) = (all_told, by) {
                    // The size isn't known, and the algorithm is.
                    let known = named(name).map(|one| (one, Some("keygen")));
                    uses(into, known.as_slice(), &callers);
                } else if !all_told {
                    reasons.insert(LATER);
                }
            }
        }
    }

    let mut offers_unnamed = false;
    // What it offers to others is there, and nothing shows a use.
    for name in &names.offers {
        match function(name) {
            Some(Meaning::Uses(all)) => {
                for (algorithm, _) in all {
                    own.push(algorithm);
                    into.found(algorithm, None, place(Evidence::LibraryName, name, &nobody));
                }
                any = true;
            }
            Some(Meaning::Tls(version)) => {
                let finding = into.found(tls(), None, place(Evidence::LibraryName, name, &nobody));
                finding.versions.extend(version);
                any = true;
            }
            Some(Meaning::Chooses(..)) => {
                chooses = true;
                any = true;
            }
            Some(Meaning::Later) => offers_unnamed = true,
            _ => {}
        }
    }
    for name in names.offers.iter().chain(names.has.keys()) {
        if let Some(algorithm) = implementation(name).filter(|_| function(name).is_none()) {
            own.push(algorithm);
            into.found(algorithm, None, place(Evidence::Linked, name, &nobody));
        }
    }
    match unnamed(object, file, &own) {
        Some((all, by_processor)) => {
            for algorithm in all {
                into.found(
                    algorithm,
                    None,
                    place(Evidence::Linked, "constants", &nobody),
                );
                any = true;
            }
            if by_processor {
                reasons.insert(BY_PROCESSOR);
            }
        }
        None => {
            reasons.insert(WORK);
        }
    }

    // Where a name decides, those in the file are what it can be.
    if chooses {
        for (text, all) in candidates(object, file) {
            for (algorithm, _) in all {
                into.found(
                    algorithm,
                    None,
                    place(Evidence::LibraryName, &text, &nobody),
                );
            }
        }
    }
    if offers_unnamed && !any && !chooses {
        reasons.insert(super::LIBRARY);
    }
    // Its headers put the version into programs that only use the library, too.
    let uses_one = linked(object).0.iter().any(|name| is_known(name));
    if !any && !uses_one {
        if let Some(library) = built_in(file.bytes) {
            into.missed(
                file.path,
                format!("has {library} built in, and which of it is used can't be told"),
            );
        }
    }
    for reason in reasons {
        into.missed(file.path, reason);
    }
}

/// Algorithms whose code is there and that no name gives away, and whether the
/// AES instructions are used for something that can't be told.
fn unnamed(
    object: &object::File,
    file: &File,
    own: &[Algorithm],
) -> Option<(BTreeSet<Algorithm>, bool)> {
    file.budget.spend(file.bytes.len())?;
    let code: Vec<_> = object
        .sections()
        .filter(|section| section.kind() == SectionKind::Text)
        .filter_map(|section| {
            let (at, size) = section.file_range()?;
            let at = usize::try_from(at).ok()?;
            Some(at..at.checked_add(usize::try_from(size).ok()?)?)
        })
        .collect();
    let arm = object.architecture() == object::Architecture::Aarch64;
    let mut searched = 0;
    for range in &code {
        searched += range.len().min(file.bytes.len());
    }
    file.budget.spend(searched)?;
    let mut found: BTreeSet<_> = marks::find(file.bytes, if arm { &code } else { &[] })
        .iter()
        .filter_map(|mark| match mark.name.strip_prefix("EC-") {
            Some(on) => Some(named("EC")?.with(Some(curve(on)?))),
            None => named(mark.name),
        })
        .collect();
    let aes = calls::aes(object, file.bytes, &code);
    if aes == calls::Aes::Encrypts {
        found.extend(named("AES"));
    }
    let is_aes = |one: &Algorithm| one.name == "AES" || one.family == Some("AES");
    let told = own.iter().chain(&found).any(is_aes);
    found.retain(|mark| {
        !own.iter().any(|one| {
            // `ChaCha` is what ChaCha20 and ChaCha20-Poly1305 have in common.
            let same = one.name.starts_with(mark.name) || one.family == Some(mark.name);
            let curve = one.parameter == mark.parameter;
            if mark.name == "EC" {
                curve
            } else {
                same
            }
        })
    });
    Some((found, aes == calls::Aes::Unclear && !told))
}

/// The algorithms that an argument names.
fn chosen(code: &Code, arguments: &Arguments, argument: u8, by: By) -> Vec<Known> {
    let given = arguments.get(usize::from(argument)).copied().flatten();
    let address = match given {
        Some(Argument::Address(at)) => Some(at),
        Some(Argument::Number(at)) => u64::try_from(at).ok().filter(|at| *at > 0),
        None => None,
    };
    let number = match given {
        Some(Argument::Number(number)) => Some(number),
        _ => None,
    };
    match by {
        By::Name => address
            .and_then(|at| code.text(at))
            .map(|text| spelled(&text))
            .unwrap_or_default(),
        By::NameAndMore => {
            let name = address.and_then(|at| code.text(at)).unwrap_or_default();
            let more = match name.to_ascii_uppercase().as_str() {
                "EC" => By::Curve,
                "RSA" => By::Bits("RSA"),
                _ => return chosen(code, arguments, argument, By::Name),
            };
            chosen(code, arguments, argument + 1, more)
        }
        By::WideName => address
            .and_then(|at| code.wide_text(at))
            .map(|text| windows(&text))
            .unwrap_or_default(),
        By::Curve => {
            let name = address.and_then(|at| code.text(at));
            let on = name.and_then(|name| curve(&name));
            let known = on.and_then(|on| Some((named("EC")?.with(Some(on)), Some("keygen"))));
            known.into_iter().collect()
        }
        By::Bits(name) => {
            let bits = number.and_then(|bits| super::algorithms::size(bits.try_into().ok()?));
            let known = bits
                .filter(|bits| bits.len() > 2)
                .and_then(|bits| Some((named(name)?.with(Some(bits)), Some("keygen"))));
            known.into_iter().collect()
        }
        By::Number(table) => {
            let row = table.iter().find(|(key, _)| Some(*key) == number);
            let known = row.and_then(|(_, name)| names::sized(name));
            known.map(|one| (one, None)).into_iter().collect()
        }
    }
}

/// Texts of the file that are the name of an algorithm and nothing else.
fn candidates(object: &object::File, file: &File) -> BTreeMap<String, Vec<Known>> {
    let mut found = BTreeMap::new();
    let data = [
        SectionKind::ReadOnlyString,
        SectionKind::ReadOnlyData,
        SectionKind::Data,
    ];
    for section in object.sections().filter(|part| data.contains(&part.kind())) {
        let Ok(bytes) = section.data() else {
            continue;
        };
        if file.budget.spend(bytes.len()).is_none() {
            break;
        }
        for text in bytes.split(|byte| *byte == 0) {
            if text.len() < 3 || text.len() > 48 || !text[0].is_ascii_alphanumeric() {
                continue;
            }
            let Ok(text) = std::str::from_utf8(text) else {
                continue;
            };
            if !found.contains_key(text) {
                let all = spelled(text);
                if !all.is_empty() {
                    found.insert(text.to_owned(), all);
                }
            }
        }
        // The names of Windows, in letters of two bytes.
        if object.format() == object::BinaryFormat::Pe {
            for text in bytes.as_chunks::<2>().0.split(|letter| *letter == [0, 0]) {
                if text.len() < 2 || text.len() > 24 || text.iter().any(|letter| letter[1] != 0) {
                    continue;
                }
                let text: String = text.iter().map(|letter| char::from(letter[0])).collect();
                let all = windows(&text);
                if !all.is_empty() {
                    found.insert(text, all);
                }
            }
        }
    }
    found
}

/// The version that a library writes into what it is linked into.
fn built_in(bytes: &[u8]) -> Option<String> {
    const MARKS: &[(&str, &str)] = &[
        ("OpenSSL 1.", " "),
        ("OpenSSL 3.", " "),
        ("OpenSSL 4.", " "),
        ("LibreSSL ", " "),
        ("BoringSSL", ""),
        ("AWS-LC ", " "),
        ("mbed TLS ", " "),
        ("Mbed TLS ", " "),
        ("wolfSSL ", " "),
        ("libgcrypt ", " "),
    ];
    let search = aho_corasick::AhoCorasick::new(MARKS.iter().map(|(mark, _)| mark)).ok()?;
    let found = search.find(bytes)?;
    let (mark, _) = MARKS[found.pattern().as_usize()];
    let name = mark
        .split([' '])
        .next()
        .filter(|_| !mark.starts_with("mbed") && !mark.starts_with("Mbed"));
    let name = name.unwrap_or("Mbed TLS");
    let rest = &bytes[found.start()
        + mark
            .trim_end_matches(|c: char| !c.is_ascii_alphabetic())
            .len()..];
    let version: String = rest
        .iter()
        .skip_while(|byte| **byte == b' ')
        .take_while(|byte| byte.is_ascii_alphanumeric() || **byte == b'.')
        .take(16)
        .map(|byte| char::from(*byte))
        .collect();
    let is_version = version.starts_with(|c: char| c.is_ascii_digit());
    Some(if is_version {
        format!("{name} {version}")
    } else {
        name.to_owned()
    })
}

fn is_library(object: &object::File, file: &File) -> bool {
    let name = file.name().to_ascii_lowercase();
    object.kind() == ObjectKind::Relocatable
        || object.kind() == ObjectKind::Dynamic && object.entry() == 0
        || [".so", ".dylib", ".dll"]
            .iter()
            .any(|end| name.ends_with(end))
        || name.contains(".so.")
}

impl Cryptography {
    /// The libraries that a file needs, and the one it is.
    fn needs(&mut self, object: &object::File, file: &File) {
        let (needs, calls_itself) = linked(object);
        for name in calls_itself.into_iter().chain([file.name().to_owned()]) {
            if is_library(object, file) && self.keep(name.len()) {
                self.native.has.insert(name.to_ascii_lowercase());
            }
        }
        for name in needs.into_iter().take(MAX_NEEDS) {
            let name = name.rsplit(['/', '\\']).next().unwrap_or(&name).to_owned();
            let known = self.native.needs.contains_key(&name) || is_plain(&name) || is_known(&name);
            if !known && self.keep(name.len() + file.path.len()) {
                self.native.needs.insert(name, file.path.to_owned());
            }
        }
    }
}

pub(super) fn finish(into: &mut Cryptography) {
    let Later { needs, has } = std::mem::take(&mut into.native);
    let missing = |(name, _): &(&String, &String)| !has.contains(&name.to_ascii_lowercase());
    let missing: Vec<_> = needs.iter().filter(missing).collect();
    let Some((_, first)) = missing.first() else {
        return;
    };
    let names: Vec<_> = missing
        .iter()
        .take(MAX_NAMED)
        .map(|(name, _)| shortened(name, 64))
        .collect();
    let mut names = names.join(", ");
    if missing.len() > MAX_NAMED {
        names = format!("{names} and {} more", missing.len() - MAX_NAMED);
    }
    into.missed(
        first,
        format!("uses libraries that are not in the artifact and may bring cryptography: {names}"),
    );
}

fn linked(object: &object::File) -> (Vec<String>, Option<String>) {
    use object::{
        elf,
        read::elf::{Dyn, ElfFile, FileHeader},
    };
    fn of_elf<Elf: FileHeader<Endian = object::Endianness>>(
        file: &ElfFile<Elf>,
    ) -> Option<(Vec<String>, Option<String>)> {
        let endian = file.endian();
        let sections = file.elf_section_table();
        let (rows, strings) = sections.dynamic(endian, file.data()).ok()??;
        let strings = sections.strings(endian, file.data(), strings).ok()?;
        let texts = |tag: elf::DynamicTag| {
            let rows = rows.iter().filter(move |row| row.tag(endian) == tag);
            rows.filter_map(move |row| {
                let text = row.string(endian, strings).ok()?;
                (text.len() < 4_096).then(|| String::from_utf8_lossy(text).into_owned())
            })
        };
        let needs = texts(elf::DT_NEEDED).take(MAX_NEEDS).collect();
        let own = texts(elf::DT_SONAME).next();
        Some((needs, own))
    }
    let named = || {
        let all = object.imports().into_iter().flatten().flatten();
        let all: BTreeSet<_> = all
            .take(MAX_SYMBOLS)
            .map(|one| String::from_utf8_lossy(one.library()).into_owned())
            .collect();
        all.into_iter().filter(|name| !name.is_empty()).collect()
    };
    match object {
        object::File::Elf64(file) => of_elf(file).unwrap_or_default(),
        object::File::Elf32(file) => of_elf(file).unwrap_or_default(),
        _ => (named(), None),
    }
}

/// Libraries that are known by the names of their functions.
fn is_known(name: &str) -> bool {
    const STARTS: &[&str] = &[
        "advapi32.dll",
        "bcrypt.dll",
        "commoncrypto",
        "libargon2.",
        "libcrypt-",
        "libcrypt.",
        "libcrypto",
        "libgcrypt.",
        "libgnutls.",
        "libhogweed.",
        "libmbedcrypto.",
        "libmbedtls.",
        "libmbedx509.",
        "libmd.",
        "libnettle.",
        "libnss3.",
        "liboqs.",
        "libsecp256k1.",
        "libsodium",
        "libssl",
        "libtls.",
        "libwolfssl.",
        "ncrypt.dll",
        "nss3.",
        "security",
    ];
    let name = name.to_ascii_lowercase();
    STARTS.iter().any(|start| name.starts_with(start))
}

/// Libraries that are known to bring no cryptography.
fn is_plain(name: &str) -> bool {
    const STARTS: &[&str] = &[
        // The C library and what belongs to it.
        "ld-linux",
        "ld-musl",
        "ld.so",
        "ld64.so",
        "libanl.so",
        "libatomic.",
        "libc++",
        "libc.",
        "libc_",
        "libdl.",
        "libgcc_s",
        "libgfortran.",
        "libgomp.",
        "libm.",
        "libmvec.",
        "libnsl.",
        "libpthread.",
        "libquadmath.",
        "libresolv.",
        "librt.",
        "libstdc++",
        "libsystem.",
        "libthread_db.",
        "libunwind.",
        "libutil.",
        "linux-vdso",
        // Compression, text, terminals and permissions.
        "libacl.",
        "libasan.",
        "libattr.",
        "libbrotli",
        "libbz2.",
        "libcap-ng.",
        "libcap.",
        "libedit.",
        "libexpat.",
        "libffi.",
        "libform",
        "libgmp.",
        "libiconv.",
        "libicu",
        "libintl.",
        "libjansson.",
        "libjson-c.",
        "liblz4.",
        "liblzma.",
        "libmenu",
        "libmpfr.",
        "libncurses",
        "libnuma.",
        "libpanel",
        "libpcre",
        "libpopt.",
        "libreadline.",
        "libseccomp.",
        "libselinux.",
        "libsepol.",
        "libtinfo",
        "libunistring.",
        "libyaml",
        "libz.",
        "libzstd.",
        // What every Windows has.
        "api-ms-win-",
        "comctl32.",
        "comdlg32.",
        "dbghelp.",
        "ext-ms-win-",
        "gdi32.",
        "imm32.",
        "iphlpapi.",
        "kernel32.",
        "kernelbase.",
        "msvcp",
        "msvcrt.",
        "ntdll.",
        "ole32.",
        "oleaut32.",
        "powrprof.",
        "psapi.",
        "setupapi.",
        "shell32.",
        "shlwapi.",
        "ucrtbase",
        "user32.",
        "userenv.",
        "vcruntime",
        "version.",
        "winmm.",
        "ws2_32.",
        "wsock32.",
        // And every macOS, whose frameworks have no ending.
        "appkit",
        "cocoa",
        "corefoundation",
        "coregraphics",
        "coreservices",
        "foundation",
        "iokit",
        "libobjc.",
        "systemconfiguration",
    ];
    let name = name.to_ascii_lowercase();
    STARTS.iter().any(|start| name.starts_with(start))
}
