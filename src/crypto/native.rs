//! Compiled programs and libraries of C, C++ and whatever else has no names of
//! its own for its functions: ELF, Mach-O and PE files.
//!
//! A program that uses a library has to name each function it calls, also when
//! it was stripped. A library that brings cryptography offers it by name. What a
//! program was built with stays in it with its names, until it is stripped of
//! them, and then only that it is there can be told.

mod aot;
mod apple;
mod calls;
pub(super) mod lines;
mod linux_kernel;
mod loaded;
mod names;
mod openssh;
pub(super) mod openssl;
pub(super) mod source;
mod swift;
mod system;
pub(super) mod wasm;

pub(super) use apple::{encrypted, signed};

use super::{
    algorithms::{curve, named, tls, Algorithm},
    dart, marks, rust, Cryptography, Evidence, File, NativeExtra, Occurrence,
};
use crate::{contains, mark, shortened, turned};
use calls::{Argument, Arguments, Code};
pub(super) fn oqs_parameter(family: &str, text: &str) -> Option<Algorithm> {
    if text.starts_with("OQS_") {
        return None;
    }
    names::parameters::chosen(family, text, None)
        .into_iter()
        .next()
        .map(|(a, _)| a)
}

pub(super) use names::{function, By, Meaning, LATER};
use names::{implementation, runs_on, spelled, windows, Known};
use object::{
    elf, macho,
    read::macho::{FatArch, MachOFatFile32, MachOFatFile64},
    Object, ObjectKind, ObjectSection, ObjectSegment, ObjectSymbol, ObjectSymbolTable,
    RelocationFlags, RelocationTarget, SectionFlags, SectionKind, SegmentFlags, SymbolKind,
};
pub(super) use source::by_argument;
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
};

const BROKEN: &str = "is not a program that can be read";
static UPX: [u8; 4] = turned(b"UPX!");
static UPX_INFO: [u8; 26] = turned(b"$Info: This file is packed");
const PACKED: &str = "is a packed program, whose code is not read";
const WORK: &str = "has more in it than could be looked at";
const TLS_VERSION: &str = "sets the versions of TLS when it runs";
const EMPTY: &str = "has code that is not in the file, as a packed program has";
const OWN_CODE: &str =
    "has code of its own, and of the cryptography in that only what a known name or a fixed table shows is told, so RC4 or X25519 can be missed";
const UNLISTED: &str = "names what it takes from libraries in a way that could not be read";
const VERSIONS: &str = "can set the versions of TLS in a way that is not told";
const BY_PROCESSOR: &str =
    "uses the AES instructions of the processor, for encryption or only to spread a hash table";
/// The names of a file are read once, and no real one has this many.
const MAX_SYMBOLS: usize = 4_000_000;
/// Different symbols may name overlapping parts of a single string table.
const MAX_NAMES: usize = 128 << 20;
const MORE_NAMES: &str = "has more names than can be kept";

/// Charge for an owned string and its entry in a tree or list.
fn keep(room: &mut usize, name: &str) -> Result<(), &'static str> {
    *room = room.checked_sub(name.len() + 64).ok_or(MORE_NAMES)?;
    Ok(())
}

fn insert(names: &mut BTreeSet<String>, room: &mut usize, name: &str) -> Result<(), &'static str> {
    if !names.contains(name) {
        keep(room, name)?;
        names.insert(name.to_owned());
    }
    Ok(())
}

fn plain(name: &str, apple: bool) -> &str {
    let name = if apple {
        name.strip_prefix('_').unwrap_or(name)
    } else {
        name
    };
    name.split('@').next().unwrap_or(name)
}

const MAX_PROCESSORS: usize = 32;
/// The same for the libraries it needs.
const MAX_NEEDS: usize = 4_096;
const MAX_NAMED: usize = 12;
const TOMCRYPT_LIBRARIES: &[&str] = &["libtomcrypt", "tomcrypt"];

/// What waits until all files are known.
#[derive(Default, serde::Serialize, serde::Deserialize)]
pub(super) struct Later {
    /// Libraries that aren't known to be without cryptography, and the first
    /// program that needs each.
    #[serde(with = "crate::wire::path_values")]
    needs: BTreeMap<String, String>,
    /// The libraries that were read, by their file names and by the names they
    /// give themselves.
    has: BTreeSet<String>,
    openssl: openssl::Inventory,
    source: source::Later,
}

impl Later {
    pub(super) fn absorb(&mut self, other: Self) -> Option<usize> {
        let Self {
            needs,
            has,
            openssl,
            source,
        } = other;
        self.openssl.absorb(openssl)?;
        self.has.extend(has);
        let mut duplicate = self.source.absorb(source);
        for (name, path) in needs {
            match self.needs.entry(name) {
                std::collections::btree_map::Entry::Occupied(known) => {
                    duplicate += known.key().len() + path.len() + size_of::<String>();
                }
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert(path);
                }
            }
        }
        Some(duplicate)
    }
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
    if contains(file.bytes, &mark(&UPX)) && contains(file.bytes, &mark(&UPX_INFO)) {
        return Err(PACKED.into());
    }
    let object = object::File::parse(file.bytes).map_err(|_| Cow::from(BROKEN))?;
    super::libraries::native(into, file);
    openssh::read(into, file, &object);
    let code = Contents::of(&object);
    if code == Contents::Missing && is_for_debuggers(&object) {
        return Ok(());
    }
    let mut is_dart = false;
    // One that has Rust in it can have code of others, too.
    let rust = rust::is_program(file.bytes).then(|| rust::read(into, file));
    let names = match Names::read(&object, file) {
        Ok(names) => {
            is_dart = dart::is_program(names.offers.iter());
            super::libraries::native_links(
                into,
                file,
                names.needs.iter().take(MAX_NEEDS).map(String::as_str),
            );
            into.needs_libraries(&object, file, &names);
            found(into, file, &object, &names, rust.as_ref(), code);
            Some(names)
        }
        // What is Rust was read.
        Err(why) if rust.is_some() => {
            into.missed(file.path, why);
            None
        }
        Err(why) => return Err(why),
    };
    apple::signed(into, file);
    if is_dart {
        // Texts behind the program are none of its own.
        let mut loaded = Vec::new();
        let mut damaged = false;
        for segment in object.segments() {
            match segment.data() {
                Ok(bytes) => loaded.push(bytes),
                Err(_) => damaged = true,
            }
        }
        if damaged {
            into.missed(file.path, "has a Dart segment that could not be read");
        } else if loaded.is_empty() {
            loaded.push(file.bytes);
        }
        dart::read(into, file, &loaded, damaged || apple::is_encrypted(&object))?;
    }
    match code {
        _ if apple::is_encrypted(&object) => into.missed(file.path, apple::ENCRYPTED),
        Contents::Missing => into.missed(file.path, EMPTY),
        Contents::There => into.missed(file.path, OWN_CODE),
        Contents::None => {}
    }
    if let Some(names) = names {
        if let Err(why) = aot::read(into, file, &object, &names) {
            into.missed(file.path, why);
        }
        if !names.cng.is_empty() {
            let mut remaining = file.bytes.len();
            for reason in candidates(into, &object, file, CandidateNames::Cng, |size| {
                remaining = remaining.checked_sub(size)?;
                Some(())
            }) {
                into.missed(file.path, reason);
            }
        }
    }
    Ok(())
}

pub(super) fn is_fat(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0xca, 0xfe, 0xba, 0xbe]) || bytes.starts_with(&[0xca, 0xfe, 0xba, 0xbf])
}

/// The programs in a file of macOS that has one for each of several processors.
pub(super) fn processors(bytes: &[u8]) -> Option<Vec<&[u8]>> {
    fn parts<'a, Arch: FatArch>(bytes: &'a [u8], all: &[Arch]) -> Option<Vec<&'a [u8]>> {
        let parts = all.iter().map(|part| part.data(bytes).ok());
        parts.take(MAX_PROCESSORS + 1).collect()
    }
    let parts = match bytes.get(3)? {
        0xbe => MachOFatFile32::parse(bytes)
            .ok()
            .and_then(|fat| parts(bytes, fat.arches())),
        _ => MachOFatFile64::parse(bytes)
            .ok()
            .and_then(|fat| parts(bytes, fat.arches())),
    };
    parts.filter(|parts| (1..=MAX_PROCESSORS).contains(&parts.len()))
}

/// A file of macOS can have the same program for several processors.
fn each_processor(file: &File, mut each: impl FnMut(&File) -> crate::Look) -> crate::Look {
    for bytes in processors(file.bytes).ok_or(BROKEN)? {
        file.budget.spend(bytes.len()).ok_or(crate::SPENT)?;
        if is_fat(bytes) {
            return Err(BROKEN.into());
        }
        // The walk opens libraries.
        if bytes.starts_with(crate::archive::AR) {
            continue;
        }
        each(&File { bytes, ..*file })?;
    }
    Ok(())
}

/// What there is of a file's code.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Contents {
    None,
    There,
    /// It is only said how long it is, for some of it at least.
    Missing,
}

impl Contents {
    fn of(object: &object::File) -> Self {
        let mut found = Self::None;
        for section in object.sections() {
            let runs = match section.flags() {
                SectionFlags::Elf { sh_flags, .. } => sh_flags.contains(elf::SHF_EXECINSTR),
                _ => section.kind() == SectionKind::Text,
            };
            if !runs || section.size() == 0 {
                continue;
            }
            if section.data().is_ok_and(<[u8]>::is_empty) {
                return Self::Missing;
            }
            found = Self::There;
        }
        // Linux and macOS run a program whatever it says of its sections.
        let by_segments = object.format() != object::BinaryFormat::Pe;
        if by_segments && object.kind() != ObjectKind::Relocatable {
            found = Self::There;
        }
        found
    }
}

/// Whether the one who loads this file gets something to run from it, whatever its
/// sections say. A program can start in a library and have no code of its own.
fn is_loaded(object: &object::File) -> bool {
    let gives_more_than_notes = object.segments().any(|part| {
        let counts = match part.flags() {
            SegmentFlags::Elf { p_flags, .. } => {
                p_flags.contains(elf::PF_X) || p_flags.contains(elf::PF_W)
            }
            SegmentFlags::MachO { initprot, .. } => {
                initprot.contains(macho::VM_PROT_EXECUTE) || initprot.contains(macho::VM_PROT_WRITE)
            }
            _ => true,
        };
        counts && !part.data().is_ok_and(<[u8]>::is_empty)
    });
    gives_more_than_notes || loaded::is_led(object)
}

/// Whether this is only what a debugger needs to know about a program elsewhere.
fn is_for_debuggers(object: &object::File) -> bool {
    let takes_nothing = match object.format() {
        object::BinaryFormat::Elf => object.dynamic_symbols().next().is_none(),
        object::BinaryFormat::MachO => {
            let names = object.imports();
            names.is_ok_and(|mut names| names.next().is_none())
        }
        _ => false,
    };
    takes_nothing && object.has_debug_symbols() && !is_loaded(object)
}

/// An external symbol can identify a key type without naming an operation.
/// Limit C++ evidence to complete Itanium destructor names in namespace Botan.
fn signature_import(name: &str) -> Option<(&'static str, Option<&'static str>)> {
    match name {
        "mbedtls_lms_verify" => Some(("LMS", Some("verify"))),
        "mbedtls_lms_sign" => Some(("LMS", Some("sign"))),
        "mbedtls_lms_generate_private_key" => Some(("LMS", Some("keygen"))),
        _ => {
            let rest = name.strip_prefix("_ZN5Botan")?;
            let (class, tail) = system::identifier(rest)?;
            if rest.starts_with('0') || !matches!(tail, "D0Ev" | "D1Ev" | "D2Ev") {
                return None;
            }
            match class {
                "Ed25519_PublicKey" | "Ed25519_PrivateKey" => Some(("Ed25519", None)),
                "XMSS_PublicKey" | "XMSS_PrivateKey" => Some(("XMSS", None)),
                _ => None,
            }
        }
    }
}

struct ImportOwner {
    library: Option<system::Library>,
    signature_conflict: bool,
}

/// The functions that a file names.
#[derive(Default)]
struct Names {
    /// Of others, that it calls.
    calls: BTreeSet<String>,
    /// Its own, that it offers to others.
    offers: BTreeSet<String>,
    /// Its own that nobody else sees, and where each is.
    has: BTreeMap<String, u64>,
    /// Libraries with cryptography, of which it calls functions by number.
    by_number: BTreeSet<String>,
    /// Named imports of the CNG entry points that take algorithm identifiers.
    cng: BTreeSet<&'static str>,
    delayed: BTreeSet<String>,
    sbom: aot::Sbom,
    loaders: BTreeSet<&'static str>,
    /// Whether some that it calls could not be read.
    is_unclear: bool,
    /// The libraries it needs, and how it calls itself.
    needs: Vec<String>,
    itself: Option<String>,
    /// ELF copies these imported descriptor objects to addresses in the program.
    descriptors: BTreeMap<u64, String>,
    /// The library named by the import, if it is one of the system libraries.
    owners: BTreeMap<String, ImportOwner>,
    versioned_signatures: BTreeSet<String>,
}

impl Names {
    fn owner(&mut self, name: &str, path: &str, room: &mut usize) -> Result<(), &'static str> {
        let library = system::Library::of(path);
        let signature_conflict = match signature_import(name) {
            Some(("LMS", _)) => {
                let base = path.rsplit(['/', '\\']).next().unwrap_or(path);
                !is_one_of(base, &["mbedcrypto", "libmbedcrypto"])
            }
            Some(_) => library != Some(system::Library::Botan),
            None => false,
        };
        if let Some(previous) = self.owners.get_mut(name) {
            previous.library = library;
            // The same spelling can be imported from more than one provider.
            previous.signature_conflict |= signature_conflict;
        } else {
            keep(room, name)?;
            self.owners.insert(
                name.to_owned(),
                ImportOwner {
                    library,
                    signature_conflict,
                },
            );
        }
        Ok(())
    }

    fn read(object: &object::File, file: &File) -> Result<Self, Cow<'static, str>> {
        let mut names = Self::default();
        let apple = object.format() == object::BinaryFormat::MachO;
        let mut room = MAX_NAMES;
        let relocatable = object.kind() == ObjectKind::Relocatable;
        let mut count = 0;
        let all = object.symbols().map(|symbol| (symbol, false));
        let dynamic = object.dynamic_symbols().map(|symbol| (symbol, true));
        for (symbol, is_dynamic) in all.chain(dynamic) {
            count += 1;
            if count > MAX_SYMBOLS || file.budget.spend(32).is_none() {
                return Err(WORK.into());
            }
            let name = calls::name(&symbol, file.bytes.len(), file.budget).ok_or(WORK)?;
            if name.is_empty() {
                continue;
            }
            if symbol.is_undefined() {
                insert(&mut names.calls, &mut room, plain(name, apple))?;
            } else if symbol.is_definition() {
                names.sbom.symbol(name, symbol.address());
                let is_code = symbol.kind() == SymbolKind::Text;
                // Those it offers stay when the others are taken out. A program
                // for macOS has both in one list.
                let offered = is_dynamic || apple && symbol.is_global();
                if (offered || relocatable) && symbol.is_global() {
                    insert(&mut names.offers, &mut room, plain(name, apple))?;
                } else if is_code && !name.ends_with("__thunk") {
                    // A thunk is the linker's way to somewhere far.
                    let key = plain(name, apple);
                    if let Some(address) = names.has.get_mut(key) {
                        *address = symbol.address();
                    } else {
                        keep(&mut room, key)?;
                        names.has.insert(key.to_owned(), symbol.address());
                    }
                }
            }
        }
        let exports = object.exports();
        names.is_unclear |= exports.is_err();
        for symbol in exports.into_iter().flatten() {
            let Ok(symbol) = symbol else {
                names.is_unclear = true;
                break;
            };
            let name = symbol.name();
            let name = String::from_utf8_lossy(name.name().unwrap_or_default());
            file.budget.spend(name.len() + 32).ok_or(WORK)?;
            if let object::ExportTarget::Address { address } = symbol.target() {
                names.sbom.symbol(&name, address);
            }
            insert(&mut names.offers, &mut room, plain(&name, apple))?;
        }
        if object.format() == object::BinaryFormat::Pe {
            let all = calls::imports(file.bytes, file.budget).ok_or(WORK)?;
            for import in all.functions {
                names.windows(
                    import.name,
                    &String::from_utf8_lossy(import.library),
                    import.delayed,
                    file,
                    &mut room,
                )?;
            }
            let libraries: BTreeSet<_> = all.libraries.into_iter().collect();
            let libraries = libraries.into_iter().map(String::from_utf8_lossy);
            for library in libraries {
                keep(&mut room, &library)?;
                names.needs.push(library.into_owned());
            }
            names.is_unclear |= all.is_unclear;
        } else if let Some(loaded) = loaded::read(object, file.budget) {
            names.is_unclear |= loaded.is_unclear;
            names.versioned_signatures = loaded.versioned_signatures;
            for name in loaded.calls {
                insert(&mut names.calls, &mut room, plain(&name, apple))?;
            }
            for name in loaded.offers {
                insert(&mut names.offers, &mut room, plain(&name, apple))?;
            }
            for name in loaded.needs.iter().chain(&loaded.own) {
                keep(&mut room, name)?;
            }
            names.needs = loaded.needs;
            names.itself = loaded.own;
        } else if apple {
            // Each is in a part of the file of its own, so this reads it only once.
            let all = object.import_libraries();
            names.is_unclear |= all.is_err();
            let mut found = BTreeSet::new();
            for library in all.into_iter().flatten() {
                match library {
                    Ok(library) => {
                        insert(
                            &mut found,
                            &mut room,
                            &String::from_utf8_lossy(library.name()),
                        )?;
                    }
                    Err(_) => names.is_unclear = true,
                }
            }
            names.needs = found.into_iter().filter(|name| !name.is_empty()).collect();
        }
        if object.format() != object::BinaryFormat::Pe
            && (names
                .needs
                .iter()
                .any(|name| system::Library::of(name).is_some())
                || names
                    .calls
                    .iter()
                    .any(|name| signature_import(name).is_some()))
        {
            file.budget.spend(file.bytes.len()).ok_or(WORK)?;
            let imports = object.imports();
            names.is_unclear |= imports.is_err();
            for import in imports.into_iter().flatten() {
                let Ok(import) = import else {
                    names.is_unclear = true;
                    break;
                };
                let library = import.library();
                if library.is_empty() {
                    continue;
                }
                let imported = import.name();
                let Some(name) = imported.name() else {
                    continue;
                };
                file.budget
                    .spend(name.len() + library.len() + 32)
                    .ok_or(WORK)?;
                let name = String::from_utf8_lossy(name);
                names.owner(
                    plain(&name, apple),
                    &String::from_utf8_lossy(library),
                    &mut room,
                )?;
            }
        }
        let offered = std::mem::take(&mut names.offers);
        names.has.retain(|name, _| !offered.contains(name));
        names.offers = offered;
        if names
            .needs
            .iter()
            .any(|name| is_one_of(name, TOMCRYPT_LIBRARIES))
        {
            names.descriptor_copies(object, file, &mut room)?;
        }
        Ok(names)
    }

    fn descriptor_copies(
        &mut self,
        object: &object::File,
        file: &File,
        room: &mut usize,
    ) -> Result<(), &'static str> {
        if object.format() != object::BinaryFormat::Elf {
            return Ok(());
        }
        let copy = match object.architecture() {
            object::Architecture::I386 => elf::R_386_COPY,
            object::Architecture::X86_64 => elf::R_X86_64_COPY,
            object::Architecture::Arm => elf::R_ARM_COPY,
            object::Architecture::Aarch64 => elf::R_AARCH64_COPY,
            _ => return Ok(()),
        };
        let Some(table) = object.dynamic_symbol_table() else {
            return Ok(());
        };
        for (address, relocation) in object.dynamic_relocations().into_iter().flatten() {
            file.budget.spend(32).ok_or(WORK)?;
            if relocation.flags() != (RelocationFlags::Elf { r_type: copy }) {
                continue;
            }
            let RelocationTarget::Symbol(index) = relocation.target() else {
                self.is_unclear = true;
                continue;
            };
            let Ok(symbol) = table.symbol_by_index(index) else {
                self.is_unclear = true;
                continue;
            };
            let name = calls::name(&symbol, file.bytes.len(), file.budget).ok_or(WORK)?;
            if name.len() <= 64 && name.ends_with("_desc") {
                let name = super::name(name);
                insert(&mut self.calls, room, &name)?;
                keep(room, &name)?;
                self.descriptors.insert(address, name);
            }
        }
        Ok(())
    }

    /// A function that a program for Windows takes from this library.
    fn windows(
        &mut self,
        name: Option<&[u8]>,
        library: &str,
        delayed: bool,
        file: &File,
        room: &mut usize,
    ) -> Result<(), Cow<'static, str>> {
        let length = name.map_or(0, <[u8]>::len) + library.len();
        file.budget.spend(length + 32).ok_or(WORK)?;
        if let Some(name) = name {
            let name = String::from_utf8_lossy(name).into_owned();
            let matches_library = match cng_selector(&name) {
                Some((selector, libraries)) => {
                    let matches = libraries
                        .iter()
                        .any(|dll| library.as_bytes().eq_ignore_ascii_case(dll));
                    if matches {
                        self.cng.insert(selector);
                    }
                    matches
                }
                None => true,
            };
            if delayed && matches_library {
                insert(&mut self.delayed, room, &name)?;
            }
            if calls::windows_loader_library(library.as_bytes()) {
                self.loaders.extend(
                    WINDOWS_LOADS
                        .iter()
                        .map(|&(loader, ..)| loader)
                        .filter(|loader| *loader == name),
                );
            }
            insert(&mut self.calls, room, &name)?;
            self.owner(&name, library, room)?;
        } else if is_known(library) {
            insert(&mut self.by_number, room, &library.to_ascii_lowercase())?;
        }
        Ok(())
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

#[derive(Default)]
struct ImportNotes<'a> {
    total: usize,
    examples: Vec<(bool, &'a str, &'static str)>,
}

impl<'a> ImportNotes<'a> {
    fn add(&mut self, name: &'a str, why: &'static str, limit: usize) {
        self.total += 1;
        let important = system::has_prefix(
            name,
            &[
                "SEC_", "SGN_", "VFY_", "PK11", "SECKEY_", "HASH_", "SSL_", "DTLS_",
            ],
        );
        self.examples.push((!important, name, why));
        self.examples.sort_unstable();
        self.examples.truncate(limit);
    }
}

/// Everything that the names tell, and the fixed tables of what has no name. Those
/// in Rust programs were looked at before.
fn found(
    into: &mut Cryptography,
    file: &File,
    object: &object::File,
    names: &Names,
    rust: Option<&rust::Callers>,
    contents: Contents,
) {
    let code = Code::read(object, file.bytes.len(), file.budget);
    let used = match is_dependency(file.path, is_library(object, file)) {
        true => Evidence::DependencyCall,
        false => Evidence::OwnCall,
    };
    // Who asks, and where that is in the source.
    type Site = (Option<String>, Option<String>);
    let nobody: Site = (None, None);
    let shown = |name: &str| crate::printable(&super::name(name));
    let place = |evidence, symbol: &str, (caller, source): &Site| {
        let swift = caller.as_deref().and_then(|name| {
            let name = name.strip_prefix('_').unwrap_or(name);
            name.starts_with("$s").then(|| swift::plain(name))
        });
        let told = caller
            .as_ref()
            .zip(rust)
            .filter(|_| swift.is_none())
            .map(|(caller, rust)| rust.told(caller, file.budget));
        let evidence = match (evidence, &told) {
            (Evidence::OwnCall, Some((_, true))) => Evidence::DependencyCall,
            _ => evidence,
        };
        Occurrence {
            evidence,
            location: file.path.to_owned(),
            line: None,
            symbol: shown(symbol),
            caller: match told {
                Some((name, _)) => Some(name),
                None => swift
                    .or(caller.as_deref().map(names::readable))
                    .map(|name| shown(&name)),
            },
            source: source.clone(),
        }
    };
    let mut reasons = BTreeSet::new();
    let mut any = false;
    // What is in the file itself, by a name.
    let mut own: Vec<Algorithm> = Vec::new();

    // What it calls, in the order of the names.
    let is_windows = object.format() == object::BinaryFormat::Pe;
    let own_names = names
        .has
        .keys()
        .filter(|name| !swift::is_of_system(name) && (!is_windows || cng_selector(name).is_none()));
    let needs = |libraries| names.needs.iter().any(|name| is_one_of(name, libraries));
    let libraries: Vec<_> = names
        .needs
        .iter()
        .filter_map(|name| system::Library::of(name))
        .collect();
    let mut unassigned = ImportNotes::default();
    let mut owned = ImportNotes::default();
    let oqs = needs(&["liboqs", "oqs"]);
    let wolf = needs(&["libwolfssl", "wolfssl"]);
    let function = |name: &str| {
        if !oqs && name.starts_with("OQS_") {
            return None;
        }
        if wolf && name.starts_with("wc_") {
            if let Some(known) = names::parameters::wolf_call(name) {
                return Some(known);
            }
        }
        names::function(name)
    };
    let imports = names.calls.iter().filter_map(|name| {
        use system::Library::{Softoken, TomCrypt, Xcrypt};
        let name = name.as_str();
        if is_windows && cng_selector(name).is_some() && !names.cng.contains(name) {
            return None;
        }
        let provider = names.owners.get(name);
        if let Some((algorithm, action)) = signature_import(name) {
            if provider.is_none() && names.versioned_signatures.contains(name) {
                reasons.insert("cannot identify the provider of a versioned import");
                return None;
            }
            if !provider.is_some_and(|p| p.signature_conflict)
                && !names.offers.contains(name)
                && !names.has.contains_key(name)
            {
                let algorithm = super::algorithms::named(algorithm)?;
                return Some((name, Meaning::Uses(vec![(algorithm, action)]), used));
            }
        }
        let named = provider.map(|p| p.library);
        let owner = named.flatten();
        let possible = if named.is_none() {
            libraries
                .iter()
                .copied()
                .find(|library| library.resembles(name))
        } else {
            None
        };
        let library = owner.or(possible);
        if library.is_some_and(|library| library.harmless(name)) {
            return Some((name, Meaning::Uses(Vec::new()), used));
        }
        let known = function(name).or_else(|| match library {
            Some(TomCrypt) => system::tomcrypt(name),
            Some(Softoken) => system::softoken(name),
            Some(Xcrypt) if matches!(name, "setkey" | "setkey_r" | "encrypt" | "encrypt_r") => {
                Some(Meaning::Uses(vec![(
                    super::algorithms::named("DES")?,
                    None,
                )]))
            }
            _ => None,
        });
        if let Some(library) = library {
            let reason = match &known {
                Some(Meaning::Unread(why)) => Some(*why),
                None => Some(library.unread()),
                _ => None,
            };
            if let Some(reason) = reason {
                if owner.is_some() {
                    owned.add(name, reason, MAX_NAMED);
                } else {
                    unassigned.add(name, reason, 3);
                }
                return None;
            }
        }
        known.map(|meaning| (name, meaning, used))
    });
    let called: Vec<(&str, Meaning, Evidence)> = imports
        .chain(own_names.filter_map(|name| Some((&**name, function(name)?, Evidence::Linked))))
        .collect();
    for &(_, symbol, why) in &owned.examples {
        into.missed(file.path, format!("{why}: {}", shown(symbol)));
    }
    if owned.total > owned.examples.len() {
        into.missed(file.path, "has more imported names that are not read");
    }
    if unassigned.total != 0 {
        let examples = unassigned
            .examples
            .iter()
            .map(|&(_, symbol, why)| format!("{} ({why})", shown(symbol)))
            .collect::<Vec<_>>()
            .join(", ");
        let plural = if unassigned.total == 1 { "" } else { "s" };
        into.missed(
            file.path,
            format!(
                "has {} import{plural} without a named library: {examples}",
                unassigned.total
            ),
        );
    }
    if names.calls.iter().any(|name| apple::connects(name)) {
        reasons.insert(apple::CONNECTS);
    }
    let mut index: HashMap<String, usize> = called
        .iter()
        .enumerate()
        .map(|(index, (name, ..))| ((*name).to_owned(), index))
        .collect();
    if is_windows {
        index.extend(
            WINDOWS_LOADS
                .iter()
                .enumerate()
                .filter(|(_, (name, ..))| names.loaders.contains(name))
                .map(|(offset, (name, ..))| (String::from(*name), called.len() + offset)),
        );
    }
    // A lookup that is kept for later can be called where that isn't seen.
    let mut keeps_lookups = false;
    let mut keeps_cng = false;
    let socket = linux_kernel::socket_index(
        object,
        names,
        &mut index,
        called.len() + WINDOWS_LOADS.len(),
    );
    let calls = code.as_ref().and_then(|code| {
        let slots = calls::slots(object, file.bytes, &index, file.budget)?;
        if is_windows && !names.loaders.is_empty() {
            let lookups = slots.iter().filter(|(_, index)| **index >= called.len());
            let lookups = lookups.map(|(slot, _)| *slot).collect();
            keeps_lookups = code.keeps(&lookups, file.budget)?;
        }
        let starts = called.iter().enumerate().filter_map(|(index, (name, ..))| {
            if is_windows && cng_selector(name).is_some() {
                return None;
            }
            let address = names.has.get(*name).filter(|address| **address != 0)?;
            Some((*address, index))
        });
        let mut starts: HashMap<_, _> = starts.collect();
        if let Some(socket) = socket {
            for (name, _) in index.iter().filter(|(_, number)| **number == socket) {
                if let Some(address) = names.has.get(name).filter(|address| **address != 0) {
                    starts.insert(*address, socket);
                }
            }
        }
        let decoded = code.calls(&slots, starts, file.budget)?;
        if !names.cng.is_empty() {
            let providers: HashSet<_> = slots
                .iter()
                .filter(|(_, index)| {
                    called
                        .get(**index)
                        .is_some_and(|(name, ..)| names.cng.contains(*name))
                })
                .map(|(&slot, _)| slot)
                .collect();
            if !providers.is_empty() {
                let work = crate::Budget::of(file.bytes.len().saturating_mul(3).saturating_add(1));
                keeps_cng = code.keeps(&providers, &work) != Some(false);
            }
        }
        Some(decoded)
    });
    if code.is_some() && calls.is_none() {
        reasons.insert(WORK);
    }
    let mut by_name: BTreeMap<usize, Vec<calls::Call>> = BTreeMap::new();
    for call in calls.into_iter().flatten() {
        by_name.entry(call.wanted).or_default().push(call);
    }
    if object.format() == object::BinaryFormat::Elf {
        let calls = socket
            .and_then(|index| by_name.remove(&index))
            .unwrap_or_default();
        if let Err(reason) = linux_kernel::read(into, file, object, &calls) {
            reasons.insert(reason);
        }
    }
    let at: Vec<_> = by_name
        .iter()
        .filter(|(index, _)| **index < called.len())
        .flat_map(|(_, calls)| calls.iter().map(|call| call.at))
        .collect();
    let lines = lines::of(object, &at, file.budget);
    let mut chooses = false;
    let module = object.format() == object::BinaryFormat::Elf
        && object.kind() == ObjectKind::Relocatable
        && file.path.ends_with(".ko");
    let mut allocations = BTreeSet::new();
    let mut group_control = Some(false);
    for (index, (name, meaning, evidence)) in called.iter().enumerate() {
        any = true;
        if module && name.starts_with("crypto_alloc_") && names.calls.contains(*name) {
            allocations.insert(*name);
            continue;
        }
        let calls = by_name.remove(&index).unwrap_or_default();
        let caller = |call: &calls::Call| -> Site {
            let function = code.as_ref().and_then(|code| code.function(call.at));
            (function.map(str::to_owned), lines.get(&call.at).cloned())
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
                    let name = swift::plain(name);
                    into.found(*algorithm, *function, place(*evidence, &name, caller));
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
            Meaning::Later
                if apple::is_told(name, names.calls.iter()) && !contains(file.bytes, b"algid:") => {
            }
            Meaning::Later => {
                reasons.insert(LATER);
            }
            // Of its own code, it is said below that it isn't read.
            Meaning::Unread(_) if *evidence == Evidence::Linked && name.starts_with("$s") => {}
            Meaning::Unread(what) => {
                reasons.insert(what);
            }
            Meaning::Version(argument) => {
                let mut all_told = !calls.is_empty();
                for call in &calls {
                    let number = match call.arguments[usize::from(*argument)] {
                        Some(Argument::Number(number)) => Some(number),
                        _ => None,
                    };
                    let version = number.and_then(apple::version);
                    all_told &= version.is_some();
                    let finding = into.found(tls(), None, place(*evidence, name, &caller(call)));
                    finding.versions.extend(version);
                }
                if !all_told {
                    into.found(tls(), None, place(*evidence, name, &nobody));
                    reasons.insert(TLS_VERSION);
                }
            }
            Meaning::Control => {
                let sets_groups = calls
                    .iter()
                    .any(|call| matches!(call.arguments[1], Some(Argument::Number(91 | 92))));
                if sets_groups {
                    group_control = Some(true);
                } else if group_control != Some(true)
                    && (calls.is_empty()
                        || calls
                            .iter()
                            .any(|call| !matches!(call.arguments[1], Some(Argument::Number(_)))))
                {
                    group_control = None;
                }
                if calls.iter().all(|call| call.arguments[1].is_none()) {
                    reasons.insert(VERSIONS);
                }
                for call in &calls {
                    if matches!(call.arguments[1], Some(Argument::Number(92))) {
                        let groups = code
                            .as_ref()
                            .map(|code| chosen(code, &call.arguments, 3, By::Parameter("groups")))
                            .unwrap_or_default();
                        uses(into, &groups, &BTreeSet::from([caller(call)]));
                        reasons.insert(names::GROUPS);
                    }
                    // The lowest and the highest version of TLS.
                    if !matches!(call.arguments[1], Some(Argument::Number(123 | 124))) {
                        continue;
                    }
                    let Some(Argument::Number(number)) = call.arguments[2] else {
                        reasons.insert(TLS_VERSION);
                        continue;
                    };
                    if let Some(version) = names::version(number) {
                        let place = place(*evidence, name, &caller(call));
                        into.found(tls(), None, place).versions.insert(version);
                    }
                }
            }
            Meaning::Chooses(argument, by) => {
                chooses |= !by.is_system() && *by != By::WideName;
                let mut all_told = !calls.is_empty()
                    && !names.delayed.contains(*name)
                    && !(keeps_cng && names.cng.contains(*name));
                for call in &calls {
                    let told = match by {
                        By::Descriptor(registry) => argument_address(
                            call.arguments
                                .get(usize::from(*argument))
                                .copied()
                                .flatten(),
                        )
                        .and_then(|at| names.descriptors.get(&at))
                        .map(|name| registry.descriptor(name))
                        .unwrap_or_default(),
                        _ => code
                            .as_ref()
                            .map(|code| chosen(code, &call.arguments, *argument, *by))
                            .unwrap_or_default(),
                    };
                    all_told &= !told.is_empty();
                    let told = match by {
                        // Its cipher can be known without its mode.
                        By::InMode(_) | By::WithOptions(_) if told.is_empty() => {
                            let by = By::Number(names::APPLE_CIPHERS);
                            let code = code.as_ref();
                            code.map(|code| chosen(code, &call.arguments, *argument, by))
                                .unwrap_or_default()
                        }
                        _ => told,
                    };
                    uses(into, &told, &BTreeSet::from([caller(call)]));
                }
                if let (false, By::Bits(name)) = (all_told, by) {
                    // The size isn't known, and the algorithm is.
                    let known = named(name).map(|one| (one, Some("keygen")));
                    uses(into, known.as_slice(), &callers);
                } else if !all_told {
                    reasons.insert(system::selection_unread(*by));
                }
            }
        }
    }

    if !allocations.is_empty() {
        if let Err(reason) = linux_kernel::module(into, file, object, used, &mut allocations) {
            reasons.insert(reason);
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
            Some(Meaning::Chooses(_, by)) if by != By::WideName => {
                chooses |= !by.is_system();
                any = true;
            }
            Some(Meaning::Later) => offers_unnamed = true,
            _ => {}
        }
    }
    for name in &names.offers {
        let name_bytes = name.trim_start_matches('_').as_bytes();
        if name_bytes == crate::mark(const { &crate::turned(b"scrypt") })
            || name_bytes == crate::mark(const { &crate::turned(b"libscrypt_scrypt") })
        {
            if let Some(algorithm) = named("scrypt") {
                own.push(algorithm);
                into.found(algorithm, None, place(Evidence::Linked, name, &nobody));
            }
        }
    }
    for name in names.offers.iter().chain(names.has.keys()) {
        if let Some((algorithm, symbol)) = super::zig::linked(name) {
            own.push(algorithm);
            into.found(algorithm, None, place(Evidence::Linked, symbol, &nobody));
        } else if let Some(algorithm) = implementation(name).filter(|_| function(name).is_none()) {
            own.push(algorithm);
            into.found(algorithm, None, place(Evidence::Linked, name, &nobody));
        }
    }
    let any_named = any || !own.is_empty();
    own.extend(rust.into_iter().flat_map(|rust| &rust.found));
    let mut unnamed = unnamed(object, file, &own);
    if let (Some((all, _)), Some(_)) = (&mut unnamed, rust) {
        // The tables were looked at before, and the instructions weren't.
        all.retain(|one| one.name == "AES");
    }
    match unnamed {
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
    let include_wide = contents != Contents::None;
    let ordinary_cng = include_wide && !names.cng.is_empty();
    if chooses || ordinary_cng {
        let _ = candidates(
            into,
            object,
            file,
            CandidateNames::Legacy {
                include_wide,
                terminated: !chooses,
            },
            |size| file.budget.spend(size),
        );
    }
    if offers_unnamed && !any && !chooses {
        reasons.insert(super::LIBRARY);
    }
    // Its headers put the version into programs that only use the library, too.
    let uses_one = names.needs.iter().any(|name| is_known(name));
    openssl::read(into, file, names, group_control);
    if !uses_one {
        super::node::runtime::read(into, file);
    }
    if !any_named && !uses_one {
        if let Some(library) = built_in(file.bytes) {
            into.missed(
                file.path,
                format!("has {library} built in, and which of it is used can't be told"),
            );
        }
    }
    if names.is_unclear {
        reasons.insert(UNLISTED);
    }
    for &(libraries, reason) in system::DEFERRED {
        if needs(libraries) {
            reasons.insert(reason);
        }
    }
    for reason in reasons {
        into.missed(file.path, reason);
    }
    for library in &names.by_number {
        let library = shortened(library, 64);
        into.missed(
            file.path,
            format!("calls functions of {library} by their numbers, which are not told"),
        );
    }
    if is_windows {
        let (libraries, is_told) =
            windows_loads(into, file, code.as_ref(), names, &mut by_name, called.len());
        if !is_told || keeps_lookups {
            by_text(into, file, object, names, libraries, rust.is_some());
        } else if !libraries.is_empty() {
            let libraries = libraries.into_iter().collect::<Vec<_>>().join(", ");
            into.missed(file.path, format!("can load {libraries} when it runs"));
        }
    } else if names.calls.iter().any(|name| LOADS.contains(&&**name)) {
        by_text(into, file, object, names, BTreeSet::new(), rust.is_some());
    }
}

/// What takes a library, or a function of one, by a text while it runs.
const LOADS: &[&str] = &[
    "GetProcAddress",
    "LoadLibraryA",
    "LoadLibraryExA",
    "LoadLibraryExW",
    "LoadLibraryW",
    "dlmopen",
    "dlopen",
    "dlsym",
    "dlvsym",
];

/// Whether a text is only a part of what is there. Rust's compiler puts texts of 8, 16
/// or 32 bytes next to each other with nothing in between, so `crypto_shorthash` and
/// `HashAlgorithmNam` can look like one name. A name that is asked for has a zero behind
/// it, and that counts, so it is longer and has no fixed place.
fn is_joined(text: &str, address: u64) -> bool {
    [8_u8, 16, 32].into_iter().any(|size| {
        address.is_multiple_of(size.into())
            && text
                .split_at_checked(size.into())
                .is_some_and(|(first, rest)| {
                    names::is_whole(first)
                        && !names::goes_on(first, rest)
                        && (rest.is_empty() || !names::has_exact_name(text))
                })
    })
}

/// The imported function, its name argument, and whether it takes wide text.
const WINDOWS_LOADS: &[(&str, usize, bool)] = &[
    ("GetProcAddress", 1, false),
    ("LoadLibraryA", 0, false),
    ("LoadLibraryExA", 0, false),
    ("LoadLibraryExW", 0, true),
    ("LoadLibraryW", 0, true),
    ("LoadPackagedLibrary", 0, true),
];

fn cng_selector(name: &str) -> Option<(&'static str, &'static [&'static [u8]])> {
    match name {
        aot::CNG_OPEN => Some((
            aot::CNG_OPEN,
            &[b"bcrypt.dll", b"ncrypt.dll", b"cng.sys", b"ksecdd.sys"],
        )),
        "NCryptCreatePersistedKey" => Some(("NCryptCreatePersistedKey", &[b"ncrypt.dll"])),
        _ => None,
    }
}

/// The functions that a program for Windows looks up by a name that its code shows,
/// and the libraries it loads that way. False when it can look up others, too.
fn windows_loads(
    into: &mut Cryptography,
    file: &File,
    code: Option<&Code>,
    names: &Names,
    calls: &mut BTreeMap<usize, Vec<calls::Call>>,
    first: usize,
) -> (BTreeSet<String>, bool) {
    let mut unknown = false;
    let mut libraries = BTreeSet::new();
    for (offset, &(name, argument, wide)) in WINDOWS_LOADS.iter().enumerate() {
        if !names.loaders.contains(name) {
            continue;
        }
        let Some((code, calls)) = code.zip(calls.remove(&(first + offset))) else {
            unknown = true;
            continue;
        };
        let lookup = name == "GetProcAddress";
        for call in calls {
            let text = argument_address(call.arguments[argument])
                .filter(|at| !lookup || *at > u64::from(u16::MAX))
                .and_then(|at| match wide {
                    true => code.wide_text(at),
                    false => code.text(at),
                });
            let Some(text) = text.filter(|text| !text.is_empty()) else {
                unknown = true;
                continue;
            };
            if lookup {
                if let Some(meaning) = function(&text) {
                    unknown |= !loaded_function(into, file, &text, &meaning);
                }
            } else {
                let library = text.rsplit(['/', '\\']).next().unwrap_or(&text);
                let is_needed = || {
                    let mut needs = names.needs.iter();
                    needs.any(|name| name.eq_ignore_ascii_case(library))
                };
                if is_known(library) && libraries.len() < MAX_NAMED && !is_needed() {
                    libraries.insert(library.to_owned());
                }
            }
        }
    }
    (libraries, !unknown)
}

fn loaded_function(into: &mut Cryptography, file: &File, name: &str, meaning: &Meaning) -> bool {
    let place = Occurrence {
        evidence: Evidence::LibraryName,
        location: file.path.to_owned(),
        line: None,
        symbol: name.to_owned(),
        caller: None,
        source: None,
    };
    match meaning {
        Meaning::Uses(all) => {
            for (algorithm, _) in all {
                into.found(*algorithm, None, place.clone());
            }
        }
        Meaning::Tls(version) => {
            into.found(tls(), None, place).versions.extend(version);
        }
        _ => return false,
    }
    true
}

/// The libraries and functions with cryptography that a program can load, by the
/// texts in it.
fn by_text(
    into: &mut Cryptography,
    file: &File,
    object: &object::File,
    names: &Names,
    mut libraries: BTreeSet<String>,
    is_rust: bool,
) {
    // One that offers cryptography has such texts for many reasons.
    let offers = names.offers.iter().any(|name| function(name).is_some());
    if offers && libraries.is_empty() {
        return;
    }
    let is_name = |text: &str| {
        text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            && text.contains(|c: char| c.is_ascii_lowercase())
            && spelled(text).is_empty()
    };
    // Which function is meant can't be told, but that one is.
    let mut is_cut = false;
    let mut functions = BTreeMap::new();
    let spend = |size| file.budget.spend(size);
    let _ = texts(object, false, spend, |text, address| {
        let listed = |all: &BTreeSet<String>| all.contains(text);
        // The program's own lists are texts too. A name such as `MD5` can be
        // there for any reason.
        let known = listed(&names.calls) || listed(&names.offers) || names.has.contains_key(text);
        if offers || known || text.len() < 6 {
            return;
        }
        // A linker can put texts without an end of their own behind each other, and
        // the first of them is then no name. No library has one that is this long.
        let is_long = text.len() > 64;
        let library = text.rsplit(['/', '\\']).next().unwrap_or(text);
        if library.contains('.') && is_known(library) {
            if !names
                .needs
                .iter()
                .any(|name| name.eq_ignore_ascii_case(library))
            {
                libraries.insert(library.to_owned());
            }
        } else if let Some(meaning) = function(text).filter(|_| is_name(text)) {
            let runs_on =
                runs_on(text) || text.starts_with("X25519") && !names::has_exact_name(text);
            if is_long || runs_on || is_rust && address.is_some_and(|at| is_joined(text, at)) {
                is_cut |= is_rust || runs_on;
            } else {
                functions.insert(text.to_owned(), meaning);
            }
        }
    });
    if functions.is_empty() && libraries.is_empty() && !is_cut {
        return;
    }
    for (name, meaning) in &functions {
        loaded_function(into, file, name, meaning);
    }
    let what = match libraries.len() {
        0 => "cryptography".to_owned(),
        _ => {
            let all: Vec<_> = libraries.iter().take(MAX_NAMED).collect();
            all.iter()
                .map(|name| &***name)
                .collect::<Vec<_>>()
                .join(", ")
        }
    };
    into.missed(
        file.path,
        format!("can load {what} when it runs, and what it uses of that is only told by names in the file"),
    );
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
    let mut searched = 0usize;
    for range in &code {
        searched = searched.checked_add(range.len().min(file.bytes.len()))?;
    }
    file.budget.spend(searched)?;
    let mut found = by_marks(&marks::find_in_object(
        file.bytes,
        &code,
        object,
        own.iter().map(|algorithm| algorithm.name),
    ));
    let aes = calls::aes(object, file.bytes, &code);
    if aes == calls::Aes::Encrypts {
        found.extend(named("AES"));
    }
    let is_aes = |one: &Algorithm| one.name == "AES" || one.family == Some("AES");
    let told = own.iter().chain(&found).any(is_aes);
    not_told(&mut found, own);
    Some((found, aes == calls::Aes::Unclear && !told))
}

/// The algorithms that marks stand for.
fn by_marks(marks: &[marks::Mark]) -> BTreeSet<Algorithm> {
    marks
        .iter()
        .filter_map(|mark| match mark.name.strip_prefix("EC-") {
            Some(on) => Some(named("EC")?.with(Some(curve(on)?))),
            None => named(mark.name),
        })
        .collect()
}

/// Leaves out what the names in the file have told already.
fn not_told(found: &mut BTreeSet<Algorithm>, own: &[Algorithm]) {
    found.retain(|mark| {
        !own.iter().any(|one| {
            let same = one.name.starts_with(mark.name)
                || one.family == Some(mark.name)
                || (mark.name == marks::STREAM && marks::stream_family(one.name));
            let curve = one.parameter == mark.parameter;
            if mark.name == "EC" {
                curve
            } else {
                same
            }
        })
    });
}

/// The algorithms that an argument names.
fn chosen(code: &Code, arguments: &Arguments, argument: u8, by: By) -> Vec<Known> {
    let given = arguments.get(usize::from(argument)).copied().flatten();
    let address = argument_address(given);
    let number = match given {
        Some(Argument::Number(number)) => Some(number),
        _ => None,
    };
    match by {
        By::Parameter(family) => {
            let text = address.and_then(|at| code.text(at)).unwrap_or_default();
            names::parameters::chosen(family, &text, number)
        }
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
        By::BotanName => address
            .and_then(|at| code.text(at))
            .map(|text| system::botan_name(&text))
            .unwrap_or_default(),
        By::CryptSetting => address
            .and_then(|at| code.text(at))
            .map(|text| system::crypt_setting(&text))
            .unwrap_or_default(),
        By::Nss(table) => number.map_or_else(Vec::new, |number| system::nss_number(table, number)),
        By::RegistryName(registry) => address
            .and_then(|at| code.text(at))
            .map(|text| registry.algorithm(&text))
            .unwrap_or_default(),
        By::BotanCppName | By::Descriptor(_) | By::Index(..) => Vec::new(),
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
        By::InMode(mode) | By::WithOptions(mode) => {
            // Without its mode, it isn't told what is asked for.
            let known = || {
                let row = names::APPLE_CIPHERS
                    .iter()
                    .find(|(key, _)| Some(*key) == number)?;
                let cipher = named(row.1)?;
                let mode = match arguments.get(usize::from(mode)).copied().flatten() {
                    Some(Argument::Number(number)) => apple::mode(by, number),
                    _ => None,
                };
                Some(match cipher.primitive {
                    Some("block-cipher") => cipher.in_mode(mode?),
                    _ => cipher,
                })
            };
            known().map(|one| (one, None)).into_iter().collect()
        }
        By::Number(table) => {
            let row = table.iter().find(|(key, _)| Some(*key) == number);
            let known = row.and_then(|(_, name)| names::sized(name));
            known.map(|one| (one, None)).into_iter().collect()
        }
    }
}

fn argument_address(argument: Option<Argument>) -> Option<u64> {
    match argument {
        Some(Argument::Address(at)) => Some(at),
        Some(Argument::Number(at)) => u64::try_from(at).ok().filter(|at| *at > 0),
        None => None,
    }
}

enum CandidateNames {
    Legacy {
        include_wide: bool,
        terminated: bool,
    },
    Cng,
}

/// Texts of the file that are the name of an algorithm and nothing else.
fn candidates(
    into: &mut Cryptography,
    object: &object::File,
    file: &File,
    kind: CandidateNames,
    spend: impl FnMut(usize) -> Option<()>,
) -> BTreeSet<&'static str> {
    let mut found = BTreeMap::new();
    let is_windows = object.format() == object::BinaryFormat::Pe;
    let (include_wide, terminated, extra) = match kind {
        CandidateNames::Legacy {
            include_wide,
            terminated,
        } => (include_wide, terminated, false),
        CandidateNames::Cng => (true, true, true),
    };
    let unread = texts(object, terminated, spend, |text, address| {
        if (!include_wide && address.is_none()) || text.len() > 48 || found.contains_key(text) {
            return;
        }
        let all = if extra {
            windows(text)
        } else {
            let all = spelled(text);
            if all.is_empty() && is_windows {
                windows(text)
            } else {
                all
            }
        };
        if !all.is_empty() {
            found.insert(text.to_owned(), all);
        }
    });
    for (text, all) in found {
        for (algorithm, _) in all {
            let place = Occurrence {
                evidence: Evidence::LibraryName,
                location: file.path.to_owned(),
                line: None,
                symbol: crate::printable(&super::name(&text)),
                caller: None,
                source: None,
            };
            if extra {
                into.found_native_extra(algorithm, place, NativeExtra::Cng);
            } else {
                into.found(algorithm, None, place);
            }
        }
    }
    unread
}

/// Each text in the data of a program, up to the length of a long name, and the address
/// of those in letters of one byte.
fn texts(
    object: &object::File,
    terminated: bool,
    mut spend: impl FnMut(usize) -> Option<()>,
    mut each: impl FnMut(&str, Option<u64>),
) -> BTreeSet<&'static str> {
    const MOST: usize = 128;
    let is_windows = object.format() == object::BinaryFormat::Pe;
    let mut unread = BTreeSet::new();
    let data = [
        SectionKind::ReadOnlyString,
        SectionKind::ReadOnlyData,
        SectionKind::Data,
    ];
    for section in object.sections().filter(|part| data.contains(&part.kind())) {
        let Ok(bytes) = section.data() else {
            unread.insert("has a data section that could not be read");
            continue;
        };
        if spend(bytes.len()).is_none() {
            unread.insert(WORK);
            break;
        }
        let mut next = section.address();
        for text in bytes.split_inclusive(|byte| *byte == 0) {
            let address = next;
            next = next.wrapping_add(text.len() as u64);
            let text = match text.strip_suffix(&[0]) {
                Some(text) => text,
                None if !terminated => text,
                None => break,
            };
            let begins = |first: &u8| first.is_ascii_alphanumeric() || *first == b'/';
            if (3..=MOST).contains(&text.len()) && text.first().is_some_and(begins) {
                if let Ok(text) = std::str::from_utf8(text) {
                    each(text, Some(address));
                }
            }
        }
        // Those of Windows, in letters of two bytes.
        if is_windows {
            let letters = bytes.as_chunks::<2>().0;
            for text in letters.split_inclusive(|letter| *letter == [0, 0]) {
                let text = match text.strip_suffix(&[[0, 0]]) {
                    Some(text) => text,
                    None if !terminated => text,
                    None => break,
                };
                if (2..=MOST).contains(&text.len())
                    && text
                        .iter()
                        .all(|letter| letter[1] == 0 && letter[0].is_ascii_graphic())
                {
                    let text: String = text.iter().map(|letter| char::from(letter[0])).collect();
                    each(&text, None);
                }
            }
        }
    }
    unread
}

/// The version that a library writes into what it is linked into.
pub(super) static LIBRARY_MARKS: [u8; 100] = turned(
    b"OpenSSL 1.\nOpenSSL 3.\nOpenSSL 4.\nLibreSSL \nBoringSSL\nAWS-LC \nmbed TLS \nMbed TLS \nwolfSSL \nlibgcrypt ",
);

fn built_in(bytes: &[u8]) -> Option<String> {
    let marks = mark(&LIBRARY_MARKS);
    let marks = std::str::from_utf8(&marks).ok()?;
    let marks: Vec<&str> = marks.split('\n').collect();
    let search = aho_corasick::AhoCorasick::new(&marks).ok()?;
    let found = search.find(bytes)?;
    let mark = marks[found.pattern().as_usize()];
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
    fn needs_libraries(&mut self, object: &object::File, file: &File, names: &Names) {
        for name in names
            .itself
            .clone()
            .into_iter()
            .chain([file.name().to_owned()])
        {
            if is_library(object, file) && self.keep(name.len()) {
                self.native.has.insert(name.to_ascii_lowercase());
            }
        }
        let is_apples = object.format() == object::BinaryFormat::MachO;
        let ours = |name: &&String| !is_apples || !apple::is_of_system(name);
        for name in names.needs.iter().take(MAX_NEEDS).filter(ours) {
            let name = name.rsplit(['/', '\\']).next().unwrap_or(name).to_owned();
            let known = self.native.needs.contains_key(&name) || is_plain(&name) || is_known(&name);
            if !known && self.keep(name.len() + file.path.len()) {
                self.native.needs.insert(name, file.path.to_owned());
            }
        }
    }
}

pub(super) fn finish(into: &mut Cryptography) {
    source::finish(into);
    let Later {
        needs,
        has,
        openssl,
        ..
    } = std::mem::take(&mut into.native);
    openssl.finish(into);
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

/// Libraries that are known by the names of their functions.
fn is_known(name: &str) -> bool {
    const NAMES: &[&str] = &[
        "advapi32",
        "bcrypt",
        "commoncrypto",
        "libargon2",
        "libcrypto",
        "libgcrypt",
        "libgnutls",
        "libhogweed",
        "libmbedcrypto",
        "libmbedtls",
        "libmbedx509",
        "libmd",
        "libnettle",
        "liboqs",
        "libsecp256k1",
        "libsodium",
        "libssl",
        "libtls",
        "libwolfssl",
        "ncrypt",
        "security",
    ];
    is_one_of(name, NAMES)
        || system::Library::of(name).is_some()
        || system::DEFERRED
            .iter()
            .any(|(names, _)| is_one_of(name, names))
}

/// Libraries that are known to bring no cryptography.
fn is_plain(name: &str) -> bool {
    const NAMES: &[&str] = &[
        // The C library and what belongs to it.
        "ld-linux-",
        "ld-musl-",
        "ld",
        "ld64",
        "libanl",
        "libatomic",
        "libc++",
        "libc++abi",
        "libc",
        "libc_nonshared",
        "libdl",
        "libgcc_s",
        "libgfortran",
        "libgomp",
        "libm",
        "libmvec",
        "libnsl",
        "libpthread",
        "libquadmath",
        "libresolv",
        "librt",
        "libstdc++",
        "libsystem",
        "libthread_db",
        "libunwind",
        "libutil",
        "linux-vdso",
        // Compression, text, terminals and permissions.
        "libacl",
        "libasan",
        "libattr",
        "libbrotlicommon",
        "libbrotlidec",
        "libbrotlienc",
        "libbz2",
        "libcap-ng",
        "libcap",
        "libcharset",
        "libedit",
        "libexpat",
        "libffi",
        "libform",
        "libformw",
        "libgmp",
        "libiconv",
        "libicudata",
        "libicui18n",
        "libicuio",
        "libicuuc",
        "libintl",
        "libjansson",
        "libjson-c",
        "liblz4",
        "liblzma",
        "libmenu",
        "libmenuw",
        "libmpfr",
        "libncurses",
        "libncursesw",
        "libnuma",
        "libpanel",
        "libpanelw",
        "libpcre",
        "libpopt",
        "libreadline",
        "libseccomp",
        "libselinux",
        "libsepol",
        "libtinfo",
        "libtinfow",
        "libunistring",
        "libyaml",
        "libz",
        "libzstd",
        // What every Windows has.
        "api-ms-win-",
        // Gives random numbers to every program made with Rust.
        "bcryptprimitives",
        "comctl32",
        "comdlg32",
        "dbghelp",
        "ext-ms-win-",
        "gdi32",
        "imm32",
        "iphlpapi",
        "kernel32",
        "kernelbase",
        "msvcp",
        "msvcrt",
        "ntdll",
        "ole32",
        "oleaut32",
        "powrprof",
        "psapi",
        "setupapi",
        "shell32",
        "shlwapi",
        "ucrtbase",
        "user32",
        "userenv",
        "vcruntime",
        "version",
        "winmm",
        "ws2_32",
        "wsock32",
        // And every macOS, whose frameworks have no ending.
        "appkit",
        "cocoa",
        "corefoundation",
        "coregraphics",
        "coreservices",
        "foundation",
        "iokit",
        "libobjc",
        "systemconfiguration",
    ];
    is_one_of(name, NAMES)
}

/// Whether a library has one of these names, with whatever else belongs to such
/// a name: its version, the processor and the kind of file. A name that ends in a
/// line is that of a whole group.
fn is_one_of(name: &str, all: &[&str]) -> bool {
    const PROCESSORS: &[&str] = &[
        "", "aarch64", "arm64", "dw2", "posix", "seh", "sjlj", "x64", "x86",
    ];
    let name = name.to_ascii_lowercase();
    let (name, ends) = name.split_once('.').unwrap_or((&name, "so"));
    let is_number = |part: &str| part.starts_with(|c: char| c.is_ascii_digit());
    let is_end = |part: &str| {
        ["so", "dll", "drv", "dylib", "a"].contains(&part)
            || is_number(part)
            // `libSystem.B.dylib`, and `libc.musl-x86_64.so.1`.
            || part.len() == 1
            || part.starts_with("musl-")
    };
    let is_more = |rest: &str| {
        let first = rest.starts_with(|c: char| !c.is_ascii_alphabetic());
        let known = |part: &str| is_number(part) || PROCESSORS.contains(&part);
        rest.is_empty() || first && rest.split(['-', '_']).all(known)
    };
    let is_one = |one: &&str| {
        let rest = name.strip_prefix(one);
        rest.is_some_and(|rest| one.ends_with('-') || is_more(rest))
    };
    ends.split('.').all(is_end) && all.iter().any(is_one)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_pe_and_frozen_names_each_supply_evidence() {
        let frozen = include_bytes!("../../tests/corpus/built/aot-layout-dotnet-windows.exe");
        let mut ordinary = frozen.to_vec();
        ordinary[0x200..0x240].fill(0); // The runtime header and its section table.
        ordinary[0x300..0x30c].fill(0); // The frozen string's object header.

        for (bytes, runtime_reader) in [(&ordinary[..], false), (&frozen[..], true)] {
            let file = File {
                bytes,
                path: "app.exe",
                budget: &crate::Budget::of(1 << 20),
            };
            let mut found = Cryptography::new([]);
            if runtime_reader {
                let object = object::File::parse(bytes).unwrap();
                let names = Names::read(&object, &file).unwrap();
                aot::read(&mut found, &file, &object, &names).unwrap();
            } else {
                read(&mut found, &file).unwrap();
            }
            let outcome = crate::Detector::finish(&mut found);
            assert!(
                outcome.findings.iter().any(|finding| {
                    finding["name"] == "SHA-256"
                        && finding["occurrences"].as_array().is_some_and(|places| {
                            places
                                .iter()
                                .any(|place| place["evidence"] == "library-name")
                        })
                }),
                "runtime reader: {runtime_reader}"
            );
        }
    }

    #[test]
    fn a_windows_import_pays_for_each_retained_copy_only_once() {
        let budget = crate::Budget::new(1 << 20);
        budget.begin(0);
        let file = File {
            path: "demo.exe",
            bytes: &[],
            budget: &budget,
        };
        for delayed in [false, true] {
            let mut names = Names::default();
            let name = b"DemoCall";
            // Each index, including the delay-load index when used, owns one copy.
            let mut room = (2 + usize::from(delayed)) * (name.len() + 64);
            for _ in 0..2 {
                names
                    .windows(Some(name), "demo.dll", delayed, &file, &mut room)
                    .unwrap();
                assert_eq!(room, 0);
            }
            assert_eq!(
                names.windows(Some(b"AnotherCall"), "demo.dll", delayed, &file, &mut room),
                Err(MORE_NAMES.into())
            );
            assert_eq!(names.calls.len(), 1);
            assert_eq!(names.owners.len(), 1);
            assert_eq!(names.delayed.len(), usize::from(delayed));
        }
    }

    #[test]
    fn a_library_is_known_by_its_whole_name() {
        for name in [
            "libcrypto.so.3",
            "libcrypto.1.1.dylib",
            "libcrypto-3-x64.dll",
            "libssl.so.1.0.0",
            "bcrypt.dll",
            "BCRYPT.DLL",
            "Security",
            "libsodium-23.dll",
        ] {
            assert!(is_known(name) && !is_plain(name), "{name}");
        }
        for name in [
            "libc.so.6",
            "libc-2.31.so",
            "libc.musl-x86_64.so.1",
            "ld-linux-x86-64.so.2",
            "libstdc++.so.6",
            "libgcc_s_seh-1.dll",
            "libSystem.B.dylib",
            "libpcre2-8.so.0",
            "libicuuc.so.74",
            "VCRUNTIME140_1.dll",
            "api-ms-win-crt-heap-l1-1-0.dll",
        ] {
            assert!(is_plain(name) && !is_known(name), "{name}");
        }
        for name in [
            "libsslx.so",
            "libc.evil.so",
            "libc-evil.so",
            "securityagent.so",
            "libcfoo.so",
        ] {
            assert!(!is_plain(name) && !is_known(name), "{name}");
        }
    }
}
