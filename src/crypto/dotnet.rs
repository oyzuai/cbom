//! .NET assemblies. Each one has a table of the members it uses from others
//! (ECMA-335, partition II), and .NET has one type for each algorithm.

mod addresses;
mod api;
pub(super) mod basic;
mod checks;
mod commands;
mod declare;
mod derives;
pub(super) mod fsharp;
mod libraries;
mod numbers;
pub(super) mod pages;
mod portable;
mod runtime;
pub(super) mod sidecar;
mod source;
mod tokens;

pub(super) use basic::{starts_xml, xml_literal};
pub(super) use source::{
    basic_project, follow as finish, project, read as source, unread_input, DotnetSource, Files,
};

use addresses::Shape;

use super::{
    address::{Address, ADDRESS, HANDED},
    algorithms::{bouncy_castle, hash, hmac, named, size, tls, Algorithm},
    checks::MAYBE,
    derivations, name as short, rust, settings, without_end, Cryptography, Evidence, File,
    Occurrence, TlsVersions, WorkValue, LIBRARY,
};
use crate::{join::within, Budget, SPENT};
use runtime::Version;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    rc::Rc,
};

/// The table of members, as the first byte of a reference to one.
const MEMBER: u32 = 0x0a00_0000;
const TYPE: u32 = 0x0100_0000;
/// A method with the types that it is used with.
const CHOSEN_METHOD: u32 = 0x2b00_0000;
const METHOD: u32 = 0x0600_0000;
const FIELD: u32 = 0x0400_0000;
const CRYPTOGRAPHY: &str = "System.Security.Cryptography";
const CERTIFICATES: &str = "System.Security.Cryptography.X509Certificates";
const BOUNCY_CASTLE: &str = "Org.BouncyCastle.";
/// How much is read of all commands that are started.
const MAX_STARTED: usize = 64 << 20;
const DAMAGED: &str = "is not an assembly that can be read";
/// What Windows allows, and compilers make under ten.
const MAX_SECTIONS: usize = 96;
/// Libraries of other languages, by the names that .NET code calls them by.
const NATIVE: &[&str] = &[
    "bcrypt.dll",
    "ncrypt.dll",
    "crypt32.dll",
    "bcrypt",
    "ncrypt",
    "crypt32",
];
const NATIVE_STARTS: &[&str] = &[
    "libcrypto",
    "libssl",
    "libsodium",
    "libgcrypt",
    "libmbedcrypto",
];
/// Only in the small program that starts an assembly beside it.
const LAUNCHER: &[u8] = b"hostfxr_main_startupinfo";

/// Whether a library that isn't .NET's is one for cryptography.
pub(super) fn is_native(name: &str) -> bool {
    // Without the ending, types are called so too, but not in small letters.
    NATIVE.contains(&name)
        || name.contains('.') && NATIVE.contains(&&*name.to_ascii_lowercase())
        || NATIVE_STARTS.iter().any(|start| name.starts_with(start))
}

fn calls_native(names: &str) -> String {
    format!(
        "names native libraries for cryptography, and what it asks them for is not read: {names}"
    )
}

pub(super) fn is_assembly(bytes: &[u8]) -> bool {
    Image::read(bytes).is_some()
}

/// It starts an assembly from its own folder or from behind itself, which is a
/// file of its own here.
pub(super) fn is_launcher(bytes: &[u8]) -> bool {
    crate::contains(bytes, LAUNCHER)
}

fn u16_at(bytes: &[u8], at: usize) -> Option<usize> {
    let value = bytes.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes(value.try_into().ok()?).into())
}

fn u32_at(bytes: &[u8], at: usize) -> Option<usize> {
    let value = bytes.get(at..at.checked_add(4)?)?;
    usize::try_from(u32::from_le_bytes(value.try_into().ok()?)).ok()
}

/// The parts of the file, by the addresses they have when it is loaded.
struct Image<'a> {
    bytes: &'a [u8],
    /// The table of sections, and how many there are.
    table: usize,
    sections: usize,
    /// The description of the assembly, from its `BSJB` on.
    metadata: &'a [u8],
}

impl<'a> Image<'a> {
    fn read(bytes: &'a [u8]) -> Option<Self> {
        let pe = u32_at(bytes, 0x3c)?;
        if !bytes.starts_with(b"MZ") || bytes.get(pe..pe.checked_add(4)?)? != b"PE\0\0" {
            return None;
        }
        let optional = pe + 24;
        let directories = optional
            + match u16_at(bytes, optional)? {
                0x10b => 96,
                0x20b => 112,
                _ => return None,
            };
        let mut image = Self {
            bytes,
            table: optional + u16_at(bytes, pe + 20)?,
            sections: u16_at(bytes, pe + 6)?,
            metadata: &[],
        };
        if image.sections > MAX_SECTIONS {
            return None;
        }
        let header = image.at(u32_at(bytes, directories + 14 * 8).filter(|at| *at > 0)?)?;
        image.metadata = image.at(u32_at(header, 8)?)?;
        image.metadata.starts_with(b"BSJB").then_some(image)
    }

    fn at(&self, address: usize) -> Option<&'a [u8]> {
        (0..self.sections).find_map(|index| {
            let section = self.table + index * 40;
            let start = u32_at(self.bytes, section + 12)?;
            let length = u32_at(self.bytes, section + 16)?;
            let inside = address.checked_sub(start).filter(|at| *at < length)?;
            let at = u32_at(self.bytes, section + 20)?.checked_add(inside)?;
            self.bytes.get(at..)
        })
    }

    /// The instructions of a method.
    fn code(&self, address: usize) -> Option<&'a [u8]> {
        let body = self.at(address)?;
        let first = usize::from(*body.first()?);
        if first & 3 == 2 {
            return body.get(1..1 + (first >> 2));
        }
        let start = (u16_at(body, 0)? >> 12) * 4;
        body.get(start..start.checked_add(u32_at(body, 4)?)?)
    }
}

/// A member of a type in another assembly.
struct Member {
    // Code can use one member everywhere, so long names are shortened here.
    namespace: String,
    kind: String,
    name: String,
    /// How many arguments it takes.
    arguments: Option<usize>,
    /// The last of these says yes or no.
    ends_with_choice: bool,
    /// Whether it takes one of the newer types, such as `HashAlgorithmName`.
    /// Without one, a method is from before there was a choice.
    takes_value_type: bool,
    protocol_argument: Option<usize>,
    library_options_known: bool,
}

/// A type of the assembly itself.
struct Kind {
    space: String,
    /// With the namespace in front.
    symbol: String,
    /// The algorithm that it is by its name.
    algorithm: Option<Algorithm>,
}

/// A method of the assembly itself.
struct Method<'a> {
    /// The number that code has for it.
    token: u32,
    /// It returns a cipher, of this kind if the type says that.
    gives: Option<Option<Algorithm>>,
    /// What says it if this is asked whether a certificate will do.
    asked: Option<&'static str>,
    kind: Rc<Kind>,
    name: String,
    /// Who can call it, and whether another can take its place (II.23.1.10).
    flags: usize,
    code: &'a [u8],
}

impl Method<'_> {
    fn caller(&self) -> String {
        short(&format!("{}.{}", self.kind.symbol, within(&self.name)))
    }
}

/// Why some method could not be read.
#[derive(Default)]
struct Broken {
    /// Its address leads nowhere, or its code ends in the middle.
    code: bool,
    /// It has code for a processor.
    native: bool,
}

struct Assembly<'a> {
    broken: Broken,
    identity: Option<(&'a str, [usize; 4])>,
    /// The native libraries for cryptography that it calls.
    native: Vec<&'a str>,
    /// What it uses from others, by the number its code has for each.
    members: BTreeMap<u32, Member>,
    /// The highest of these numbers.
    last: u32,
    /// What each method takes, by its number, also where whose it is isn't known.
    shapes: BTreeMap<u32, Rc<Shape>>,
    /// The methods that are used with types of one's choice, in their table's
    /// order: `For<IApi>`.
    chosen: Vec<u32>,
    /// Borrow each generic argument list instead of copying the same list
    /// for every member that names it.
    given: BTreeMap<u32, &'a [u8]>,
    /// Framework types with a known constructor, by TypeRef token.
    makeable: BTreeMap<u32, &'a str>,
    methods: Vec<Method<'a>>,
    /// The texts in its code.
    texts: &'a [u8],
    /// Members of lists, whose type says what is in them, by their numbers: the type's
    /// name without that, and theirs.
    generic: BTreeMap<u32, (String, String)>,
    /// What the fields start with that have a table in the file, by their numbers.
    data: BTreeMap<u32, &'a [u8]>,
    /// The line of .NET it was compiled for, such as 11.0.
    made_for: Option<Version>,
}

impl Assembly<'_> {
    /// The method that is meant, whatever types it is used with.
    fn meant(&self, token: u32) -> u32 {
        match (token >> 24, (token & 0x00ff_ffff).checked_sub(1)) {
            (0x2b, Some(row)) => self.chosen.get(row as usize).copied().unwrap_or(token),
            _ => token,
        }
    }

    /// What a method of its own is called.
    fn name_of(&self, token: u32) -> &str {
        let at = self
            .methods
            .binary_search_by_key(&token, |method| method.token);
        at.map_or("", |at| &self.methods[at].name)
    }

    /// The first letters of a text, which can be of any length.
    fn start(&self, token: u32) -> String {
        let at = (token & 0x00ff_ffff) as usize;
        let text = self.texts.get(at..).unwrap_or_default();
        let (from, length) = compressed(text).unwrap_or_default();
        let text = text.get(from..).unwrap_or_default();
        let units = text[..text.len().min(length).min(64)].as_chunks::<2>().0;
        let units = units.iter().map(|unit| u16::from_le_bytes(*unit));
        char::decode_utf16(units)
            .map(|letter| letter.unwrap_or('?'))
            .collect()
    }

    /// The bytes of a text, two for each character. Settings are shorter.
    fn whole(&self, token: u32) -> &[u8] {
        let at = (token & 0x00ff_ffff) as usize;
        let text = self.texts.get(at..).unwrap_or_default();
        let (from, length) = compressed(text).unwrap_or_default();
        let text = text.get(from..).unwrap_or_default();
        text.get(..length.min(4096)).unwrap_or_default()
    }

    /// The text that code has this number for, unless it is longer than any
    /// name of an algorithm.
    fn text(&self, token: u32) -> Option<String> {
        let at = usize::try_from(token & 0x00ff_ffff).ok()?;
        let text = self.texts.get(at..)?;
        let (from, length) = compressed(text).filter(|(_, length)| *length < 256)?;
        // Two bytes for each character, and one more at the end.
        let units = text.get(from..from + length)?.as_chunks::<2>().0;
        let units = units.iter().map(|unit| u16::from_le_bytes(*unit));
        char::decode_utf16(units).collect::<Result<_, _>>().ok()
    }
}

/// The tables whose rows can have attributes.
const HAS_ATTRIBUTES: &[usize] = &[
    0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0a, 0x00, 0x0e, 0x17, 0x14, 0x11, 0x1a, 0x1b, 0x20, 0x23,
    0x26, 0x27, 0x28, 0x2a, 0x2c, 0x2b,
];

fn assembly<'a>(image: &Image<'a>, budget: &Budget) -> Option<Assembly<'a>> {
    let metadata = image.metadata;
    let mut at = 16 + u32_at(metadata, 12)?;
    let (mut tables, mut strings, mut blobs) = (None, None, None);
    let mut texts = &[][..];
    let streams = u16_at(metadata, at + 2)?;
    at += 4;
    for _ in 0..streams {
        let content = metadata.get(u32_at(metadata, at)?..)?;
        let name = metadata.get(at + 8..)?;
        let length = name.iter().position(|byte| *byte == 0)?;
        match &name[..length] {
            b"#~" => tables = Some(content),
            b"#Strings" => strings = Some(content),
            b"#Blob" => blobs = Some(content),
            b"#US" => texts = content,
            _ => {}
        }
        at += 8 + (length + 4) / 4 * 4;
    }
    let (tables, strings) = (tables?, strings?);
    let present = (u32_at(tables, 8)? as u64) | (u32_at(tables, 12)? as u64) << 32;
    let mut rows = [0_usize; 64];
    let mut at = 24;
    for (table, count) in rows.iter_mut().enumerate() {
        if present >> table & 1 == 1 {
            *count = u32_at(tables, at)?;
            at += 4;
        }
    }
    let heaps = *tables.get(6)?;
    // Some compilers leave four more bytes here.
    at += if heaps & 0x40 == 0 { 0 } else { 4 };
    let heap = |bit: u8| if heaps & bit == 0 { 2 } else { 4 };
    let (string, guid, blob) = (heap(1), heap(2), heap(4));
    // A reference is as wide as the largest table it can point into needs.
    let to = |tag: u32, into: &[usize]| {
        let most = into.iter().map(|table| rows[*table]).max().unwrap_or(0);
        if most < 1 << (16 - tag) {
            2
        } else {
            4
        }
    };
    let type_or_ref = to(2, &[0x02, 0x01, 0x1b]);
    let scope = to(2, &[0x00, 0x1a, 0x23, 0x01]);
    let parent = to(3, &[0x02, 0x01, 0x1a, 0x06, 0x1b]);
    let widths = [
        2 + string + 3 * guid,
        scope + 2 * string,
        4 + 2 * string + type_or_ref + to(0, &[0x04]) + to(0, &[0x06]),
        to(0, &[0x04]),
        2 + string + blob,
        to(0, &[0x06]),
        8 + string + blob + to(0, &[0x08]),
        to(0, &[0x08]),
        4 + string,
        to(0, &[0x02]) + type_or_ref,
        parent + string + blob,
        2 + to(2, &[0x04, 0x08, 0x17]) + blob,
        to(5, HAS_ATTRIBUTES) + to(3, &[0x06, 0x0a]) + blob,
        to(1, &[0x04, 0x08]) + blob,
        2 + to(2, &[0x02, 0x06, 0x20]) + blob,
        6 + to(0, &[0x02]),
        4 + to(0, &[0x04]),
        blob,
        to(0, &[0x02]) + to(0, &[0x14]),
        to(0, &[0x14]),
        2 + string + type_or_ref,
        to(0, &[0x02]) + to(0, &[0x17]),
        to(0, &[0x17]),
        2 + string + blob,
        2 + to(0, &[0x06]) + to(1, &[0x14, 0x17]),
        to(0, &[0x02]) + 2 * to(1, &[0x06, 0x0a]),
        string,
        blob,
        2 + to(1, &[0x04, 0x06]) + string + to(0, &[0x1a]),
        4 + to(0, &[0x04]),
        8,
        4,
        16 + blob + 2 * string,
        4,
        12,
        12 + 2 * blob + 2 * string,
        4 + to(0, &[0x23]),
        12 + to(0, &[0x23]),
        4 + string + blob,
        8 + 2 * string + to(2, &[0x26, 0x23, 0x27]),
        8 + string + to(2, &[0x26, 0x23, 0x27]),
        2 * to(0, &[0x02]),
        4 + to(1, &[0x02, 0x06]) + string,
        to(1, &[0x06, 0x0a]) + blob,
    ];
    let start = |table: usize| -> usize {
        at + (0..table)
            .map(|before| rows[before] * widths[before])
            .sum::<usize>()
    };
    let read = |at: usize, width: usize| {
        if width == 2 {
            u16_at(tables, at)
        } else {
            u32_at(tables, at)
        }
    };
    let text = |at: usize| {
        let text = strings.get(read(at, string)?..)?;
        let length = text.iter().position(|byte| *byte == 0)?;
        // Any number of rows can lead to the same long text.
        budget.spend(length + 1)?;
        std::str::from_utf8(&text[..length]).ok()
    };
    let signature = |at: usize| {
        let signature = blobs?.get(read(at, blob)?..)?;
        let (from, length) = compressed(signature)?;
        signature.get(from..from.checked_add(length)?)
    };
    // Any number of members can have the same one, by its place.
    let mut known = HashMap::new();
    let mut shape = |at: usize| -> Option<Rc<Shape>> {
        let found = known.entry(read(at, blob)?).or_insert_with(|| {
            let signature = signature(at)?;
            budget.spend(8 * signature.len())?;
            Shape::read(signature).map(Rc::new)
        });
        found.clone()
    };
    // Whether the signature says that the method returns a cipher, and which.
    let gives_cipher = |at: usize| {
        let signature = signature(at)?;
        let signature = signature.get(1..)?;
        // How many arguments there are, then the type, where 0x12 is a class.
        let returns = signature.get(compressed(signature)?.0..)?;
        let class = compressed(returns.strip_prefix(&[0x12])?)?.1;
        let (tag, index) = (class & 3, class >> 2);
        if tag != 1 || index == 0 || index > rows[0x01] {
            return None;
        }
        let class = start(0x01) + (index - 1) * widths[0x01] + scope;
        let (kind, space) = (text(class)?, text(class + string)?);
        let cipher = cipher(kind);
        (space == CRYPTOGRAPHY && (kind == "SymmetricAlgorithm" || cipher.is_some()))
            .then_some(cipher)
    };
    let mut made_for = None;
    for row in 0..rows[0x23] {
        let row = start(0x23) + row * widths[0x23];
        // A damaged file can say that it has billions.
        let Some(name) = text(row + 12 + blob) else {
            break;
        };
        if name == "System.Runtime" {
            let number = |at| u32::try_from(u16_at(tables, at)?).ok();
            made_for = number(row)
                .zip(number(row + 2))
                .map(|(major, minor)| Version([major, minor, 0]));
            break;
        }
    }
    // Whether a method is told what is wrong with a certificate.
    let asked = |at: usize, name: &str, shape: &Shape| {
        if shape.arguments.len() != 4 || shape.returns_first != 0x02 {
            return None;
        }
        if name == checks::POLICY {
            return Some(checks::POLICY);
        }
        if shape.arguments[3] != 0x11 {
            return None;
        }
        let signature = signature(at)?;
        let class = (1..=4).find_map(|length| {
            let (rest, class) = signature.split_at_checked(signature.len().checked_sub(length)?)?;
            let (read, class) = compressed(class)?;
            (rest.ends_with(&[0x11]) && read == length).then_some(class)
        })?;
        let (tag, index) = (class & 3, class >> 2);
        if tag != 1 || index == 0 || index > rows[0x01] {
            return None;
        }
        let class = start(0x01) + (index - 1) * widths[0x01] + scope;
        (text(class)? == checks::ERRORS).then_some(checks::CALLBACK)
    };
    let native = strings.split(|byte| *byte == 0).filter_map(|name| {
        let name = std::str::from_utf8(name).ok()?;
        is_native(name).then_some(name)
    });
    let native: Vec<_> = native.take(8).collect();
    let mut broken = Broken::default();
    let mut makeable = BTreeMap::new();
    for row in 0..rows[0x01] {
        let at = start(0x01) + row * widths[0x01] + scope;
        let Some((kind, space)) = text(at).zip(text(at + string)) else {
            break;
        };
        if space == CRYPTOGRAPHY && by_type(kind).is_some() {
            makeable.insert(TYPE | (row as u32 + 1), kind);
        }
    }
    let mut given = BTreeMap::new();
    let (mut members, mut shapes) = (BTreeMap::new(), BTreeMap::new());
    let mut generic = BTreeMap::new();
    for row in 0..rows[0x0a] {
        let member = start(0x0a) + row * (parent + string + blob);
        let owner = read(member, parent)?;
        if let Some(shape) = shape(member + parent + string) {
            shapes.insert(MEMBER | (row as u32 + 1), shape);
        }
        // Tag 1 is a type of another assembly.
        let (tag, index) = (owner & 7, owner >> 3);
        if tag == 4 && index > 0 && index <= rows[0x1b] {
            let of = signature(start(0x1b) + (index - 1) * widths[0x1b]);
            // `Hasher<MD5CryptoServiceProvider>`, where the first is its own.
            let own = of.and_then(|of| {
                let [0x15, 0x11 | 0x12, rest @ ..] = of else {
                    return None;
                };
                let (length, kind) = compressed(rest)?;
                // The generic type itself is defined in this assembly.
                (kind & 3 == 0 && kind != 0).then(|| &rest[length..])
            });
            // One that is there already was told where it was made.
            let has_this = signature(member + parent + string)
                .and_then(<[u8]>::first)
                .is_some_and(|first| first & 0x20 != 0);
            if !has_this || text(member + parent)? == ".ctor" {
                if let Some(types) = own.filter(|_| !makeable.is_empty()) {
                    given.insert(MEMBER | (row as u32 + 1), types);
                }
            }
            // `List<string>`: the list itself, and then what is in it.
            let of = of.and_then(|of| compressed(of.strip_prefix(&[0x15, 0x12])?));
            let of = of.filter(|(_, of)| of & 3 == 1 && of >> 2 > 0 && of >> 2 <= rows[0x01]);
            if let Some((_, of)) = of {
                let of = start(0x01) + ((of >> 2) - 1) * widths[0x01] + scope;
                if text(of + string)?.starts_with("System.Collections.") {
                    let names = (short(text(of)?), short(text(member + parent)?));
                    generic.insert(MEMBER | (row as u32 + 1), names);
                }
            }
        }
        let index = if tag == 1 {
            index
        } else if tag == 4 && index > 0 && index <= rows[0x1b] {
            let of = signature(start(0x1b) + (index - 1) * widths[0x1b]);
            let Some((_, of)) = of.and_then(|of| compressed(of.strip_prefix(&[0x15, 0x12])?))
            else {
                continue;
            };
            if of & 3 != 1 || of >> 2 == 0 || of >> 2 > rows[0x01] {
                continue;
            }
            let owner = start(0x01) + ((of >> 2) - 1) * widths[0x01] + scope;
            if !identity_type(text(owner + string)?, text(owner)?, b"PasswordHasher`1") {
                continue;
            }
            of >> 2
        } else {
            continue;
        };
        if index == 0 || index > rows[0x01] {
            return None;
        }
        let owner = start(0x01) + (index - 1) * widths[0x01] + scope;
        let signature = signature(member + parent + string).unwrap_or_default();
        budget.spend(signature.len() / 16)?;
        let mut reference = Member {
            namespace: short(text(owner + string)?),
            kind: short(text(owner)?),
            name: short(text(member + parent)?),
            arguments: signature
                .get(1..)
                .and_then(|rest| Some(compressed(rest)?.1)),
            ends_with_choice: signature.ends_with(&[0x02]),
            takes_value_type: signature.contains(&0x11),
            protocol_argument: None,
            library_options_known: false,
        };
        if is_tls_authentication(&reference) && reference.arguments == Some(4) {
            reference.protocol_argument = Shape::value_type_at(signature, 2)
                .filter(|kind| kind & 3 == 1 && (1..=rows[0x01]).contains(&(kind >> 2)))
                .and_then(|kind| {
                    let of = start(0x01) + ((kind >> 2) - 1) * widths[0x01] + scope;
                    (text(of)? == "SslProtocols"
                        && text(of + string)? == "System.Security.Authentication")
                        .then_some(2)
                });
        }
        members.insert(MEMBER | (row as u32 + 1), reference);
    }
    // Each type names its first method, and has all up to the next type's.
    let first = |kind: usize| {
        let row = start(0x02) + kind * widths[0x02];
        let width = to(0, &[0x06]);
        read(row + widths[0x02] - width, width)
    };
    // The types that are declared in another.
    let mut outer = BTreeMap::new();
    for row in 0..rows[0x29] {
        let width = to(0, &[0x02]);
        let row = start(0x29) + row * 2 * width;
        let pair = read(row, width).zip(read(row + width, width));
        let Some((inner, around)) = pair else { break };
        budget.spend(4)?;
        outer.insert(inner, around);
    }
    let mut kinds: Vec<Rc<Kind>> = Vec::new();
    let mut methods = Vec::new();
    for kind in 0..rows[0x02] {
        let row = start(0x02) + kind * widths[0x02];
        let (space, name) = (text(row + 4 + string)?, text(row + 4)?);
        let around = outer
            .get(&(kind + 1))
            .and_then(|at| kinds.get(at.checked_sub(1)?));
        let space = around.map_or(space, |around| &around.space);
        let algorithm = match space.starts_with(BOUNCY_CASTLE) {
            true => None,
            false => implements(name),
        };
        let (space, name) = (short(space), short(name));
        let owner = Rc::new(Kind {
            symbol: match (around, &*space) {
                (Some(around), _) => short(&format!("{}+{name}", around.symbol)),
                (_, "") => name,
                _ => format!("{space}.{name}"),
            },
            space,
            algorithm,
        });
        kinds.push(owner.clone());
        let end = if kind + 1 < rows[0x02] {
            first(kind + 1)?
        } else {
            rows[0x06] + 1
        };
        // The tables of a damaged file could name each method many times.
        if methods.len() > rows[0x06] {
            return None;
        }
        for method in first(kind)?.max(1)..end.min(rows[0x06] + 1) {
            let row = start(0x06) + (method - 1) * widths[0x06];
            // Methods without code are those of interfaces, and of others.
            let address = u32_at(tables, row)?;
            let mut is_asked = None;
            if let Some(shape) = shape(row + 8 + string) {
                if address != 0 {
                    is_asked = asked(row + 8 + string, text(row + 8)?, &shape);
                }
                shapes.insert(METHOD | u32::try_from(method).ok()?, shape);
            }
            if address == 0 {
                continue;
            }
            if u16_at(tables, row + 4)? & 3 != 0 {
                broken.native = true;
                continue;
            }
            match image.code(address) {
                Some(code) => methods.push(Method {
                    token: METHOD | u32::try_from(method).ok()?,
                    gives: gives_cipher(row + 8 + string),
                    asked: is_asked,
                    kind: owner.clone(),
                    name: short(text(row + 8)?),
                    flags: u16_at(tables, row + 6)?,
                    code,
                }),
                None => broken.code = true,
            }
        }
    }
    // How large the types are that the compiler makes for tables of any length.
    let mut sizes = BTreeMap::new();
    for row in 0..rows[0x0f] {
        let row = start(0x0f) + row * widths[0x0f];
        let size = u32_at(tables, row + 2).zip(read(row + 6, to(0, &[0x02])));
        let Some((size, kind)) = size else { break };
        budget.spend(4)?;
        sizes.insert(kind, size);
    }
    let mut data = BTreeMap::new();
    for row in 0..rows[0x1d] {
        let row = start(0x1d) + row * widths[0x1d];
        let place = u32_at(tables, row).zip(read(row + 4, to(0, &[0x04])));
        let Some((address, field)) = place else { break };
        budget.spend(4)?;
        if field == 0 || field > rows[0x04] {
            continue;
        }
        let of = signature(start(0x04) + (field - 1) * widths[0x04] + 2 + string);
        // A value of one of its own types, or a number.
        let size = match of {
            Some([0x06, 0x11, of @ ..]) => compressed(of)
                .filter(|(_, of)| of & 3 == 0)
                .and_then(|(_, of)| sizes.get(&(of >> 2)).copied()),
            Some([0x06, 0x0a | 0x0b]) => Some(8),
            Some([0x06, 0x08 | 0x09]) => Some(4),
            _ => None,
        };
        let held = image.at(address).zip(size);
        if let Some(held) = held.and_then(|(held, size)| held.get(..size)) {
            data.insert(FIELD | u32::try_from(field).ok()?, held);
        }
    }
    let mut chosen = Vec::new();
    for row in 0..rows[0x2b] {
        let method = to(1, &[0x06, 0x0a]);
        // The tables between are for types and the file itself.
        let Some(method) = read(start(0x2b) + row * widths[0x2b], method) else {
            break;
        };
        let table = if method & 1 == 0 { METHOD } else { MEMBER };
        chosen.push(table | u32::try_from(method >> 1).ok()?);
        // `Activator.CreateInstance<MD5CryptoServiceProvider>()`
        let types = signature(start(0x2b) + row * widths[0x2b] + to(1, &[0x06, 0x0a]));
        let types = types.and_then(|types| types.strip_prefix(&[0x0a]));
        if let Some(types) = types.filter(|_| !makeable.is_empty()) {
            given.insert(CHOSEN_METHOD | (row as u32 + 1), types);
        }
    }
    let identity = (rows[0x20] == 1)
        .then(|| {
            let row = start(0x20);
            let version = [
                u16_at(tables, row + 4)?,
                u16_at(tables, row + 6)?,
                u16_at(tables, row + 8)?,
                u16_at(tables, row + 10)?,
            ];
            Some((text(row + 16 + blob)?, version))
        })
        .flatten();
    broken.code |= rows[0x20] > 0 && identity.is_none();
    Some(Assembly {
        broken,
        identity,
        shapes,
        chosen,
        given,
        makeable,
        native,
        members,
        last: MEMBER | u32::try_from(rows[0x0a]).ok()?,
        methods,
        texts,
        generic,
        data,
        made_for,
    })
}

/// A number in a signature: how many bytes it takes, and what it is.
fn compressed(bytes: &[u8]) -> Option<(usize, usize)> {
    let at = |index: usize| bytes.get(index).map(|byte| usize::from(*byte));
    Some(match at(0)? {
        first @ 0..0x80 => (1, first),
        first @ 0x80..0xc0 => (2, (first & 0x3f) << 8 | at(1)?),
        first => (
            4,
            (first & 0x1f) << 24 | at(1)? << 16 | at(2)? << 8 | at(3)?,
        ),
    })
}

/// What of a method's code is of interest here.
#[derive(Debug, PartialEq)]
enum Step {
    Number(i32),
    Text(u32),
    /// Another method is called, or passed on.
    Member(u32),
    /// `typeof(MD5CryptoServiceProvider)`
    Type(u32),
    /// A variable of the method is read, or set.
    Load(usize),
    Store(usize),
    Other,
    /// What stands here is no instruction, or only half of one.
    Broken,
}

/// The instructions of a method (ECMA-335, partition III).
fn steps(code: &[u8]) -> impl Iterator<Item = Step> + '_ {
    steps_at(code).map(|(_, step)| step)
}

fn steps_at(code: &[u8]) -> impl Iterator<Item = (usize, Step)> + '_ {
    let mut at = 0;
    std::iter::from_fn(move || {
        if at >= code.len() {
            return None;
        }
        let read = step(code, at).filter(|(next, _)| *next <= code.len());
        let (next, step) = read.unwrap_or((code.len(), Step::Broken));
        Some((std::mem::replace(&mut at, next), step))
    })
}

/// Where the instruction after this one is.
fn step_at(code: &[u8], at: usize) -> Option<usize> {
    step(code, at).map(|(next, _)| next)
}

/// Where the jumps of a method lead that can leave something on the stack.
fn jumps(code: &[u8]) -> BTreeSet<usize> {
    let mut all = BTreeSet::new();
    let mut at = 0;
    while let Some(next) = step_at(code, at) {
        match code[at] {
            opcode @ 0x2b..=0x44 => {
                all.extend(addresses::target(code, at, next, opcode < 0x38));
            }
            0x45 => {
                let (ways, _) = code.get(at + 5..next).unwrap_or_default().as_chunks();
                let by = ways.iter().map(|way| i32::from_le_bytes(*way));
                all.extend(by.filter_map(|by| next.checked_add_signed(by as isize)));
            }
            _ => {}
        }
        at = next;
    }
    all
}

/// One instruction, and where the next one is.
fn step(code: &[u8], at: usize) -> Option<(usize, Step)> {
    let opcode = *code.get(at)?;
    let operand = at + 1;
    let (length, step) = match opcode {
        // Numbers from -1 to 8 have instructions of their own.
        0x15..=0x1e => (0, Step::Number(i32::from(opcode) - 0x16)),
        0x1f => (1, Step::Number((*code.get(operand)? as i8).into())),
        0x20 => (4, Step::Number(u32_at(code, operand)? as u32 as i32)),
        0x28 | 0x6f | 0x73 => (4, Step::Member(u32_at(code, operand)? as u32)),
        0xd0 => (4, Step::Type(u32_at(code, operand)? as u32)),
        0x72 => (4, Step::Text(u32_at(code, operand)? as u32)),
        0x06..=0x09 => (0, Step::Load(usize::from(opcode) - 0x06)),
        0x0a..=0x0d => (0, Step::Store(usize::from(opcode) - 0x0a)),
        0x11 => (1, Step::Load((*code.get(operand)?).into())),
        0x13 => (1, Step::Store((*code.get(operand)?).into())),
        0x0e..=0x10 | 0x12 | 0x2b..=0x37 | 0xde => (1, Step::Other),
        0x22 | 0x27 | 0x29 | 0x38..=0x44 | 0x70 | 0x71 | 0x74 | 0x75 | 0x79 => (4, Step::Other),
        0x7b..=0x81 | 0x8c | 0x8d | 0x8f | 0xa3..=0xa5 | 0xc2 | 0xc6 | 0xdd => (4, Step::Other),
        0x21 | 0x23 => (8, Step::Other),
        0x45 => (
            u32_at(code, operand)?.checked_mul(4)?.checked_add(4)?,
            Step::Other,
        ),
        0xfe => match *code.get(operand)? {
            0x06 | 0x07 => (5, Step::Member(u32_at(code, operand + 1)? as u32)),
            0x0c => (3, Step::Load(u16_at(code, operand + 1)?)),
            0x0e => (3, Step::Store(u16_at(code, operand + 1)?)),
            0x09..=0x0b | 0x0d => (3, Step::Other),
            0x12 | 0x19 => (2, Step::Other),
            0x15 | 0x16 | 0x1c => (5, Step::Other),
            0x00..=0x05 | 0x0f | 0x11 | 0x13 | 0x14 | 0x17 | 0x18 | 0x1a | 0x1d | 0x1e => {
                (1, Step::Other)
            }
            _ => return None,
        },
        // Numbers that no instruction has.
        0x24
        | 0x77
        | 0x78
        | 0xa6..=0xb2
        | 0xbb..=0xc1
        | 0xc4
        | 0xc5
        | 0xc7..=0xcf
        | 0xe1..=0xfd
        | 0xff => return None,
        _ => (0, Step::Other),
    };
    Some((operand.checked_add(length)?, step))
}

pub(super) fn read(into: &mut Cryptography, file: &File) -> Result<(), &'static str> {
    let result = read_il(into, file);
    into.sidecars.site = None;
    result
}

fn read_il(into: &mut Cryptography, file: &File) -> Result<(), &'static str> {
    let image = Image::read(file.bytes).ok_or(DAMAGED)?;
    let assembly = assembly(&image, file.budget).ok_or(DAMAGED)?;
    let sidecar = portable::identifier(&image);
    let lines = portable::embedded(&image, file.budget).unwrap_or_else(|why| {
        into.missed(file.path, why);
        Default::default()
    });
    if let Some((name, [major, minor, build, revision])) = assembly.identity {
        use super::libraries::{add, Kind, Origin};
        let version = format!("{major}.{minor}.{build}.{revision}");
        add(
            into,
            file,
            Kind::Nuget,
            name,
            &version,
            file.path,
            Origin::Assembly,
        );
    }
    if assembly.broken.code {
        into.missed(file.path, "has methods whose code could not be read");
    }
    if assembly.broken.native {
        into.missed(
            file.path,
            "has methods in native code, which is not read yet",
        );
    }
    if !assembly.native.is_empty() {
        let names = assembly.native.join(", ");
        into.missed(file.path, calls_native(&names));
    }
    runtime::read(into, file, assembly.made_for);
    if into.keep(file.path.len()) {
        into.assemblies.insert(without_end(file.path).to_owned());
    }
    let name = without_end(file.name()).to_lowercase();
    let platform = ["system.", "microsoft."]
        .iter()
        .any(|prefix| name.starts_with(prefix));
    let evidence = if platform || into.packages.contains(&name) {
        Evidence::DependencyCall
    } else {
        Evidence::OwnCall
    };
    let (mut library, mut broken) = (false, false);
    // The methods of its own that make a cipher of one kind and return it.
    let mut made = BTreeMap::new();
    for method in &assembly.methods {
        let Some(gives) = method.gives else { continue };
        file.budget.spend(4 * method.code.len()).ok_or(SPENT)?;
        let mut ciphers = steps(method.code).filter_map(|step| match step {
            Step::Member(token) => {
                let member = assembly.members.get(&token)?;
                let makes = matches!(&*member.name, "Create" | ".ctor");
                (makes && member.namespace == CRYPTOGRAPHY).then(|| cipher(&member.kind))?
            }
            _ => None,
        });
        let first = ciphers.next();
        let only = first.filter(|first| ciphers.all(|other| other == *first));
        if let Some(cipher) = only.or(gives) {
            made.insert(method.token, cipher);
        }
    }
    // The types of its own that are an algorithm by their name.
    let own: BTreeMap<u32, (Algorithm, &str)> = assembly
        .methods
        .iter()
        .filter(|method| method.name == ".ctor")
        .filter_map(|method| Some((method.token, (method.kind.algorithm?, &*method.kind.symbol))))
        .collect();
    let types: BTreeMap<_, _> = own.values().map(|(own, symbol)| (*symbol, *own)).collect();
    if !types.is_empty() {
        into.missed(file.path, OWN);
    }
    for (symbol, algorithm) in &types {
        let place = Occurrence {
            evidence: Evidence::LibraryName,
            location: file.path.to_owned(),
            line: None,
            symbol: (*symbol).to_owned(),
            caller: None,
            source: None,
        };
        into.found(*algorithm, None, place);
    }
    let marked = numbers::of_assembly(&assembly, file.budget).ok_or(SPENT)?;
    let marked = marked
        .into_iter()
        .map(|(kind, name)| (kind, name, numbers::symbol(name)));
    let derives = derives::of_assembly(&assembly, file.budget).ok_or(SPENT)?;
    let derives = derives
        .into_iter()
        .map(|(kind, name)| (kind, name, derivations::symbol(name)));
    for (kind, name, symbol) in marked.chain(derives) {
        if kind.space.starts_with(BOUNCY_CASTLE) {
            continue;
        }
        file.budget.spend(kind.symbol.len()).ok_or(SPENT)?;
        // Nothing shows that anything uses it.
        let place = Occurrence {
            evidence: if super::marks::presence_only(name) {
                Evidence::Linked
            } else {
                Evidence::LibraryName
            },
            location: file.path.to_owned(),
            line: None,
            symbol,
            caller: Some(kind.symbol.clone()),
            source: None,
        };
        let algorithm = rust::algorithm(name).expect("marks have known names");
        into.found(algorithm, None, place);
    }
    let mut library_gaps = libraries::Gaps::default();
    // The calls that stretch a password, and what each was told as.
    let mut derived = Vec::new();
    let mut key_derivations = Vec::new();
    let pbkdf2 = named("PBKDF2").expect("known password derivation");
    for (index, method) in assembly.methods.iter().enumerate() {
        let kind = &method.kind;
        // It contains every algorithm it offers, which says nothing about use.
        if kind.space.starts_with(BOUNCY_CASTLE) {
            library = true;
            continue;
        }
        // Any number of methods can have the same code.
        file.budget
            .spend(4 * method.code.len() + kind.symbol.len() + method.name.len())
            .ok_or(SPENT)?;
        let caller = method.caller();
        let mut reader = Reader {
            into,
            library_gaps: &mut library_gaps,
            place: Occurrence {
                evidence,
                location: file.path.to_owned(),
                line: None,
                symbol: String::new(),
                caller: Some(caller),
                source: None,
            },
            curve: None,
            digest: None,
            cipher: None,
            derived: None,
        };
        let mut reads_derivation = false;
        if evidence == Evidence::OwnCall {
            for found in checks::found(&assembly, method, file.budget).ok_or(SPENT)? {
                reader.unchecked(&found);
            }
        }
        let mut text = None;
        // Offset of the last literal and the number of boolean constants
        // immediately following it, for Type.GetType(string, bool[, bool]).
        let mut literal: Option<(usize, usize)> = None;
        // Where jumps of the method lead, once a text needs it.
        let mut joins = None;
        let mut number = None;
        // The numbers that each variable was set to, where each bit has a
        // meaning, and what the last instruction read of them.
        let mut variables = BTreeMap::new();
        let mut bits = 0;
        for (offset, step) in steps_at(method.code) {
            reader.into.sidecars.site = None;
            if matches!(step, Step::Member(_)) {
                reader.into.sidecars.site = sidecar.map(|id| (id, method.token, offset));
                reader.place.source = lines.at(method.token, offset, file.budget);
            }
            broken |= step == Step::Broken;
            if let Step::Member(token) = step {
                if let Some(cipher) = made.get(&token) {
                    reader.cipher = Some(*cipher);
                }
                match assembly.members.get(&token) {
                    Some(member) if key_derivation(member) => {
                        if method.code[offset] == 0x28 {
                            let mut place = reader.place.clone();
                            place.symbol = "KeyDerivation.Pbkdf2".to_owned();
                            reader.into.found(pbkdf2, None, place);
                            let at = (index, offset);
                            file.budget.spend(std::mem::size_of_val(&at)).ok_or(SPENT)?;
                            key_derivations.push(at);
                            reads_derivation = true;
                        } else {
                            reader.unsure(member, "is not followed as a direct call");
                        }
                    }
                    Some(member)
                        if bcrypt_type(&member.namespace, &member.kind)
                            && method.code[offset] != 0x28 =>
                    {
                        reader.unsure(member, "is not followed as a direct call");
                    }
                    Some(member)
                        if identity_password(member)
                            && !matches!(method.code[offset], 0x28 | 0x6f | 0x73) =>
                    {
                        reader.unsure(member, "is not followed as a direct call");
                    }
                    Some(member) => {
                        file.budget
                            .spend(member.namespace.len() + member.kind.len() + member.name.len())
                            .ok_or(SPENT)?;
                        // `isOld ? "SHA-1" : "SHA-256"` leaves one of two.
                        let lookup = member.namespace == "System"
                            && member.kind == "Type"
                            && member.name == "GetType";
                        let argument = literal.filter(|&(_, flags)| {
                            if !lookup {
                                return flags == 0;
                            }
                            assembly.shapes.get(&token).is_some_and(|shape| {
                                shape.arguments.len() == flags + 1
                                    && shape.arguments[0] == 0x0e
                                    && shape.arguments[1..].iter().all(|&arg| arg == 2)
                            })
                        });
                        let argument_text = if let Some((start, _)) = argument {
                            if joins.is_none() {
                                file.budget.spend(4 * method.code.len()).ok_or(SPENT)?;
                            }
                            let joins = joins.get_or_insert_with(|| jumps(method.code));
                            text.as_deref()
                                .filter(|_| joins.range(start + 1..=offset).next().is_none())
                        } else {
                            None
                        };
                        if lookup {
                            if let Some(text) = argument_text {
                                reader.reflected(text);
                            }
                        }
                        let argument_text = argument_text.filter(|_| !lookup);
                        reader.member(member, number, bits, text.as_deref(), argument_text, None);
                        if let Some(algorithm) = reader.derived.take() {
                            reads_derivation |= member.namespace == CRYPTOGRAPHY
                                && matches!(method.code[offset], 0x28 | 0x6f | 0x73);
                            let work = ((index, offset), token, algorithm);
                            file.budget
                                .spend(std::mem::size_of_val(&work))
                                .ok_or(SPENT)?;
                            derived.push(work);
                        }
                    }
                    None => broken |= token > assembly.last && token >> 24 == MEMBER >> 24,
                }
            }
            if let Step::Member(token) = step {
                // One algorithm that is made of another is still one.
                let made = own
                    .get(&token)
                    .filter(|_| !types.contains_key(&*kind.symbol));
                if let Some((algorithm, symbol)) = made {
                    let mut place = reader.place.clone();
                    place.symbol = (*symbol).to_owned();
                    reader.into.found(*algorithm, None, place);
                }
            }
            match step {
                Step::Member(token) => {
                    if let Some(types) = assembly.given.get(&token) {
                        file.budget.spend(4 * types.len()).ok_or(SPENT)?;
                        let mut names = BTreeSet::new();
                        let read = addresses::type_arguments(types, |token| {
                            if let Some(&name) = assembly.makeable.get(&token) {
                                names.insert(name);
                            }
                        });
                        if read.is_none() {
                            broken = true;
                        } else {
                            for name in names {
                                file.budget.spend(name.len()).ok_or(SPENT)?;
                                reader.names(name);
                            }
                        }
                    }
                }
                Step::Type(token) => {
                    if let Some(kind) = assembly.makeable.get(&token) {
                        file.budget.spend(kind.len()).ok_or(SPENT)?;
                        reader.names(kind);
                    }
                }
                _ => {}
            }
            match step {
                Step::Text(token) => {
                    text = assembly.text(token);
                    if let Some(text) = &text {
                        reader.says(text);
                    }
                }
                // `rsa.VerifyData(data, "SHA1", signature)`
                Step::Member(_) | Step::Store(_) => text = None,
                _ => {}
            }
            literal = match step {
                Step::Text(_) if text.is_some() => Some((offset, 0)),
                Step::Number(0 | 1) => literal
                    .filter(|&(_, count)| count < 2)
                    .map(|(start, count)| (start, count + 1)),
                _ => None,
            };
            if let (Step::Store(variable), Some(number)) = (&step, number) {
                *variables.entry(*variable).or_insert(0) |= number;
            }
            bits = match step {
                Step::Number(number) => number,
                Step::Load(variable) => variables.get(&variable).copied().unwrap_or(0),
                _ => 0,
            };
            number = match step {
                Step::Number(number) => Some(number),
                _ => None,
            };
        }
        reader.into.sidecars.site = None;
        if !reads_derivation && identity_password_method(&assembly, method) {
            reader.into.missed(
                file.path,
                "has an Identity password implementation without a derivation the reader can follow",
            );
        }
    }
    // Last, so that all of the above is told when this is too much.
    let openings = addresses::openings(&assembly, file.budget);
    if key_derivations.iter().any(|at| {
        !matches!(
            openings
                .as_ref()
                .and_then(|openings| openings.password.get(at))
                .and_then(|work| work.prf),
            Some(0..=2)
        )
    }) {
        let library = libraries::catalog("Microsoft.AspNetCore.Cryptography.KeyDerivation")
            .expect("known password derivation library");
        library_gaps.add(library, || {
            "uses Microsoft.AspNetCore.Cryptography.KeyDerivation.KeyDerivation.Pbkdf2, whose algorithm depends on its arguments or settings".to_owned()
        });
    }
    library_gaps.report(into, file.path);
    let openings = openings.ok_or(SPENT)?;
    let mut caller = (usize::MAX, String::new());
    let mut place = |index: usize, symbol: String, source| {
        if index != caller.0 {
            caller = (index, assembly.methods[index].caller());
        }
        Occurrence {
            evidence,
            location: file.path.to_owned(),
            line: None,
            symbol,
            caller: Some(caller.1.clone()),
            source,
        }
    };
    if openings.protocol_arguments_unread {
        into.missed(file.path, TLS_PROTOCOL_CALL);
    }
    for (method, token, value) in openings.protocols {
        let member = &assembly.members[&token];
        let symbol = format!("{}.{}", member.kind, member.name);
        tls_protocols(into, place(method, symbol, None), value);
    }
    for (method, token, digest) in openings.signature_hashes {
        let member = &assembly.members[&token];
        let symbol = format!("{}.{}", member.kind, member.name);
        signature_hash(into, place(method, symbol, None), digest, member);
    }
    for (method, offset) in key_derivations {
        let work = openings.password.get(&(method, offset));
        let digest = match work.and_then(|work| work.prf) {
            Some(0) => Some("SHA-1"),
            Some(1) => Some("SHA-256"),
            Some(2) => Some("SHA-512"),
            _ => None,
        };
        let iterations = work
            .and_then(|work| work.iterations)
            .filter(|&count| count > 0)
            .map(i64::from);
        let token = assembly.methods[method].token;
        let source = lines.at(token, offset, file.budget);
        into.sidecars.site = sidecar.map(|id| (id, token, offset));
        into.give_work(
            pbkdf2,
            pbkdf2.with(digest),
            place(method, "KeyDerivation.Pbkdf2".to_owned(), source),
            Box::new([("iterations", WorkValue::number(iterations))]),
        );
    }
    for (at, token, algorithm) in derived {
        let member = &assembly.members[&token];
        let iterations = openings
            .password
            .get(&at)
            .and_then(|work| work.iterations)
            .map(i64::from);
        if let Some((key, mut work)) = password_work(member, iterations, assembly.made_for) {
            if bcrypt_password(member)
                && matches!(work, WorkValue::Default)
                && !assembly.shapes.get(&token).is_some_and(|shape| {
                    !shape.has_object && shape.arguments == [0x0e] && shape.returns_first == 0x0e
                })
            {
                work = WorkValue::AtRuntime;
            }
            let symbol = format!("{}.{}", member.kind, member.name);
            let token = assembly.methods[at.0].token;
            let source = lines.at(token, at.1, file.budget);
            into.sidecars.site = sidecar.map(|id| (id, token, at.1));
            into.give_work(
                algorithm,
                algorithm,
                place(at.0, symbol, source),
                Box::new([(key, work)]),
            );
        }
    }
    into.sidecars.site = None;
    if openings.is_handed {
        into.missed(file.path, HANDED);
    }
    let budget = Budget::of(MAX_STARTED);
    for (method, start) in openings.commands {
        let method = &assembly.methods[method as usize];
        let place = settings::Place {
            path: file.path,
            line: 0,
            source: None,
            caller: &method.caller(),
            installed: evidence != Evidence::OwnCall,
            is_fed: false,
            settings: [],
        };
        match start {
            Some(start) => settings::started(into, &budget, place, Some((*start).clone())),
            None => into.missed(file.path, RUNS),
        }
    }
    for opening in openings.calls {
        let method = &assembly.methods[opening.method];
        if method.kind.space.starts_with(BOUNCY_CASTLE) {
            continue;
        }
        if opening.address != Address::Tls {
            into.missed(file.path, ADDRESS);
            continue;
        }
        let member = &assembly.members[&opening.member];
        let place = Occurrence {
            evidence,
            location: file.path.to_owned(),
            line: None,
            symbol: format!("{}.{}", member.kind, member.name),
            caller: Some(method.caller()),
            source: None,
        };
        file.budget.spend(64 + method.name.len()).ok_or(SPENT)?;
        into.found(tls(), None, place);
    }
    if library {
        into.missed(file.path, LIBRARY);
    }
    if broken {
        into.missed(
            file.path,
            "has methods whose code is not understood to the end",
        );
    }
    Ok(())
}

const OWN: &str = "has cryptography of its own, which is only told by the names of its types";
const RUNS: &str = "runs a command that is only known when it runs";
const CURVE_BY_NAME: &str = "chooses a curve by its name when it runs";
const BY_PASSWORD: &str = "protects a key by a password, and with what isn't told";
const WITH_PASSWORD: &str = "can protect a key by a password, and with what isn't told";
const BY_NAME: &str = "chooses an algorithm by its name when it runs";

/// These take the name of an algorithm, or make whichever is the default.
const CHOOSES: &[(&str, &str)] = &[
    ("AsymmetricSignatureDeformatter", "SetHashAlgorithm"),
    ("AsymmetricSignatureFormatter", "SetHashAlgorithm"),
    ("DSASignatureDeformatter", "SetHashAlgorithm"),
    ("DSASignatureFormatter", "SetHashAlgorithm"),
    ("RSAPKCS1SignatureDeformatter", "SetHashAlgorithm"),
    ("RSAPKCS1SignatureFormatter", "SetHashAlgorithm"),
    ("AsymmetricAlgorithm", "Create"),
    ("CryptoConfig", "CreateFromName"),
    ("CryptoConfig", "MapNameToOID"),
    ("HMAC", "Create"),
    ("HashAlgorithm", "Create"),
    ("HashAlgorithmName", ".ctor"),
    ("HashAlgorithmName", "FromOid"),
    ("HashAlgorithmName", "TryFromOid"),
    ("KeyedHashAlgorithm", "Create"),
    ("SignatureDescription", "CreateDeformatter"),
    ("SignatureDescription", "CreateDigest"),
    ("SignatureDescription", "CreateFormatter"),
    ("SymmetricAlgorithm", "Create"),
];

/// Types that stand for no algorithm, or whose members only sometimes do.
const NEUTRAL: &[&str] = &[
    "MaskGenerationMethod",
    "PKCS1MaskGenerationMethod",
    "SignatureDescription",
    "AsnEncodedData",
    "AsnEncodedDataCollection",
    "AsnEncodedDataEnumerator",
    "AsymmetricAlgorithm",
    "AsymmetricKeyExchangeDeformatter",
    "AsymmetricKeyExchangeFormatter",
    "AsymmetricSignatureDeformatter",
    "AsymmetricSignatureFormatter",
    "AuthenticationTagMismatchException",
    "CryptoConfig",
    "CryptoStream",
    "CryptographicAttributeObject",
    "CryptographicAttributeObjectCollection",
    "CryptographicAttributeObjectEnumerator",
    "CryptographicException",
    "CryptographicOperations",
    "CryptographicUnexpectedOperationException",
    "CspKeyContainerInfo",
    "CspParameters",
    "DSAParameters",
    "DeriveBytes",
    // ECDSA or ECDH, which is told where the key is made.
    "ECAlgorithm",
    "ECCurve",
    "ECDiffieHellmanCngPublicKey",
    "ECDiffieHellmanPublicKey",
    "ECParameters",
    "ECPoint",
    "FromBase64Transform",
    "HMAC",
    "HashAlgorithm",
    "HashAlgorithmName",
    "ICryptoTransform",
    "ICspAsymmetricAlgorithm",
    "IncrementalHash",
    "KeySizes",
    "KeyedHashAlgorithm",
    "Oid",
    "OidCollection",
    "OidEnumerator",
    "PbeParameters",
    "PemEncoding",
    "PemFields",
    "RNGCryptoServiceProvider",
    "RSAEncryptionPadding",
    "RSAParameters",
    "RSASignaturePadding",
    "RandomNumberGenerator",
    "SymmetricAlgorithm",
    "ToBase64Transform",
];

fn identity_type(space: &str, kind: &str, wanted: &[u8]) -> bool {
    static IDENTITY: [u8; 29] = crate::turned(b"Microsoft.AspNetCore.Identity");
    space.as_bytes() == crate::mark(&IDENTITY) && kind.as_bytes() == wanted
}

fn bcrypt_type(space: &str, kind: &str) -> bool {
    static BCRYPT: [u8; 10] = crate::turned(b"BCrypt.Net");
    static BCRYPT_NET: [u8; 9] = crate::turned(b"BCryptNet");
    kind == "BCrypt"
        && (space.as_bytes() == crate::mark(&BCRYPT)
            || space.as_bytes() == crate::mark(&BCRYPT_NET))
}

fn bcrypt_password(member: &Member) -> bool {
    bcrypt_type(&member.namespace, &member.kind)
        && matches!(
            member.name.as_str(),
            "HashPassword" | "EnhancedHashPassword" | "HashString"
        )
}

fn identity_password_method(assembly: &Assembly<'_>, method: &Method<'_>) -> bool {
    assembly
        .identity
        .is_some_and(|(name, _)| name == "Microsoft.Extensions.Identity.Core")
        && method.kind.symbol == "Microsoft.AspNetCore.Identity.PasswordHasher`1"
        && matches!(method.name.as_str(), "HashPasswordV2" | "HashPasswordV3")
        && assembly
            .shapes
            .get(&method.token)
            .is_some_and(|shape| shape.arguments.len() == 2)
}

fn key_derivation(member: &Member) -> bool {
    member.namespace == "Microsoft.AspNetCore.Cryptography.KeyDerivation"
        && member.kind == "KeyDerivation"
        && member.name == "Pbkdf2"
}

fn identity_password(member: &Member) -> bool {
    let (space, kind, method) = (&*member.namespace, &*member.kind, &*member.name);
    identity_hasher(space, kind, method)
        || identity_type(space, kind, b"PasswordHasherOptions") && method == "set_IterationCount"
}

fn identity_hasher(space: &str, kind: &str, method: &str) -> bool {
    identity_type(space, kind, b"PasswordHasher`1")
        && matches!(method, ".ctor" | "HashPassword" | "VerifyHashedPassword")
}

fn framework_password(member: &Member) -> Option<Algorithm> {
    let (space, kind, method) = (&*member.namespace, &*member.kind, &*member.name);
    if bcrypt_type(space, kind)
        && (bcrypt_password(member)
            || matches!(
                method,
                "Verify" | "EnhancedVerify" | "ValidateAndReplacePassword"
            ))
    {
        named("bcrypt")
    } else if identity_password(member) {
        named("PBKDF2")
    } else {
        None
    }
}

/// The algorithm of a type of .NET that can be made by its name alone.
fn by_type(kind: &str) -> Option<Algorithm> {
    let at = api::API.by_path.get(&*format!("{CRYPTOGRAPHY}.{kind}"))?;
    let of = &api::API.types[*at];
    let is_whole = of.members.contains_key(".ctor") && !NEUTRAL.contains(&kind);
    algorithm(kind, ".ctor").filter(|_| is_whole)
}

fn is_password_call(member: &Member) -> bool {
    bcrypt_password(member)
        || identity_password(member)
        || member.namespace == CRYPTOGRAPHY
            && member.kind == "Rfc2898DeriveBytes"
            && matches!(member.name.as_str(), ".ctor" | "Pbkdf2")
}

fn password_work(
    member: &Member,
    iterations: Option<i64>,
    target: Option<Version>,
) -> Option<(&'static str, WorkValue)> {
    if !is_password_call(member) {
        return None;
    }
    if bcrypt_password(member) {
        let work = if member.arguments == Some(1) {
            WorkValue::Default
        } else {
            WorkValue::number(iterations)
        };
        return Some(("cost", work));
    }
    if framework_password(member).is_some() {
        let work = if member.name == ".ctor" && member.arguments == Some(0) {
            WorkValue::Default
        } else {
            WorkValue::number(iterations)
        };
        return Some(("iterations", work));
    }
    let work = if member.name == ".ctor" && member.arguments == Some(2) {
        match target {
            Some(Version([10, 0, 0])) => WorkValue::DocumentedDefault(
                1000,
                "https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.rfc2898derivebytes.-ctor?view=net-10.0",
            ),
            _ => WorkValue::Default,
        }
    } else {
        WorkValue::number(iterations)
    };
    Some(("iterations", work))
}

/// Reads one method, and remembers what belongs to a later call.
struct Reader<'a> {
    into: &'a mut Cryptography,
    library_gaps: &'a mut libraries::Gaps,
    place: Occurrence,
    /// A curve is named before the key that uses it.
    curve: Option<&'static str>,
    /// So is the digest that a key is derived with.
    digest: Option<&'static str>,
    /// The mode is set on a cipher that was made before.
    cipher: Option<Algorithm>,
    /// What the last call was told as, if it stretches a password.
    derived: Option<Algorithm>,
}

impl Reader<'_> {
    /// The check of certificates is turned off here, or may be.
    fn unchecked(&mut self, found: &checks::Found) {
        if !found.is_certain {
            self.into.missed(&self.place.location, MAYBE);
            return;
        }
        let mut place = self.place.clone();
        place.symbol = found.symbol.to_owned();
        place.line = found.line.or(place.line);
        self.into.found_checked(found.checks, place);
    }

    /// A type that is named for others to make one: `typeof(MD5CryptoServiceProvider)`.
    fn names(&mut self, kind: &str) {
        if let Some(algorithm) = by_type(kind) {
            let mut place = self.place.clone();
            place.symbol = kind.to_owned();
            self.into.found(algorithm, None, place);
        }
    }

    /// `Type.GetType("System.Security.Cryptography.MD5CryptoServiceProvider")`.
    fn reflected(&mut self, text: &str) {
        let kind = text.strip_prefix(CRYPTOGRAPHY);
        if let Some(kind) = kind.and_then(|kind| kind.strip_prefix('.')) {
            let end = kind.find(',').unwrap_or(kind.len());
            self.names(kind[..end].trim_end());
        }
    }

    /// A text can be an address that stands for an algorithm.
    fn says(&mut self, text: &str) {
        if let Some(algorithm) = of_xml(text) {
            let mut place = self.place.clone();
            place.symbol = text.to_owned();
            self.into.found(algorithm, None, place);
        }
    }

    /// `number` is the one that was written right before the call, and `bits`
    /// those that can be set in it, also when it is in a variable.
    /// `text` is the last one that was written for it.
    /// `argument_text` is known to be the final argument.
    fn member(
        &mut self,
        member: &Member,
        number: Option<i32>,
        bits: i32,
        text: Option<&str>,
        argument_text: Option<&str>,
        work: Option<(&'static str, WorkValue)>,
    ) {
        let (namespace, kind, name) = (&*member.namespace, &*member.kind, &*member.name);
        let class = libraries::class(namespace, kind);
        let library = || {
            libraries::catalog(namespace)
                .or_else(|| class.and_then(|_| libraries::catalog(&format!("{namespace}.{kind}"))))
        };
        if let Some(meaning) = class.and_then(|class| libraries::meaning(class, name)) {
            let algorithms = meaning.algorithms().or_else(|| {
                libraries::by_text(namespace, kind, name, member.arguments, argument_text?)
            });
            let unresolved = algorithms.is_none()
                || !member.library_options_known
                    && (libraries::checks_pre_hash(namespace, kind, name, member.arguments)
                        || libraries::checks_prf(namespace, kind, name)
                        || libraries::checks_variant(namespace, kind, name));
            if let Some(algorithms) = algorithms {
                for algorithm in algorithms {
                    let mut place = self.place.clone();
                    place.symbol = format!("{kind}.{name}");
                    let work = if bcrypt_password(member) {
                        self.derived = Some(algorithm);
                        work.map_or_else(Box::default, |work| {
                            let parameters: super::WorkParameters = Box::new([work]);
                            parameters
                        })
                    } else {
                        Box::default()
                    };
                    self.into
                        .found_with_work(algorithm, function(name), place, work);
                }
            }
            if unresolved {
                if let Some(library) = library() {
                    self.library_gaps.add(library, || {
                        format!("uses {namespace}.{kind}.{name}, whose algorithm depends on its arguments or settings")
                    });
                }
            }
            return;
        }
        let tail = name.strip_prefix("get_").unwrap_or(name);
        let framework = framework_password(member);
        let known = match (namespace, kind) {
            (_, "NamedCurves") => {
                self.curve = super::algorithms::curve(tail);
                return;
            }
            // `ECCurve.CreateFromFriendlyName("nistP256")`
            (CRYPTOGRAPHY, "ECCurve") if name.starts_with("CreateFrom") => {
                self.curve = text.and_then(super::algorithms::curve);
                if self.curve.is_none() {
                    self.unsure(member, CURVE_BY_NAME);
                }
                return;
            }
            (CRYPTOGRAPHY, "HashAlgorithmName") => {
                let digest = hash(tail);
                self.digest = digest.map(|digest| digest.name);
                digest
            }
            (CRYPTOGRAPHY, _) if name == "set_Mode" => {
                let mode = match number {
                    Some(1) => Some("cbc"),
                    Some(2) => Some("ecb"),
                    Some(3) => Some("ofb"),
                    Some(4) => Some("cfb"),
                    _ => None,
                };
                mode.and_then(|mode| self.in_mode(mode))
            }
            // `aes.EncryptEcb(data, padding)`, which every block cipher has from here.
            (CRYPTOGRAPHY, "SymmetricAlgorithm") if one_go(name).is_some() => {
                one_go(name).and_then(|mode| self.in_mode(mode))
            }
            (CRYPTOGRAPHY, "IncrementalHash" | "CryptographicOperations")
                if name.to_ascii_lowercase().contains("hmac") =>
            {
                self.digest.take().and_then(hmac).or_else(|| named("HMAC"))
            }
            // The base of ECDSA and ECDH, so which of them has this curve isn't told.
            (CRYPTOGRAPHY, "ECAlgorithm") if name == "GenerateKey" => {
                self.unsure(
                    member,
                    "makes a key for ECDSA or ECDH, and which isn't told",
                );
                self.curve = None;
                return;
            }
            (CRYPTOGRAPHY, _) if CHOOSES.contains(&(kind, name)) => chosen(member, text),
            (CRYPTOGRAPHY, "CngAlgorithm") => {
                // `new CngAlgorithm("ECDSA_P256")`
                let is_new = name == ".ctor";
                let (known, curve) = cng(if is_new { text.unwrap_or("") } else { tail });
                if is_new && known.is_none() {
                    self.unsure(member, BY_NAME);
                }
                self.curve = curve.or(self.curve);
                known
            }
            // With SHA-1 it can be the older scheme of PKCS #12, with 3DES.
            (CRYPTOGRAPHY, "PbeParameters") if name == ".ctor" => match self.digest.take() {
                Some("SHA-1") | None => {
                    self.unsure(member, BY_PASSWORD);
                    None
                }
                Some(_) => named("PBES2"),
            },
            // Without a password, `Export` only gives the certificate itself. The other
            // `ExportPkcs12` takes `PbeParameters`, which say more.
            (CERTIFICATES, _)
                if name == "ExportPkcs12" && member.takes_value_type
                    || name == "Export" && member.arguments == Some(2) =>
            {
                self.unsure(member, WITH_PASSWORD);
                None
            }
            (CRYPTOGRAPHY, "RSACryptoServiceProvider") => {
                if let Some(digest) = text
                    .filter(|_| !takes_signature_hash(member))
                    .and_then(hash)
                {
                    let mut place = self.place.clone();
                    place.symbol = format!("{kind}.{name}");
                    self.into.found(digest, None, place);
                }
                named(older_rsa(member, number))
            }
            (CRYPTOGRAPHY, _) => algorithm(kind, name),
            ("System.Web.Security", "FormsAuthentication")
                if name == "HashPasswordForStoringInConfigFile" =>
            {
                let digest = text.and_then(hash);
                if digest.is_none() {
                    self.unsure(member, BY_NAME);
                }
                digest
            }
            ("System.Web.Security", "FormsAuthentication" | "MachineKey") => {
                let reason = "uses ASP.NET's machine key, which has its algorithms from web.config";
                self.into.missed(&self.place.location, reason);
                None
            }
            (
                "System.Security.Cryptography.Xml" | "System.Security.Cryptography.Pkcs",
                "SignedXml" | "EncryptedXml" | "SignedCms" | "EnvelopedCms",
            ) if name == ".ctor" => {
                let reason = format!("uses .NET's {kind}, which chooses its algorithms by itself");
                self.into.missed(&self.place.location, reason);
                None
            }
            ("System.Net.Security", "SslStream") => Some(tls()),
            ("System.Net.Security", _) if name == "set_EnabledSslProtocols" => Some(tls()),
            ("System.Net", "ServicePointManager") if name == "set_SecurityProtocol" => Some(tls()),
            (space, _) if space.starts_with(BOUNCY_CASTLE) => {
                bouncy_castle(kind).map(|(algorithm, _)| algorithm)
            }
            _ => framework,
        };
        let Some(algorithm) = known else {
            if bcrypt_type(namespace, kind) {
                self.unsure(member, "is not told yet");
            } else if namespace == CRYPTOGRAPHY {
                if CHOOSES.contains(&(kind, name)) {
                    self.unsure(member, BY_NAME);
                } else if !NEUTRAL.contains(&kind) && !kind.starts_with("Cng") {
                    self.unsure(member, "is not known");
                }
            } else if let Some(library) = library() {
                self.library_gaps.add(library, || {
                    libraries::reason(&format!("{namespace}.{kind}"))
                });
            }
            return;
        };
        let makes = matches!(name, "Create" | ".ctor");
        let digest = if kind == "HashAlgorithmName" || framework.is_some() {
            None
        } else {
            self.digest.take()
        };
        let parameter = match algorithm.name {
            // There was no other for a long time.
            "PBKDF2"
                if namespace == CRYPTOGRAPHY && name == ".ctor" && !member.takes_value_type =>
            {
                Some("SHA-1")
            }
            "HKDF" | "PBKDF2" => digest,
            "ECDSA" | "ECDH" => self.curve.take(),
            "RSA" | "DSA" if makes => number.and_then(size),
            _ => None,
        };
        if algorithm.primitive == Some("block-cipher") && makes {
            self.cipher = Some(algorithm);
        }
        let mut place = self.place.clone();
        place.symbol = format!("{kind}.{name}");
        let work = work.map_or_else(Box::default, |work| {
            let parameters: super::WorkParameters = Box::new([work]);
            parameters
        });
        let algorithm = algorithm.with(parameter);
        if is_password_call(member) {
            self.derived = Some(algorithm);
        }
        let finding = self
            .into
            .found_with_work(algorithm, function(name), place, work);
        if matches!(name, "set_EnabledSslProtocols" | "set_SecurityProtocol") {
            finding.versions.extend(versions(bits));
        }
    }
}

fn takes_signature_hash(member: &Member) -> bool {
    if member.namespace != CRYPTOGRAPHY {
        return false;
    }
    let method = member.name.strip_prefix("Try").unwrap_or(&member.name);
    if matches!(method, "SignHash" | "VerifyHash") {
        return matches!(
            member.kind.as_str(),
            "RSA" | "RSACryptoServiceProvider" | "RSACng"
        );
    }
    matches!(method, "SignData" | "VerifyData")
        && matches!(
            member.kind.as_str(),
            "RSA" | "DSA" | "ECDsa" | "RSACryptoServiceProvider" | "RSACng" | "ECDsaCng"
        )
}

fn legacy_signature_index(member: &Member) -> Option<usize> {
    if member.kind != "RSACryptoServiceProvider" {
        return None;
    }
    Some(match (member.name.as_str(), member.arguments?) {
        ("SignData" | "SignHash", 2) | ("VerifyData" | "VerifyHash", 3) => 1,
        ("SignData", 4) => 3,
        _ => return None,
    })
}

fn signature_hash(
    into: &mut Cryptography,
    place: Occurrence,
    digest: Option<&str>,
    member: &Member,
) {
    if let Some(algorithm) = digest.and_then(hash) {
        into.found(algorithm.for_signature(), function(&member.name), place);
    } else {
        into.missed(
            &place.location,
            "uses a .NET signature whose hash could not be read",
        );
    }
}

impl Reader<'_> {
    /// It says which call it is, as C# writes it.
    fn unsure(&mut self, member: &Member, why: &str) {
        let name = match &*member.name {
            ".ctor" => "new",
            name => ["get_", "set_"]
                .iter()
                .find_map(|start| name.strip_prefix(start))
                .unwrap_or(name),
        };
        let reason = format!(".NET's {}.{name} {why}", member.kind);
        self.into.missed(&self.place.location, reason);
    }

    /// The cipher is listed where it is made, which can be in another method.
    fn in_mode(&mut self, mode: &str) -> Option<Algorithm> {
        if self.cipher.is_none() {
            let mode = mode.to_uppercase();
            let note = format!("uses {mode} with a cipher that is chosen elsewhere");
            self.into.note(&self.place.location, note);
        }
        Some(self.cipher?.in_mode(mode))
    }
}

/// The mode of a method that encrypts or decrypts all at once.
fn one_go(name: &str) -> Option<&'static str> {
    let name = name.strip_prefix("Try").unwrap_or(name);
    let mode = ["Encrypt", "Decrypt"]
        .iter()
        .find_map(|start| name.strip_prefix(start))?;
    Some(match mode {
        "Cbc" => "cbc",
        "Cfb" => "cfb",
        "Ecb" => "ecb",
        _ => return None,
    })
}

/// The bits of `SslProtocols`.
const SSL_PROTOCOLS: [(i32, &str); 6] = [
    (0xc, "SSL 2.0"),
    (0x30, "SSL 3.0"),
    (0xc0, "1.0"),
    (0x300, "1.1"),
    (0xc00, "1.2"),
    (0x3000, "1.3"),
];

fn versions(bits: i32) -> impl Iterator<Item = &'static str> + Clone {
    SSL_PROTOCOLS
        .into_iter()
        .filter(move |(bit, _)| bits & bit != 0)
        .map(|(_, version)| version)
}

fn is_tls_protocol_setting(member: &Member) -> bool {
    matches!(
        (&*member.namespace, &*member.kind, &*member.name),
        (
            "System.Net.Security",
            "SslClientAuthenticationOptions" | "SslServerAuthenticationOptions",
            "set_EnabledSslProtocols"
        ) | ("System.Net", "ServicePointManager", "set_SecurityProtocol")
            | ("System.Net.Http", "HttpClientHandler", "set_SslProtocols")
    )
}

fn is_tls_authentication(member: &Member) -> bool {
    member.namespace == "System.Net.Security"
        && member.kind == "SslStream"
        && matches!(
            &*member.name,
            "AuthenticateAsClient"
                | "AuthenticateAsClientAsync"
                | "AuthenticateAsServer"
                | "AuthenticateAsServerAsync"
        )
}

pub(crate) const TLS_PROTOCOL_CALL: &str =
    "sets .NET TLS protocols in a call that could not be read";
pub(crate) const TLS_PROTOCOL_VALUE: &str = "sets .NET TLS protocols that could not be read";

fn tls_protocols(into: &mut Cryptography, place: Occurrence, value: Option<i32>) {
    let read = value.filter(|bits| {
        bits & !0x3ffc == 0
            && SSL_PROTOCOLS
                .iter()
                .all(|(mask, _)| bits & mask == 0 || bits & mask == *mask)
    });
    if read.is_none() {
        into.missed(&place.location, TLS_PROTOCOL_VALUE);
    }
    let versions = versions(read.unwrap_or(0));
    let facts = if read.unwrap_or(0) == 0 {
        TlsVersions::Open(0)
    } else {
        TlsVersions::list(versions.clone())
    };
    into.found_versions(place, facts).versions.extend(versions);
}

/// What one of [`CHOOSES`] is asked for, or has when it isn't asked.
fn chosen(member: &Member, text: Option<&str>) -> Option<Algorithm> {
    if member.arguments == Some(0) {
        return named(match &*member.kind {
            "HashAlgorithm" => "SHA-1",
            "HMAC" | "KeyedHashAlgorithm" => "HMAC-SHA-1",
            "SymmetricAlgorithm" => "AES",
            "AsymmetricAlgorithm" => "RSA",
            _ => return None,
        });
    }
    let text = text?;
    // `System.Security.Cryptography.SHA1, mscorlib` is one too.
    let text = text.split(',').next().unwrap_or(text).trim();
    let text = text.rsplit('.').next().unwrap_or(text);
    match text {
        "3DES" | "Triple DES" => named("3DES"),
        "HMAC" => named("HMAC-SHA-1"),
        "AES" => named("AES"),
        "ECDH" => named("ECDH"),
        _ => algorithm(text, ""),
    }
}

/// `ECDsaP256`, `Sha1`: the names of `CngAlgorithm`, some with a curve.
fn cng(name: &str) -> (Option<Algorithm>, Option<&'static str>) {
    let curve = super::algorithms::curve;
    match name {
        "Rsa" | "RSA" => (named("RSA"), None),
        "AES" => (named("AES"), None),
        "ECDsa" | "ECDiffieHellman" => (algorithm(name, ""), None),
        // As the system calls them: `ECDH_P256`.
        _ if name.starts_with("ECDSA") || name.starts_with("ECDH") => {
            let (kind, on) = name.split_once('_').unwrap_or((name, ""));
            let on = curve(on);
            (named(kind).map(|known| known.with(on)), on)
        }
        _ if name.starts_with("ECD") => {
            let kind = name.trim_end_matches(|c: char| c == 'P' || c.is_ascii_digit());
            let on = curve(&name[kind.len()..]);
            (algorithm(kind, "").map(|known| known.with(on)), on)
        }
        _ if name.starts_with("MLDsa") => (named("ML-DSA"), None),
        _ if name.starts_with("MLKem") => (named("ML-KEM"), None),
        "CompositeMLDsa" | "ML-DSA" => (named("ML-DSA"), None),
        "CompositeMLKem" | "ML-KEM" => (named("ML-KEM"), None),
        "SlhDsa" => (named("SLH-DSA"), None),
        _ => (hash(name), None),
    }
}

/// `RSACryptoServiceProvider` had methods before paddings had a type.
fn older_rsa(member: &Member, number: Option<i32>) -> &'static str {
    let is_older = !member.takes_value_type;
    let signs = member.name.starts_with("Sign") || member.name.starts_with("Verify");
    match &*member.name {
        _ if signs && is_older => "RSASSA-PKCS1",
        // The last argument says whether to use OAEP.
        "Encrypt" | "Decrypt" if member.ends_with_choice => match number {
            Some(0) => "RSAES-PKCS1",
            Some(1) => "RSAES-OAEP",
            _ => "RSA",
        },
        _ => "RSA",
    }
}

/// Signed and encrypted XML names algorithms by addresses.
fn of_xml(text: &str) -> Option<Algorithm> {
    let text = text.strip_prefix("http://www.w3.org/")?;
    named(match text.split_once('#')?.1 {
        "aes128-cbc" | "aes192-cbc" | "aes256-cbc" => "AES-CBC",
        "aes128-gcm" | "aes192-gcm" | "aes256-gcm" => "AES-GCM",
        "des-cbc" => return Some(named("DES")?.in_mode("cbc")),
        "tripledes-cbc" => return Some(named("3DES")?.in_mode("cbc")),
        "dsa-sha1" => "DSA",
        "hmac-sha1" => "HMAC-SHA-1",
        "hmac-sha256" => "HMAC-SHA-256",
        "hmac-sha384" => "HMAC-SHA-384",
        "hmac-sha512" => "HMAC-SHA-512",
        "kw-aes128" | "kw-aes192" | "kw-aes256" => "AES-KW",
        "rsa-1_5" => "RSAES-PKCS1",
        "rsa-oaep" | "rsa-oaep-mgf1p" => "RSAES-OAEP",
        "rsa-sha1" | "rsa-sha256" | "rsa-sha384" | "rsa-sha512" => "RSASSA-PKCS1",
        "sha1" => "SHA-1",
        "sha256" => "SHA-256",
        "sha384" => "SHA-384",
        "sha512" => "SHA-512",
        _ => return None,
    })
}

/// The algorithm that a type of the assembly itself is, by its name:
/// `AesCipher`, `Blowfish`, `Sha256Digest`.
fn implements(kind: &str) -> Option<Algorithm> {
    // Of generic types, `List`1`.
    let kind = kind.split('`').next().unwrap_or(kind);
    // None of the names below is as long.
    if kind.len() > 64 {
        return None;
    }
    let kind = kind.to_ascii_lowercase();
    let (base, is_told) = ["cipherengine", "cipher", "engine", "digest", "managed"]
        .iter()
        .find_map(|suffix| Some((kind.strip_suffix(suffix)?.to_owned(), true)))
        .unwrap_or((kind, false));
    named(match &*base {
        "aes" | "rijndael" => "AES",
        "arc4" | "rc4" => "RC4",
        "bcrypt" => "bcrypt",
        "blowfish" => "Blowfish",
        "camellia" => "Camellia",
        "chacha20" | "chacha" => "ChaCha20",
        "chacha20poly1305" => "ChaCha20-Poly1305",
        "desede" | "tripledes" => "3DES",
        "diffiehellman" => "DH",
        "md2" => "MD2",
        "md4" => "MD4",
        "md5" => "MD5",
        "rc2" => "RC2",
        "ripemd160" => "RIPEMD-160",
        "salsa20" => "Salsa20",
        "scrypt" => "scrypt",
        "sha1" => "SHA-1",
        "sha256" => "SHA-256",
        "sha384" => "SHA-384",
        "sha512" => "SHA-512",
        "twofish" => "Twofish",
        "whirlpool" => "Whirlpool",
        // Words that mean other things too.
        "cast" | "cast128" if is_told => "CAST5",
        "des" if is_told => "DES",
        "idea" if is_told => "IDEA",
        "seed" if is_told => "SEED",
        "serpent" if is_told => "Serpent",
        _ => return None,
    })
}

/// The algorithm of a type in .NET, and what a member's name says of it.
pub(super) fn algorithm(kind: &str, member: &str) -> Option<Algorithm> {
    // The older types say who implements them: `SHA256Managed`.
    let base = ["CryptoServiceProvider", "OpenSsl", "Managed", "Cng"]
        .iter()
        .find_map(|suffix| kind.strip_suffix(suffix))
        .unwrap_or(kind);
    if let Some(digest) = base.strip_prefix("HMAC") {
        return hmac(digest);
    }
    let mode = |mode: &str| member.contains(mode);
    named(match base {
        "Aes" | "Rijndael" if mode("Cbc") => "AES-CBC",
        "Aes" | "Rijndael" if mode("Cfb") => "AES-CFB",
        "Aes" | "Rijndael" if mode("Ecb") => "AES-ECB",
        "Aes" if mode("KeyWrap") && !mode("Length") => "AES-KW",
        "Aes" | "Rijndael" => "AES",
        "AesCcm" => "AES-CCM",
        "AesGcm" => "AES-GCM",
        "ChaCha20Poly1305" => "ChaCha20-Poly1305",
        "DES" => "DES",
        "DSA" | "DSASignatureFormatter" | "DSASignatureDeformatter" => "DSA",
        "ECDiffieHellman" => "ECDH",
        "ECDsa" => "ECDSA",
        "HKDF" => "HKDF",
        "Hpke" | "HpkeRecipient" | "HpkeSender" | "HpkeSuite" => "HPKE",
        "Kmac128" | "KmacXof128" => "KMAC128",
        "Kmac256" | "KmacXof256" => "KMAC256",
        // `CompositeMLDsaAlgorithm.MLDsa65WithRSA3072Pss` has an older one too.
        "MLDsaAlgorithm" | "CompositeMLDsaAlgorithm" if mode("MLDsa44") => "ML-DSA-44",
        "MLDsaAlgorithm" | "CompositeMLDsaAlgorithm" if mode("MLDsa65") => "ML-DSA-65",
        "MLDsaAlgorithm" | "CompositeMLDsaAlgorithm" if mode("MLDsa87") => "ML-DSA-87",
        "MLDsa" | "MLDsaAlgorithm" | "CompositeMLDsa" | "CompositeMLDsaAlgorithm" => "ML-DSA",
        "MLKemAlgorithm" | "CompositeMLKemAlgorithm" if mode("MLKem512") => "ML-KEM-512",
        "MLKemAlgorithm" | "CompositeMLKemAlgorithm" if mode("MLKem768") => "ML-KEM-768",
        "MLKemAlgorithm" | "CompositeMLKemAlgorithm" if mode("MLKem1024") => "ML-KEM-1024",
        "MLKem" | "MLKemAlgorithm" | "CompositeMLKem" | "CompositeMLKemAlgorithm" => "ML-KEM",
        "MACTripleDES" => "3DES-MAC",
        "PasswordDeriveBytes" => "PBKDF1",
        "RC2" => "RC2",
        "RSA" => "RSA",
        "RSAOAEPKeyExchangeFormatter" | "RSAOAEPKeyExchangeDeformatter" => "RSAES-OAEP",
        "RSAPKCS1KeyExchangeFormatter" | "RSAPKCS1KeyExchangeDeformatter" => "RSAES-PKCS1",
        "RSAPKCS1SignatureFormatter" | "RSAPKCS1SignatureDeformatter" => "RSASSA-PKCS1",
        "RSAEncryptionPadding" if mode("Oaep") => "RSAES-OAEP",
        "RSAEncryptionPadding" if mode("Pkcs1") => "RSAES-PKCS1",
        "RSASignaturePadding" if mode("Pss") => "RSASSA-PSS",
        "RSASignaturePadding" if mode("Pkcs1") => "RSASSA-PKCS1",
        "ProtectedData" | "ProtectedMemory" => "DPAPI",
        "Rfc2898DeriveBytes" => "PBKDF2",
        "SP800108HmacCounterKdf" => "SP800-108",
        "SlhDsa" | "SlhDsaAlgorithm" => "SLH-DSA",
        "TripleDES" => "3DES",
        "X25519DiffieHellman" => "X25519",
        other => return hash(other),
    })
}

/// The block cipher that a type of .NET is.
fn cipher(kind: &str) -> Option<Algorithm> {
    algorithm(kind, "").filter(|algorithm| algorithm.primitive == Some("block-cipher"))
}

/// What a member does, where its name says so.
fn function(member: &str) -> Option<&'static str> {
    [
        ("CreateKeyExchange", "encrypt"),
        ("CreateSignature", "sign"),
        ("Sign", "sign"),
        ("TrySign", "sign"),
        ("Verify", "verify"),
        ("Encrypt", "encrypt"),
        ("TryEncrypt", "encrypt"),
        ("Decrypt", "decrypt"),
        ("TryDecrypt", "decrypt"),
        ("Encapsulate", "encapsulate"),
        ("Protect", "encrypt"),
        ("Unprotect", "decrypt"),
        ("Decapsulate", "decapsulate"),
        ("DeriveKey", "keyderive"),
        ("DeriveRawSecret", "keyderive"),
        ("GenerateKey", "keygen"),
    ]
    .iter()
    .find(|(start, _)| member.starts_with(start))
    .map(|(_, function)| *function)
}

#[cfg(test)]
mod tests {
    use super::{
        chosen, implements, signature_hash, steps, takes_signature_hash, versions, Cryptography,
        Evidence, Member, Occurrence, Step, CRYPTOGRAPHY,
    };
    use crate::crypto::use_bits;

    #[test]
    fn generic_arguments_keep_every_direct_type_reference() {
        let mut tokens = Vec::new();
        // Five different classes, including a two-byte coded index.
        let arguments = [5, 0x12, 5, 0x12, 9, 0x12, 13, 0x12, 17, 0x12, 0x80, 0x81];
        super::addresses::type_arguments(&arguments, |token| tokens.push(token)).unwrap();
        assert_eq!(tokens, [1, 2, 3, 4, 32].map(|index| super::TYPE | index));
    }

    #[test]
    fn instructions_are_told_from_what_belongs_to_them() {
        // ldc.i4 2048, call 0x0a000001, ldc.i4.s 40, a switch with one target
        // that looks like a call, ldc.i4.2, ldftn 0x0a000002.
        let code = [
            0x20, 0, 8, 0, 0, 0x28, 1, 0, 0, 0x0a, 0x1f, 0x28, 0x45, 1, 0, 0, 0, 0x28, 9, 9, 9,
            0x18, 0xfe, 0x06, 2, 0, 0, 0x0a,
        ];
        let read: Vec<_> = steps(&code).collect();
        assert_eq!(
            read,
            [
                Step::Number(2048),
                Step::Member(0x0a00_0001),
                Step::Number(40),
                Step::Other,
                Step::Number(2),
                Step::Member(0x0a00_0002),
            ]
        );
        for broken in [
            &[0x20, 1][..],
            &[0x45, 255, 255, 255, 255, 0],
            &[0x28, 1, 0, 0],
            &[0xfe],
            &[0x24],
        ] {
            assert_eq!(steps(broken).collect::<Vec<_>>(), [Step::Broken]);
        }
    }

    #[test]
    fn a_type_is_an_algorithm_only_by_a_name_that_says_so() {
        for (kind, expected) in [
            ("AesCipher", Some("AES")),
            ("SHA256Managed", Some("SHA-256")),
            ("TripleDesCipher", Some("3DES")),
            ("SeedEngine", Some("SEED")),
            ("Seed", None),
            ("Cast", None),
            ("CastTransform", None),
            ("AesOptions", None),
            ("Cipher", None),
        ] {
            assert_eq!(implements(kind).map(|own| own.name), expected, "{kind}");
        }
    }

    #[test]
    fn what_is_asked_for_by_name() {
        let member = |kind: &str, arguments| Member {
            namespace: CRYPTOGRAPHY.to_owned(),
            kind: kind.to_owned(),
            name: "Create".to_owned(),
            arguments: Some(arguments),
            ends_with_choice: false,
            takes_value_type: false,
            protocol_argument: None,
            library_options_known: false,
        };
        for (text, expected) in [
            ("SHA1", Some("SHA-1")),
            (
                "System.Security.Cryptography.SHA256, mscorlib",
                Some("SHA-256"),
            ),
            ("Triple DES", Some("3DES")),
            ("Rijndael", Some("AES")),
            ("Mine", None),
        ] {
            let found = chosen(&member("CryptoConfig", 1), Some(text));
            assert_eq!(found.map(|found| found.name), expected, "{text}");
        }
        assert!(chosen(&member("HashAlgorithm", 1), None).is_none());
        let default = chosen(&member("HashAlgorithm", 0), None);
        assert_eq!(default.map(|found| found.name), Some("SHA-1"));
    }

    #[test]
    fn a_signature_hash_is_made_or_checked_as_its_call_says() {
        for (name, expected) in [
            ("SignData", "sign"),
            ("SignHash", "sign"),
            ("TrySignData", "sign"),
            ("TrySignHash", "sign"),
            ("VerifyData", "verify"),
            ("VerifyHash", "verify"),
        ] {
            let member = Member {
                namespace: CRYPTOGRAPHY.to_owned(),
                kind: "RSA".to_owned(),
                name: name.to_owned(),
                arguments: Some(5),
                ends_with_choice: false,
                takes_value_type: true,
                protocol_argument: None,
                library_options_known: false,
            };
            assert!(takes_signature_hash(&member), "{name}");
            let place = Occurrence {
                evidence: Evidence::OwnCall,
                location: "app.dll".to_owned(),
                line: None,
                symbol: name.to_owned(),
                caller: None,
                source: None,
            };
            let mut into = Cryptography::default();
            signature_hash(&mut into, place, Some("SHA1"), &member);
            let uses: Vec<_> = into
                .findings
                .values()
                .flat_map(|finding| finding.places.all.values().map(|facts| facts.uses))
                .collect();
            assert_eq!(uses, [use_bits(expected)], "{name}");
        }
    }

    #[test]
    fn versions_are_bits() {
        assert_eq!(versions(0xc00 | 0x3000).collect::<Vec<_>>(), ["1.2", "1.3"]);
        assert_eq!(versions(0).count(), 0);
    }
}
